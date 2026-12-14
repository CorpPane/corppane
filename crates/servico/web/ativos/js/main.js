// Casca do Orquestrador (Onda 1: Menu lateral, Áreas, Orquestração dedicada,
// Sistema de Abas + Split, Divisor arrastável do chat e Mobile unificado).
// 100% compatível com CSP C-8 / Trusted Types (PS-C3, PS-C4) e carregamento lazy sob demanda.

import { h, botao, limpar } from './dom.js';
import { api, Intencao, definirToken, aoReceber401, ErroApi, mensagemAmigavel, ehIndisponivel, enc } from './api.js';
import { Fluxo } from './sse.js';
import {
  estado, ouvir, emitir, limparEstado, limparArmazenamentoSessao,
  registrarPermissao, permissaoDeEvento, encerrarPermissao,
  contarPendentes, contarAtencaoCaixa, atualizarSessao, atualizarEquipeSessao,
  souDonoOuAutorizado, normalizarAreas, iniciarTrocaArea, sinalAreaAtual, geracaoValida,
  lerPref, salvarPref, removerPref, ehSoApps, logado, aindaValido,
  eventoDeOutraArea, sessaoDaAreaAtiva, podeEscrever, souAdmin,
  carregarPrefsConversas, alternarFixarSessao, marcarSessaoLida, sessaoNaoLida,
} from './estado.js';
import { recarregarPendentes } from './permissao.js';
import { Conversa, blocoErro } from './conversa.js';
import { VistaCaixa } from './caixa.js';
import { VistaConversas, VistaPorTi, cartaoDaOrigem, camposConta } from './vistas.js';
import { Sidebar } from './sidebar.js';
import { GerenciadorAbas, ROTULOS_VISTAS, validarOrigemAppIsolado } from './abas.js';
import { PainelLateral } from './painelLateral.js';
import { confirmar, avisar } from './dialogos.js';
let menuCtxMod = null;
async function garantirMenuContexto() {
  if (menuCtxMod) return menuCtxMod;
  menuCtxMod = await import('./lazy/menuContexto.js');
  return menuCtxMod;
}
function fecharMenuContexto(restaurar = false) {
  if (menuCtxMod) menuCtxMod.fecharMenuContexto(restaurar);
}
function menuContextoAberto() {
  return Boolean(menuCtxMod && menuCtxMod.menuContextoAberto());
}
import { repintarTodos } from './avatar.js';
import { ROTULO_CONEXAO, txt, resumoPasta, PRODUTO } from './util.js';

const $ = (id) => document.getElementById(id);

const VISTAS = [
  'caixa', 'ideias', 'porti', 'subir', 'equipe', 'agenda', 'conversas', 'conhecimento',
  'arquivos', 'navegador', 'terminal', 'apps', 'conexoes', 'config',
];

const ROTAS = {
  caixa: '/caixa',
  ideias: '/ideias',
  porti: '/por-ti',
  subir: '/subir',
  equipe: '/equipe',
  agenda: '/agenda',
  conversas: '/conversas',
  conhecimento: '/conhecimento',
  arquivos: '/arquivos',
  navegador: '/navegador',
  terminal: '/terminal',
  apps: '/apps',
  conexoes: '/conexoes/servidores',
  config: '/config/conta',
};

// L-03: cada subseção de Configurações tem a própria URL (/config/<id>); espelha SECOES_CONFIG do lazy/config.js.
const SECOES_CONFIG_URL = ['conta', 'pessoas', 'avisos', 'agentes', 'trabalho', 'ditado', 'empresa', 'instalacao', 'rede', 'meu-uso-rede', 'atualizacoes', 'areas', 'aparencia', 'ajuda', 'sobre'];

const ICONE = new URL('../icone.svg', import.meta.url).pathname;

let conversa = null;
let divisorChat = null;
let sidebar = null;
let abas = null;
let painelLat = null;
let origemConversa = null;
let fluxoGlobal = null;
let vistas = null;
let rascunho = null; // { pessoa, sessao, texto } preservado num 401 (C-30)
let seqTrocaArea = 0;
let seqAbaDin = 0;
let arqVisMod = null; // lazy/arquivos-vis.js (Onda 2, PS-C2)
let palcoMod = null; // lazy/apps-palco.js (Onda 3)

// ---------- Divisor arrastável do painel de chat (ajustes da, c643334) ----------
const CHAT_LARG_MIN = 25;
const CHAT_LARG_MAX = 90;
const CHAT_LARG_PADRAO = 68;
const DIVISOR_LARG_PX = 8;

function validarLarguraChat(valor) {
  if (valor === null || valor === undefined) return null;
  const s = String(valor).trim();
  if (!/^\d+$/.test(s)) return null;
  const n = Number(s);
  if (!Number.isInteger(n) || n < CHAT_LARG_MIN || n > CHAT_LARG_MAX) return null;
  return n;
}

function limitarLarguraChat(n) {
  if (!Number.isFinite(n)) return CHAT_LARG_PADRAO;
  return Math.max(CHAT_LARG_MIN, Math.min(CHAT_LARG_MAX, Math.round(n)));
}

// C-F7: o app.css prende a coluna do chat entre 340 px e `100% - 268px` (coluna
// mínima de 260 px + divisor de 8 px). Em 1280–1920 px, 90% não cabe: o painel parava em
// ~79–81% e o `aria-valuenow` anunciava 90. A faixa efetiva, em %, vem da largura do palco.
const CHAT_MIN_PX = 340;
const COLUNA_MIN_PX = 260;

function faixaEfetivaChat(larguraPalco) {
  if (!Number.isFinite(larguraPalco) || larguraPalco <= 0) {
    return { min: CHAT_LARG_MIN, max: CHAT_LARG_MAX };
  }
  const maxPx = larguraPalco - COLUNA_MIN_PX - DIVISOR_LARG_PX;
  const max = Math.floor((maxPx / larguraPalco) * 100);
  const min = Math.ceil((CHAT_MIN_PX / larguraPalco) * 100);
  const lo = Math.max(CHAT_LARG_MIN, Math.min(min, CHAT_LARG_MAX));
  const hi = Math.max(lo, Math.min(CHAT_LARG_MAX, max));
  return { min: lo, max: hi };
}

function calcularLarguraChatPx(clientX, rectPalco, divisorPx = DIVISOR_LARG_PX) {
  if (!Number.isFinite(clientX) || !rectPalco || !(rectPalco.width > 0)) return null;
  const largChatPx = rectPalco.right - clientX - divisorPx / 2;
  return limitarLarguraChat((largChatPx / rectPalco.width) * 100);
}

function lerLarguraChatSalva() {
  return validarLarguraChat(lerPref('portal.chatLarg'));
}

function salvarLarguraChat(pct) {
  salvarPref('portal.chatLarg', String(pct));
}

function limparLarguraChatSalva() {
  removerPref('portal.chatLarg');
}

function montarDivisorChat({ palco, divisor, conversaEl, ehLargo = largo } = {}) {
  if (!palco || !divisor) return null;
  let arrastando = null;

  const ativo = () => ehLargo() && palco.classList.contains('com-conversa') && !palco.classList.contains('foco');

  const larguraAtual = () => {
    const attr = validarLarguraChat(palco.getAttribute('data-chat-larg'));
    if (attr !== null) {
      // R2 B-14: depois de encolher a janela, o atributo pode estar acima do que o CSS
      // deixa; o anunciado (e a base das setas) é a largura efetiva.
      const f = faixaEfetivaChat(
        typeof palco.getBoundingClientRect === 'function' ? palco.getBoundingClientRect().width : NaN,
      );
      return Math.max(f.min, Math.min(f.max, attr));
    }
    if (typeof palco.getBoundingClientRect === 'function' && conversaEl && typeof conversaEl.getBoundingClientRect === 'function') {
      const rp = palco.getBoundingClientRect();
      const rc = conversaEl.getBoundingClientRect();
      if (rp && rp.width > 0 && rc && rc.width > 0) return limitarLarguraChat((rc.width / rp.width) * 100);
    }
    return CHAT_LARG_PADRAO;
  };

  const faixa = () => {
    const r = typeof palco.getBoundingClientRect === 'function' ? palco.getBoundingClientRect() : null;
    return faixaEfetivaChat(r ? r.width : NaN);
  };

  const aplicar = (pct, salvar = true) => {
    const f = faixa();
    const v = Math.max(f.min, Math.min(f.max, limitarLarguraChat(pct)));
    palco.setAttribute('data-chat-larg', String(v));
    divisor.setAttribute('aria-valuenow', String(v));
    if (salvar) salvarLarguraChat(v);
    return v;
  };

  const restaurar = (salvar = true) => {
    palco.removeAttribute('data-chat-larg');
    if (salvar) limparLarguraChatSalva();
    const atual = larguraAtual();
    divisor.setAttribute('aria-valuenow', String(atual));
    return atual;
  };

  const aoMover = (e) => {
    if (!arrastando) return;
    if (e.pointerId !== undefined && arrastando.pointerId !== undefined && e.pointerId !== arrastando.pointerId) return;
    if (typeof palco.getBoundingClientRect !== 'function') return;
    const pct = calcularLarguraChatPx(e.clientX, palco.getBoundingClientRect());
    if (pct === null) return;
    if (String(pct) !== palco.getAttribute('data-chat-larg')) aplicar(pct, true);
  };

  const encerrarArraste = (e) => {
    if (!arrastando) return;
    if (e && e.pointerId !== undefined && arrastando.pointerId !== undefined && e.pointerId !== arrastando.pointerId) return;
    const atual = arrastando;
    arrastando = null;
    divisor.classList.remove('arrastando');
    if (document.body) document.body.classList.remove('arrastando-divisor');
    if (atual.escutaJanela && typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
      window.removeEventListener('pointermove', aoMover);
      window.removeEventListener('pointerup', encerrarArraste);
      window.removeEventListener('pointercancel', encerrarArraste);
    }
    if (atual.capturado && atual.pointerId !== undefined && typeof divisor.releasePointerCapture === 'function') {
      try {
        if (!divisor.hasPointerCapture || divisor.hasPointerCapture(atual.pointerId)) divisor.releasePointerCapture(atual.pointerId);
      } catch { /* ignora */ }
    }
  };

  const sincronizar = () => {
    const visivel = ativo();
    divisor.hidden = !visivel;
    if (!visivel) encerrarArraste();
    divisor.setAttribute('aria-valuemin', String(CHAT_LARG_MIN));
    divisor.setAttribute('aria-valuemax', String(CHAT_LARG_MAX));
    divisor.setAttribute('aria-valuenow', String(larguraAtual()));
    return visivel;
  };

  const aoBaixar = (e) => {
    if (e.pointerType === 'mouse' && e.button !== 0) return;
    if (!ativo()) return;
    if (typeof e.preventDefault === 'function') e.preventDefault();
    let capturado = false;
    if (e.pointerId !== undefined && typeof divisor.setPointerCapture === 'function') {
      try { divisor.setPointerCapture(e.pointerId); capturado = true; } catch { capturado = false; }
    }
    const escutaJanela = !capturado && typeof window !== 'undefined' && typeof window.addEventListener === 'function';
    arrastando = { pointerId: e.pointerId, capturado, escutaJanela };
    divisor.classList.add('arrastando');
    if (document.body) document.body.classList.add('arrastando-divisor');
    if (escutaJanela) {
      window.addEventListener('pointermove', aoMover);
      window.addEventListener('pointerup', encerrarArraste);
      window.addEventListener('pointercancel', encerrarArraste);
    }
  };

  const aoDuploClique = (e) => {
    if (!ativo()) return;
    if (typeof e.preventDefault === 'function') e.preventDefault();
    restaurar(true);
  };

  const aoTecla = (e) => {
    if (e.ctrlKey || e.metaKey || e.altKey) return;
    if (!ativo()) return;
    const passo = e.shiftKey ? 5 : 2;
    if (e.key === 'ArrowLeft') { e.preventDefault(); aplicar(larguraAtual() + passo, true); }
    else if (e.key === 'ArrowRight') { e.preventDefault(); aplicar(larguraAtual() - passo, true); }
    else if (e.key === 'Home') { e.preventDefault(); aplicar(faixa().min, true); }
    else if (e.key === 'End') { e.preventDefault(); aplicar(faixa().max, true); }
    else if (e.key === 'Enter' || e.key === '0') { e.preventDefault(); restaurar(true); }
  };

  const aoPerderFoco = () => encerrarArraste();

  // : aria-valuenow reflete a proporção real ao focar e ao redimensionar a janela.
  const atualizarValorAtual = () => {
    if (!ativo()) return;
    divisor.setAttribute('aria-valuenow', String(larguraAtual()));
  };

  let rafResize = 0;
  const aoRedimensionar = () => {
    if (!ativo() || rafResize) return;
    if (typeof requestAnimationFrame === 'function') {
      rafResize = requestAnimationFrame(() => {
        rafResize = 0;
        atualizarValorAtual();
      });
    } else {
      atualizarValorAtual();
    }
  };

  divisor.addEventListener('pointerdown', aoBaixar);
  divisor.addEventListener('pointermove', aoMover);
  divisor.addEventListener('pointerup', encerrarArraste);
  divisor.addEventListener('pointercancel', encerrarArraste);
  divisor.addEventListener('lostpointercapture', encerrarArraste);
  divisor.addEventListener('dblclick', aoDuploClique);
  divisor.addEventListener('keydown', aoTecla);
  divisor.addEventListener('focus', atualizarValorAtual);
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('blur', aoPerderFoco);
    window.addEventListener('resize', aoRedimensionar);
  }

  const salva = lerLarguraChatSalva();
  if (salva !== null) aplicar(salva, false);
  sincronizar();

  return {
    aplicar,
    restaurar,
    sincronizar,
    encerrarArraste,
    larguraAtual,
    desmontar: () => {
      encerrarArraste();
      if (rafResize) {
        if (typeof cancelAnimationFrame === 'function') cancelAnimationFrame(rafResize);
        rafResize = 0;
      }
      if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
        window.removeEventListener('blur', aoPerderFoco);
        window.removeEventListener('resize', aoRedimensionar);
      }
    },
  };
}

// ---------- Tema (claro | escuro | sistema) ----------
function preferenciaTema() {
  const t = lerPref('portal.tema');
  return t === 'claro' || t === 'escuro' ? t : 'sistema';
}

function temaEfetivo(pref = preferenciaTema()) {
  if (pref === 'claro' || pref === 'escuro') return pref;
  return typeof matchMedia === 'function' && matchMedia('(prefers-color-scheme: dark)').matches ? 'escuro' : 'claro';
}

function aplicarTema(pref) {
  const efetivo = temaEfetivo(pref);
  document.documentElement.setAttribute('data-tema', efetivo);
  for (const op of ['claro', 'escuro', 'sistema']) {
    const bt = $(`bt-tema-${op}`);
    if (bt) bt.setAttribute('aria-pressed', pref === op ? 'true' : 'false');
  }
  if (vistas && vistas.config && estado.vista === 'config') vistas.config.render();
  if (typeof window !== 'undefined' && window.orquestradorNativo && typeof window.orquestradorNativo.definirTema === 'function') {
    try { window.orquestradorNativo.definirTema(efetivo); } catch { /* ignora */ }
  }
  if (palcoMod) palcoMod.enviarTemaParaIframes(pref);
  repintarTodos();
}

function definirPreferenciaTema(pref) {
  if (pref === 'claro' || pref === 'escuro') salvarPref('portal.tema', pref);
  else removerPref('portal.tema');
  aplicarTema(pref);
}

function alternarTemaClaroEscuro() {
  definirPreferenciaTema(temaEfetivo() === 'escuro' ? 'claro' : 'escuro');
}

function prepararTema() {
  aplicarTema(preferenciaTema());
  for (const op of ['claro', 'escuro', 'sistema']) {
    const bt = $(`bt-tema-${op}`);
    if (bt) bt.addEventListener('click', () => definirPreferenciaTema(op));
  }
  if (typeof matchMedia === 'function') {
    const mq = matchMedia('(prefers-color-scheme: dark)');
    if (mq.addEventListener) mq.addEventListener('change', () => { if (preferenciaTema() === 'sistema') aplicarTema('sistema'); });
    const rm = matchMedia('(prefers-reduced-motion: reduce)');
    if (rm.addEventListener) rm.addEventListener('change', () => repintarTodos());
  }
}

// ---------- Teclado virtual mobile com guarda visualViewport.scale <= 1.05 ----------
function prepararTecladoVirtual() {
  if (typeof window === 'undefined' || !window.visualViewport) return;
  const vv = window.visualViewport;
  const atualizar = () => {
    const casca = $('casca');
    if (!casca) return;
    if (typeof vv.scale === 'number' && vv.scale > 1.05) {
      casca.removeAttribute('data-teclado');
      return;
    }
    const estreito = typeof matchMedia === 'function' ? matchMedia('(max-width: 1023px)').matches : false;
    const diferenca = window.innerHeight - vv.height;
    if (estreito && diferenca > 140) casca.setAttribute('data-teclado', 'aberto');
    else casca.removeAttribute('data-teclado');
  };
  vv.addEventListener('resize', atualizar);
  vv.addEventListener('scroll', atualizar);
}

// ---------- Acesso (W-13, W-30, C-11, C-12) ----------
function mostrarAcesso(mensagem) {
  $('inicial').hidden = true;
  $('casca').hidden = true;
  const caixa = $('acesso');
  caixa.hidden = false;
  const alerta = h('div.alerta', { role: 'alert', hidden: !mensagem }, mensagem || '');
  const { pessoa, senha } = camposConta();
  const btEntrar = botao('Entrar', { classe: 'primario', tipo: 'submit' });
  const form = h('form.form-grade', { 'aria-label': 'Entrar com conta' },
    h('label.rotulo', 'Pessoa', pessoa),
    h('label.rotulo', 'Senha', senha),
    btEntrar,
  );
  // Passo 1 (senha) e 2 (código, M1-WIRE-1b-b2) no lazy: fora do pacote inicial (C-33).
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    (await import('./lazy/login-dois-passos.js')).entrar(form, alerta, pessoa, senha, btEntrar, iniciarSessaoWeb);
  });
  const token = h('input.campo', { name: 'token', type: 'password', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Token de acesso' });
  const btToken = botao('Usar token', { tipo: 'submit' });
  const formToken = h('form.form-grade', { 'aria-label': 'Entrar com token' },
    h('label.rotulo', 'Token de acesso', token),
    h('p.ajuda', 'O token fica só na memória desta aba e é enviado no cabeçalho Authorization.'),
    btToken,
  );
  formToken.addEventListener('submit', async (e) => {
    e.preventDefault();
    alerta.hidden = true;
    const v = token.value.trim();
    token.value = '';
    if (!v) return;
    definirToken(v);
    try {
      await iniciarSessaoWeb();
    } catch {
      definirToken(null);
      alerta.hidden = false;
      alerta.textContent = 'Token não aceito.';
    }
  });
  limpar(caixa, h('section.cartao.acesso-caixa', { 'aria-labelledby': 'acesso-tit' },
    h('span.marca', h('img.marca-simbolo', { src: ICONE, alt: '', width: '30', height: '30' }), h('span.marca-nome', PRODUTO)),
    h('h1', { id: 'acesso-tit' }, 'Acesso requerido'),
    h('p.texto-2', 'Entre com sua conta para acompanhar seus pedidos, permissões e máquinas.'),
    alerta,
    form,
    h('details', h('summary', 'Entrar com token de acesso (desenvolvimento)'), formToken),
  ));
  pessoa.focus();
}

async function iniciarSessaoWeb() {
  const { dados } = await api.atual();
  entrar(dados);
}

function iniciaisPessoa(nome) {
  const partes = String(nome || '?').trim().split(/\s+/).filter(Boolean);
  if (partes.length >= 2) return (partes[0][0] + partes[partes.length - 1][0]).toUpperCase();
  return (partes[0] || '?').slice(0, 2).toUpperCase();
}

function entrar(eu) {
  if (typeof eu.seq_atual === 'string' && eu.seq_atual.startsWith('g1:')) {
    estado.cursorGlobal = eu.seq_atual;
  }
  estado.eu = {
    pessoa: txt(eu.pessoa),
    nome: txt(eu.nome) || txt(eu.pessoa),
    papel: txt(eu.papel),
    modo_auth: txt(eu.modo_auth),
    tipo_ator: txt(eu.tipo_ator, 'pessoa'),
    escopo_acesso: eu.escopo_acesso === 'so_apps' ? 'so_apps' : 'completo',
    capacidades: eu.capacidades && typeof eu.capacidades === 'object' ? eu.capacidades : {},
  };
  const areaInicial = typeof eu.area_ativa === 'string' && eu.area_ativa.trim() ? eu.area_ativa.trim() : 'trabalho';
  estado.areaAtiva = areaInicial;
  estado.areas = normalizarAreas(eu.areas, areaInicial);
  if (Array.isArray(eu.origens_apps_permitidas)) estado.origensAppsPermitidas = eu.origens_apps_permitidas;

  $('acesso').hidden = true;
  $('acesso').replaceChildren();
  $('inicial').hidden = true;
  $('casca').hidden = false;
  $('pessoa-inicial').textContent = iniciaisPessoa(estado.eu.nome);
  if ($('rail-pessoa-nome')) $('rail-pessoa-nome').textContent = estado.eu.nome;
  $('menu-pessoa-nome').textContent = estado.eu.nome;
  $('menu-pessoa-papel').textContent = estado.eu.papel === 'administrador' ? 'administrador' : 'usuário';

  carregarPrefsConversas(estado.areaAtiva);
  if (!vistas) {
    montarVistasBase();
    if (porTiN3a) ligarPorTiN3a();
  }
  if (sidebar) {
    sidebar.aplicarModoCasca();
    sidebar.renderArea();
    sidebar.atualizarBadges();
  }

  iniciarFluxoGlobal();
  carregarTudo(true);

  const r = rotaAtual();
  if (ehSoApps()) {
    abas.restaurarParaArea(estado.areaAtiva, { vista: 'apps' });
  } else {
    abas.restaurarParaArea(estado.areaAtiva, r);
  }
  if (r.sessao && !ehSoApps()) abrirSessaoDaUrl(r.sessao);
  if (r.rascunhoId && !ehSoApps()) garantirPalcoMod().then((m) => m.consumirRascunhoDaUrl(r.rascunhoId, { aoAplicarRascunho: aplicarRascunhoDeApp }));
  else if (!ehSoApps() && capAtiva('apps')) garantirPalcoMod().then((m) => m.carregarTelasApps());
  if (rascunho && rascunho.pessoa !== estado.eu.pessoa) rascunho = null;
}

/**
 * R2 M-4: a conversa da URL, no carregamento, só abre se for da área ativa (a área ativa é
 * da pessoa no servidor, não da aba). A lista ainda não chegou, então quem diz a área é o
 * detalhe da sessão. Sessão que o servidor devolve com outra área não abre. Se o servidor
 * recusa (403, 404, rede), a conversa abre e mostra o próprio erro, como antes: o 403/404
 * não traz dado nenhum da sessão.
 */
async function sessaoDaUrlPodeAbrir(id) {
  const ger = estado.geracaoArea;
  const area = estado.areaAtiva;
  let sessao = null;
  try {
    const { dados } = await api.sessao(id, sinalAreaAtual());
    sessao = dados && dados.sessao && typeof dados.sessao === 'object' ? dados.sessao : null;
  } catch {
    return aindaValido(ger, area);
  }
  if (!aindaValido(ger, area)) return false;
  if (!sessao) return true;
  const a = typeof sessao.area === 'string' ? sessao.area : '';
  return !a || a === estado.areaAtiva;
}

async function abrirSessaoDaUrl(id) {
  const ger = estado.geracaoArea;
  const pode = await sessaoDaUrlPodeAbrir(id);
  if (!logado() || ger !== estado.geracaoArea) return;
  if (pode) {
    abrirSessao(id, null, false);
    return;
  }
  fecharSessao(false);
  navegar(estado.vista || 'caixa', false);
  atualizarUrl(false);
}

/**
 * W-95 / PS-C2: o que o sair e o 401 fazem igual. Para timers e fluxos, fecha diálogos e
 * menus, devolve as vistas ao depósito e esvazia o palco, apaga o que é da pessoa no
 * armazenamento e na memória e avisa todas as vistas (cada uma zera o que desenhou).
 */
function encerrarSessaoNaTela() {
  emitir('sessao-saindo');
  seqTrocaArea += 1;
  clearTimeout(nosAgendado);
  nosAgendado = null;
  pararFluxoGlobal();
  fecharMenuContexto(false);
  fecharPopMaquinas();
  fecharMenuPessoa();
  if ($('pop-maquinas')) $('pop-maquinas').replaceChildren();
  if (sidebar) {
    sidebar.fecharMenuArea();
    sidebar.fecharGaveta();
  }
  for (const d of document.querySelectorAll('dialog')) d.close();
  limparVisualizadoresArquivo();
  limparModulosOnda3(true);
  if (abas) abas.esvaziarPalco();
  fecharSessao(false, false);
  limparArmazenamentoSessao();
  limparEstado();
  for (const t of ['sessoes-lista', 'permissoes-lista', 'nos-lista', 'areas-lista', 'apps-lista', 'orq-estado']) emitir(t);
  emitir('contador', 0);
  for (const id of ['pessoa-inicial', 'rail-pessoa-nome', 'menu-pessoa-nome', 'menu-pessoa-papel']) {
    if ($(id)) $(id).textContent = '';
  }
}

function naoAutenticado() {
  if (conversa && estado.eu && conversa.texto && conversa.texto.value) {
    rascunho = { pessoa: estado.eu.pessoa, sessao: conversa.sessao, texto: conversa.texto.value };
  }
  encerrarSessaoNaTela();
  mostrarAcesso('Sua sessão terminou ou o acesso foi recusado. Entre de novo.');
}

async function sair() {
  // Para tudo antes do POST: nada busca nem chega com a sessão que está saindo.
  rascunho = null;
  encerrarSessaoNaTela();
  try { await api.sair(); } catch { /* ignora */ }
  definirToken(null);
  mostrarAcesso();
}

// ---------- Carga de dados (W-95: só com pessoa logada; PS-C2: geração + AbortController por área) ----------
async function carregarNos() {
  if (!logado()) return;
  const ger = estado.geracaoArea;
  const sinal = sinalAreaAtual();
  try {
    const [{ dados: dn }, pares] = await Promise.all([
      api.nos(sinal),
      api.pareamentos(sinal).catch((e) => {
        if (e instanceof ErroApi && e.status === 401) throw e;
        return { dados: { pareamentos: [] } };
      }),
    ]);
    if (!aindaValido(ger)) return;
    estado.nos = Array.isArray(dn.nos) ? dn.nos : [];
    estado.pareamentos = Array.isArray(pares.dados.pareamentos) ? pares.dados.pareamentos : [];
    estado.nosSituacao = 'ok';
    estado.nosErro = null;
  } catch (e) {
    if (e && e.name === 'AbortError') return;
    if (e instanceof ErroApi && e.status === 401) return;
    if (!aindaValido(ger)) return;
    estado.nosSituacao = 'erro';
    estado.nosErro = e;
  }
  emitir('nos-lista');
}

async function carregarPareamentos() {
  if (!logado()) return;
  const ger = estado.geracaoArea;
  try {
    const { dados } = await api.pareamentos(sinalAreaAtual());
    if (!aindaValido(ger)) return;
    estado.pareamentos = Array.isArray(dados.pareamentos) ? dados.pareamentos : [];
    emitir('nos-lista');
  } catch { /* mantém lista anterior */ }
}

async function carregarAreas() {
  if (!logado()) return null;
  const ger = estado.geracaoArea;
  try {
    const { dados } = await api.areas(false, sinalAreaAtual());
    if (!aindaValido(ger)) return null;
    const lista = Array.isArray(dados.areas) ? dados.areas : Array.isArray(dados) ? dados : null;
    if (lista) {
      // B-7: a lista do /api/v1/areas não traz `pendencias`; o selo guarda o que a sessão contou.
      // Rev.: lista vazia significa perda de todas as áreas ativas (não fabrica área falsa).
      estado.areas = lista.length ? normalizarAreas(lista, estado.areaAtiva, estado.areas) : [];
      emitir('areas-lista');
      return estado.areas;
    }
  } catch (e) {
    if (e && e.name === 'AbortError') return null;
    // Degradação limpa se /api/v1/areas ainda não estiver no ar
  }
  return null;
}

async function carregarOrqEstado() {
  if (!logado() || ehSoApps()) return;
  const area = estado.areaAtiva;
  const ger = estado.geracaoArea;
  try {
    const { dados } = await api.orqEstado(area, '', '', sinalAreaAtual());
    if (!aindaValido(ger, area)) return; // PS-C2
    estado.orqEstado = dados;
    estado.orqDisponivel = true;
    estado.orqDuvidas = Array.isArray(dados.duvidas) ? dados.duvidas : [];
    estado.orqAvisos = Array.isArray(dados.avisos) ? dados.avisos : [];
    emitir('orq-estado', dados);
    emitir('contador', contarPendentes());
  } catch (e) {
    if (e && e.name === 'AbortError') return;
    if (!aindaValido(ger, area)) return;
    if (ehIndisponivel(e)) estado.orqDisponivel = false;
  }
}

async function carregarApps() {
  if (!logado()) return;
  // O servidor declara em `capacidades` o que ainda não tem (ex.: catálogo de apps).
  // W-95: mesmo sem catálogo, o rail zera (nada dos apps fixados de quem saiu).
  if (estado.eu.capacidades && estado.eu.capacidades.apps === false) {
    estado.apps = [];
    estado.appsFixados = [];
    emitir('apps-lista');
    return;
  }
  const area = estado.areaAtiva;
  const ger = estado.geracaoArea;
  try {
    const { dados } = await api.apps(area, sinalAreaAtual());
    if (!aindaValido(ger, area)) return;
    estado.apps = Array.isArray(dados.apps) ? dados.apps : [];
    if (Array.isArray(dados.fixados)) estado.appsFixados = dados.fixados;
    if (Array.isArray(dados.origens_permitidas)) estado.origensAppsPermitidas = dados.origens_permitidas;
    emitir('apps-lista');
  } catch (e) {
    if (e && e.name === 'AbortError') return;
  }
}

async function carregarSessoes() {
  if (!logado() || ehSoApps()) return;
  const area = estado.areaAtiva;
  const ger = estado.geracaoArea;
  estado.sessoesSituacao = estado.sessoes.size ? 'ok' : 'carregando';
  emitir('sessoes-lista');
  try {
    const { dados } = await api.sessoes(area, sinalAreaAtual());
    if (!aindaValido(ger, area)) return; // PS-C2: descarta resposta atrasada
    for (const s of Array.isArray(dados.sessoes) ? dados.sessoes : []) {
      if (s && typeof s.sessao === 'string') {
        const atual = estado.sessoes.get(s.sessao);
        const mesclada = atual ? { ...atual, ...s } : { ...s };
        if (estado.equipesPendentes.has(s.sessao)) {
          if (!mesclada.equipe) mesclada.equipe = estado.equipesPendentes.get(s.sessao);
          estado.equipesPendentes.delete(s.sessao);
        }
        estado.sessoes.set(s.sessao, mesclada);
      }
    }
    estado.sessoesSituacao = 'ok';
    estado.sessoesErro = null;
  } catch (e) {
    if (e && e.name === 'AbortError') return;
    if (e instanceof ErroApi && e.status === 401) return;
    if (!aindaValido(ger, area)) return;
    estado.sessoesSituacao = 'erro';
    estado.sessoesErro = e;
  }
  emitir('sessoes-lista');
  if (sidebar) sidebar.atualizarBadges();
}

function carregarTudo(inicial = false) {
  if (!logado()) return;
  if (!inicial || !estado.areas.length) carregarAreas();
  if (!ehSoApps()) {
    // M-1: os pendentes se conferem contra as sessões da área; por isso vêm depois da lista.
    const ger = estado.geracaoArea;
    carregarSessoes().then(() => { if (aindaValido(ger)) recarregarPendentes(); });
    carregarNos();
    carregarOrqEstado();
  }
  carregarApps();
  if (souAdmin()) import('./lazy/n4t-faixa-rede.js').catch(() => {});
  if (!ehSoApps()) import('./lazy/n4t-faixa-cota.js').catch(() => {});
}

// ---------- Troca limpa de área (PS-C2 / PS-G9 / Rev.) ----------
async function trocarArea(novaAreaId) {
  if (!logado() || !novaAreaId || novaAreaId === estado.areaAtiva) return false;
  const seq = ++seqTrocaArea;
  const gerAntes = estado.geracaoArea;
  const sinal = sinalAreaAtual();

  // Rev.: confirma a área no servidor ANTES de desmontar abas ou mutar `estado.areaAtiva`.
  // Em 404 do endpoint principal, tenta `/api/orq/area` (404 nos dois só em simulador legado).
  try {
    await api.definirAreaAtiva(novaAreaId, sinal);
  } catch (e) {
    if (seq !== seqTrocaArea || !aindaValido(gerAntes)) return false;
    if (ehIndisponivel(e)) {
      try {
        await api.orqDefinirArea(novaAreaId, sinal);
      } catch (e2) {
        if (seq !== seqTrocaArea || !aindaValido(gerAntes)) return false;
        if (!ehIndisponivel(e2)) {
          if (e2 && e2.name === 'AbortError') return false;
          if (e2 instanceof ErroApi && e2.status === 401) return false;
          avisar(mensagemAmigavel(e2), 'erro');
          carregarAreas();
          return false;
        }
      }
    } else {
      if (e && e.name === 'AbortError') return false;
      if (e instanceof ErroApi && e.status === 401) return false;
      avisar(mensagemAmigavel(e), 'erro');
      carregarAreas();
      return false;
    }
  }
  // C-F5 / B-7: outra troca (ou o sair) passou na frente enquanto esperava o servidor.
  if (seq !== seqTrocaArea || !aindaValido(gerAntes)) return false;

  if (abas) abas.salvar(); // B-7: só grava se as abas na tela são da área que está saindo
  fecharSessao(false);
  limparVisualizadoresArquivo();
  limparModulosOnda3(false);
  if (abas) abas.limparTudoParaTroca();
  iniciarTrocaArea(novaAreaId);
  // M-1 / B-01: o fluxo ao vivo é da área ativa e reabre em toda troca (assina a derrubada).
  iniciarFluxoGlobal();
  carregarPrefsConversas(novaAreaId);
  // Restaura abas da nova área e substitui URL (sem manter caminho da área anterior)
  if (abas) abas.restaurarParaArea(novaAreaId, null);
  if (sidebar) sidebar.renderArea();
  carregarTudo();
  return true;
}

// ---------- Fluxo global SSE (C-21) ----------
let nosAgendado = null;
function agendarNos() {
  if (!logado()) return;
  clearTimeout(nosAgendado);
  nosAgendado = setTimeout(() => {
    nosAgendado = null;
    carregarNos();
  }, 250);
}

function aplicarGlobal(nome, env) {
  const id = env.evento_id != null && env.evento_id !== '' ? Number(env.evento_id) : NaN;
  if (Number.isFinite(id) && id > 0) {
    if (id <= estado.maiorEventoGlobal) return;
    estado.maiorEventoGlobal = id;
  }
  const d = env.dados && typeof env.dados === 'object' ? env.dados : {};
  const s = env.sessao;
  const n = env.nome || nome;

  if (n === 'area.alterada' || n === 'area.ativa') {
    carregarAreas();
    return;
  }
  if (!s) emitir('n4t-evento', { nome: n, dados: d });
  if (n === 'arquivo.alterado') {
    if (!d.area || d.area === estado.areaAtiva) emitir('arquivo-alterado', d);
    return;
  }
  // PS-C1: evento efêmero só abre arquivo relativo da área ativa (nunca /pdf/original, navegador ou terminal).
  if (n === 'tela.abrir_arquivo') {
    if ((!d.area || d.area === estado.areaAtiva) && caminhoArquivoValido(d.caminho)) {
      abrirArquivoVps(d.caminho, { linha: d.linha || null, dividir: !!d.ao_lado, push: true });
    }
    return;
  }
  if (n === 'orq.atualizado' || n === 'agenda.evento' || n === 'agenda.execucao' || n === 'subir.entrega') {
    carregarOrqEstado();
    if (n === 'agenda.evento' || n === 'agenda.execucao') emitir('agenda-evento', { nome: n, dados: d });
    return;
  }
  if (n === 'navegador.estado' || n === 'navegador.ajuda') {
    if (palcoMod) palcoMod.notificarEventoOnda3(n, d);
    return;
  }
  if (n === 'app.estado') {
    carregarApps();
    return;
  }
  if (n === 'equipe.atualizada' && typeof d.sessao === 'string' && d.equipe && typeof d.equipe === 'object') {
    atualizarEquipeSessao(d.sessao, d.equipe);
    return;
  }
  if (n === 'gasto.atualizado' && typeof d.sessao === 'string' && d.gasto && typeof d.gasto === 'object') {
    if (!eventoDeOutraArea(d.sessao, d)) atualizarSessao(d.sessao, { gasto: d.gasto });
    return;
  }
  // Aviso da conta (sessão em `dados.sessao`): a conversa aberta e a folha decidem (lazy/n3a-conversa.js).
  if (n === 'conta.estado' && !s) return emitir('conta-estado', d);
  if (/^(por_ti|pergunta)\./.test(n)) emitir('n3a-porti', env);
  if (s) {
    // PS-C2 / M-1 / M-05: evento de sessão de outra área (pelo rótulo do evento ou da sessão
    // já conhecida) não entra: nem estado, nem pedido de permissão (antes do registrarPermissao).
    if (eventoDeOutraArea(s, d)) return;
    const parcial = { ultima_atividade: env.hora || new Date().toISOString() };
    if (env.no) parcial.no = env.no;
    if (n === 'sessao.estado' && typeof d.estado === 'string') parcial.estado = d.estado;
    if (n === 'sessao.info' && typeof d.titulo === 'string') parcial.titulo = d.titulo;
    if (n === 'sessao.aberta') {
      for (const k of ['agente', 'pasta', 'modelo', 'esforco', 'modo']) if (d[k] !== undefined) parcial[k] = d[k];
      if (d.perfil && typeof d.perfil === 'object') parcial.perfil = d.perfil.nome;
      if (!estado.sessoes.has(s)) parcial.estado = 'livre';
    }
    atualizarSessao(s, parcial);
    if (sidebar) sidebar.atualizarBadges();
  }
  // Pedido de permissão sem sessão não tem área: não entra (o filtro de área acima já passou).
  if (n === 'permissao.pedida' && s) registrarPermissao(permissaoDeEvento(env));
  else if (n === 'permissao.encerrada' && typeof d.pedido === 'string') encerrarPermissao(d.pedido, d.motivo, { opcao: d.opcao, tipo_opcao: d.tipo_opcao, quem: d.quem });
  if (!s && (n.startsWith('no.') || n.startsWith('pareamento') || n === 'aguardando_confirmacao')) {
    if (n.startsWith('pareamento') || n === 'aguardando_confirmacao') estado.pareamentoAoVivo = true;
    agendarNos();
  }
}

/**
 * M-1 / B-01: o fluxo global sempre leva `?area=<ativa>`. O servidor filtra os eventos de
 * sessão pela área e assina a derrubada (tirar a pessoa da área ou arquivá-la corta o fluxo).
 * A troca de área reabre o fluxo; 403 (perdeu a área) mostra a faixa e relê as áreas.
 */
function urlFluxoGlobal(area = estado.areaAtiva) {
  return `/api/v1/fluxo?area=${enc(area || 'trabalho')}`;
}

function definirFaixaGlobalVisivel(visivel) {
  const fg = typeof document !== 'undefined' ? $('faixa-global') : null;
  if (fg) fg.hidden = !visivel;
}

function pararFluxoGlobal() {
  if (fluxoGlobal) fluxoGlobal.parar();
  fluxoGlobal = null;
}

function limparAreaRevogada() {
  seqTrocaArea += 1;
  pararFluxoGlobal();
  definirFaixaGlobalVisivel(false);
  fecharSessao(false);
  if (abas) abas.limparTudoParaTroca();
  iniciarTrocaArea('');
  estado.areaAtiva = '';
  estado.apps = [];
  estado.appsFixados = [];
  estado.sessoesSituacao = 'ok';
  estado.permissoesSituacao = 'ok';
  for (const t of ['sessoes-lista', 'permissoes-lista', 'areas-lista', 'apps-lista', 'orq-estado']) emitir(t);
  emitir('contador', 0);
  if (sidebar) {
    sidebar.renderArea();
    sidebar.atualizarBadges();
  }
}

async function tratarErroFatalFluxoGlobal(area, status) {
  if (!logado() || estado.areaAtiva !== area) return;
  definirFaixaGlobalVisivel(false);
  if (status !== 403 && status !== 409) {
    await carregarAreas();
    return;
  }
  const lista = await carregarAreas();
  if (!logado() || estado.areaAtiva !== area) return;
  if (!lista) {
    avisar(
      status === 409
        ? 'Esta área foi arquivada. Recarregue para atualizar suas áreas.'
        : 'Sem permissão para acompanhar esta área.',
      'erro',
    );
    return;
  }
  const destino = estado.areas.find((a) => !a.arquivada && a.id !== area);
  if (destino) {
    avisar(
      status === 409
        ? `A área anterior foi arquivada. Trocando para ${destino.nome || destino.id}.`
        : `Seu acesso à área anterior foi removido. Trocando para ${destino.nome || destino.id}.`,
      'erro',
    );
    await trocarArea(destino.id);
    return;
  }
  if (estado.areas.length === 0) {
    limparAreaRevogada();
    avisar(
      status === 409
        ? 'Esta área foi arquivada e não há outra área ativa disponível.'
        : 'Você não tem acesso a nenhuma área ativa.',
      'erro',
    );
    return;
  }
  avisar(
    status === 409 ? 'Esta área está arquivada.' : 'Sem permissão para acompanhar esta área.',
    'erro',
  );
  if (sidebar) sidebar.renderArea();
}

function iniciarFluxoGlobal() {
  pararFluxoGlobal();
  if (!logado()) return;
  const area = estado.areaAtiva;
  fluxoGlobal = new Fluxo({
    url: urlFluxoGlobal(area),
    ultimoId: () => estado.cursorGlobal || (estado.maiorEventoGlobal > 0 ? `g1:${estado.maiorEventoGlobal}` : ''),
    aoEvento: (nome, env, id) => {
      if (logado() && estado.areaAtiva === area) {
        if (typeof id === 'string' && id.startsWith('g1:')) estado.cursorGlobal = id;
        aplicarGlobal(nome, env);
      }
    },
    aoEstado: (st) => {
      definirFaixaGlobalVisivel(st === 'reconectando');
      // aviso efêmero (sem `id:`) não volta na retomada: quem vive dele se confere de novo
      if (st === 'aberto') emitir('fluxo-aberto');
    },
    aoReconectar: (info) => {
      if (info && typeof info.seq_atual === 'string' && info.seq_atual.startsWith('g1:')) {
        estado.cursorGlobal = info.seq_atual;
      }
      carregarTudo();
    },
    ao401: () => naoAutenticado(),
    aoErroFatal: (status) => {
      tratarErroFatalFluxoGlobal(area, status);
    },
  }).iniciar();
}

// ---------- Carregamento sob demanda de módulos lazy (<= 60 KiB / módulo) ----------
const promessasLazy = new Map();
let vistasLazyMod = null;

const aoAbrirPasta = (pasta) => { if (painelLat) { painelLat.definirModo('arquivos'); painelLat.expandirPasta(pasta); } };

async function garantirVistaLazy(chave) {
  if (vistas[chave]) return vistas[chave];
  if (promessasLazy.has(chave)) return promessasLazy.get(chave);

  const p = (async () => {
    const raiz = $(`vista-${chave}`);
    if (!raiz) return null;
    vistasLazyMod = vistasLazyMod || await import('./lazy/vistas-lazy.js');
    const inst = await vistasLazyMod.instanciarVistaLazy(chave, raiz, {
      aoAbrirApp: (app) => abrirApp(app),
      aoNovoPedido: (texto) => abrirPedidoNaCaixa(texto),
      aoNovaSessao: (_el, no) => abrirDialogoNovaSessao(no),
      obterAbas: () => abas,
      aoSair: () => sair(),
      aoMudarTema: (pref) => definirPreferenciaTema(pref),
      obterPreferenciaTema: () => preferenciaTema(),
      aoRecarregarAreas: () => carregarAreas(),
      aoTrocarArea: (id) => trocarArea(id),
      aoAbrirArquivo: (it, opc) => abrirArquivoVps(it, opc),
      aoCitar: (cam) => citarArquivoNaConversa(cam),
      aoAbrirPasta,
      aoRecarregarApps: carregarApps,
    });
    if (inst) vistas[chave] = inst;
    return vistas[chave] || null;
  })();

  promessasLazy.set(chave, p);
  try {
    return await p;
  } finally {
    promessasLazy.delete(chave);
  }
}

async function abrirDialogoNovaSessao(noPreferido) {
  const m = await import('./lazy/novaSessao.js');
  m.abrirNovaSessao(noPreferido);
}

// ---------- Arquivos da VPS (Onda 2, PS-C1/PS-C2) ----------
function caminhoArquivoValido(bruto) {
  if (typeof bruto !== 'string') return false;
  const s = bruto.trim();
  if (!s || s.length > 1024 || s.startsWith('/') || s.includes('\\') || /[\u0000-\u001f\u007f]/.test(s)) return false;
  if (/^[a-z][a-z0-9+.-]*:/i.test(s) || /\/pdf\/original\b/i.test(s) || s.startsWith('api/')) return false;
  return s.split('/').every((x) => x && x !== '.' && x !== '..');
}

function limparVisualizadoresArquivo() { if (arqVisMod) arqVisMod.limparAbasArquivo(); }
function desmontarVisualizadorAba(abaId) { if (arqVisMod) arqVisMod.desmontarAbaArquivo(abaId); }

const capAtiva = (k) => !(estado.eu && estado.eu.capacidades && estado.eu.capacidades[k] === false);
const limparModulosOnda3 = (sair = false) => palcoMod && palcoMod.limparOnda3(sair);
const aplicarRascunhoDeApp = (rasc) => palcoMod && palcoMod.aplicarRascunhoNoAlvo(rasc, conversa, () => (navegar('caixa'), vistas && vistas.caixa));
async function garantirPalcoMod() {
  palcoMod = palcoMod || await import('./lazy/apps-palco.js');
  palcoMod.configurarPonteApps({ aoAplicarRascunho: aplicarRascunhoDeApp, obterTema: () => preferenciaTema() });
  return palcoMod;
}
const abrirEspacos = () => logado() && abas && garantirPalcoMod().then((m) => m.abrirDialogoEspacos({ abas }));
const montarDinamicoNaAba = (aba, box) => logado() && garantirPalcoMod().then((m) => m.montarAbaDinamica(aba, box, {
  abas, largo, ao401: naoAutenticado, aoAplicarRascunho: aplicarRascunhoDeApp,
  aoAbrirArquivo: (c) => abrirArquivoVps(c, { push: true }),
  aoPedirNaCaixa: (a) => abrirPedidoNaCaixa(`Sobre o app ${a.titulo}: `),
}));
const desmontarDinamicoAba = (id, tipo) => palcoMod && palcoMod.desmontarAbaDinamica(id, tipo);
const sincronizarVisibilidadeNav = () => palcoMod && palcoMod.sincronizarVisibilidadeNav(abas);

async function montarVisualizadorNaAba(aba, box) {
  if (!aba || !aba.caminho || !logado()) return;
  const ger = estado.geracaoArea;
  const area = estado.areaAtiva;
  arqVisMod = arqVisMod || await import('./lazy/arquivos-vis.js');
  if (!aindaValido(ger, area) || !abas || !abas.corposArquivo.has(aba.id)) return;
  arqVisMod.montarAbaArquivo(aba, box, area, {
    aoMudarSuja: (suja) => abas && abas.definirSuja(aba.id, suja),
    aoAbrirArquivo: (it, opc) => abrirArquivoVps(it, opc),
    aoAbrirPasta,
    aoCitar: (cam) => citarArquivoNaConversa(cam),
    aoFecharAba: () => abas && abas.fechar(aba.id, { forcar: true }),
  });
}

function abrirArquivoVps(itemOuCaminho, opc = {}) {
  if (!logado() || ehSoApps() || !abas) return null;
  const cam = (typeof itemOuCaminho === 'string' ? itemOuCaminho : txt(itemOuCaminho && itemOuCaminho.caminho)).trim();
  if (!caminhoArquivoValido(cam)) return null;
  if (!largo() && painelLat && painelLat.modo !== 'fechado') painelLat.definirModo('fechado');
  if (sidebar) sidebar.fecharGaveta();
  const aba = abas.abrir({
    tipo: 'arquivo',
    caminho: cam,
    linha: opc.linha || null,
    meta: itemOuCaminho && typeof itemOuCaminho === 'object' ? itemOuCaminho : null,
    abrirVersoes: !!opc.abrirVersoes,
    chave: `arq:${estado.areaAtiva}:${cam}`,
    titulo: cam.split('/').pop() || cam,
  }, { dividir: !!opc.dividir, focar: opc.focar !== false, persistir: opc.persistir !== false, push: opc.push !== false });
  if (aba && arqVisMod) arqVisMod.notificarAbaArquivo(aba.id, opc);
  return aba;
}

function citarArquivoNaConversa(cam) {
  if (!caminhoArquivoValido(cam)) return;
  if (conversa && conversa.texto) {
    const a = conversa.texto.value;
    conversa.texto.value = `${a}${a && !/\s$/.test(a) ? ' ' : ''}@${cam} `;
    conversa.focarCompositor();
    avisar(`Citado na conversa: ${cam}`);
    return;
  }
  abrirPedidoNaCaixa(`Sobre @${cam}: `);
}

// ---------- Roteamento History API ----------
function rotaAtual() {
  const p = location.pathname.replace(/\/+$/, '') || '/';
  if (p === '/conversas/nova') {
    const mh = /^#rascunho=([A-Za-z0-9._:-]{8,256})$/.exec(String(location.hash || ''));
    if (mh && typeof history !== 'undefined' && typeof history.replaceState === 'function') {
      history.replaceState(null, '', '/caixa');
    }
    return { vista: 'caixa', rascunhoId: mh ? mh[1] : null };
  }
  const m = /^\/sessoes\/([A-Za-z0-9._:-]{1,128})$/.exec(p);
  if (m) return { vista: estado.vista || 'caixa', sessao: m[1] };
  if (p === '/vps/arquivo') {
    const sp = new URLSearchParams(location.search || '');
    const cam = (sp.get('caminho') || '').trim();
    const hash = String(location.hash || '');
    const ml = /^#L(\d{1,7})(?:-L(\d{1,7}))?$/i.exec(hash);
    const linha = ml ? { inicio: Number(ml[1]), fim: ml[2] ? Number(ml[2]) : Number(ml[1]) } : null;
    if (caminhoArquivoValido(cam)) return { vista: 'arquivos', caminho: cam, linha };
    return { vista: 'arquivos' };
  }
  if (p === '/' || p === '/caixa' || p === '/orq/caixa') return { vista: 'caixa' };
  if (p === '/por-ti' || p === '/orq/por-ti') return { vista: 'porti' };
  if (p === '/subir' || p === '/orq/subir') return { vista: 'subir' };
  if (p === '/conversas' || p === '/orq/conversas') return { vista: 'conversas' };
  if (p === '/equipe' || p === '/orq/equipe') return { vista: 'equipe' };
  if (p === '/agenda' || p === '/orq/agenda') return { vista: 'agenda' };
  if (p === '/agenda/gatilhos' || p === '/orq/agenda/gatilhos') return { vista: 'agenda', subvista: 'gatilhos' };
  if (p === '/conhecimento' || p === '/orq/conhecimento') return { vista: 'conhecimento' };
  if (p === '/ideias' || p === '/orq/ideias') return { vista: 'ideias' };
  const n3b = /^\/(equipe|agenda|subir|arquivos|apps|conexoes|ideias)\/([a-z-]{2,20})$/.exec(p);
  if (p === '/arquivos/pastas') return { vista: 'arquivos' };
  if (n3b) return { vista: n3b[1] === 'arquivos' ? 'conhecimento' : n3b[1], subvista: n3b[2] };
  if (p === '/arquivos') return { vista: 'arquivos' };
  if (p === '/navegador') return { vista: 'navegador' };
  if (p === '/terminal') return { vista: 'terminal' };
  if (p === '/apps') return { vista: 'apps', subvista: 'apps' };
  if (p === '/publicados') return { vista: 'apps', subvista: 'publicados' };
  if (p === '/habilidades') return { vista: 'apps', subvista: 'habilidades' };
  if (p === '/conexoes' || p === '/conexoes/maquinas' || p === '/nos') return { vista: 'conexoes', subvista: 'servidores' };
  if (p === '/conexoes/servidores/parear') return { vista: 'conexoes', subvista: 'parear' };
  const mr = /^\/conexoes\/maquinas\/([^/]+)\/rede$/.exec(p);
  if (mr) return { vista: 'conexoes', subvista: `rede:${mr[1]}` };
  if (p === '/config') return { vista: 'config', subvista: 'conta' };
  const mc = /^\/config\/([a-z-]{1,20})$/.exec(p);
  if (mc && SECOES_CONFIG_URL.includes(mc[1])) return { vista: 'config', subvista: mc[1] };
  return { vista: 'caixa' };
}

function atualizarUrl(push) {
  let url = ROTAS[estado.vista] || '/caixa';
  const ativa = abas ? abas.abaAtiva() : null;
  if (ativa && ativa.tipo === 'arquivo' && ativa.caminho && !estado.sessaoAberta) {
    url = `/vps/arquivo?caminho=${enc(ativa.caminho)}`;
  } else {
    if (estado.vista === 'agenda' && estado.subvista.agenda === 'gatilhos') url = '/agenda/gatilhos';
    if (estado.vista === 'config' && SECOES_CONFIG_URL.includes(estado.subvista.config)) url = `/config/${estado.subvista.config}`;
    if ((estado.vista === 'apps' || estado.vista === 'conexoes' || estado.vista === 'ideias') && location.pathname.startsWith(`/${estado.vista}/`)) url = location.pathname;
    if (estado.sessaoAberta) url = `/sessoes/${encodeURIComponent(estado.sessaoAberta)}`;
  }
  const atual = `${location.pathname}${location.search || ''}`;
  if (atual === url) return;
  if (push) history.pushState(null, '', url);
  else history.replaceState(null, '', url);
}

function tipoAbaDaVista(v) {
  if (['apps', 'conexoes', 'config'].includes(v)) return 'app';
  if (v === 'arquivos') return 'arquivo';
  if (v === 'navegador') return 'navegador';
  if (v === 'terminal') return 'terminal';
  return 'orq';
}

function navegar(vista, push = true, subvista = null, opcoes = {}) {
  if (!VISTAS.includes(vista)) vista = 'caixa';
  if (ehSoApps() && !['apps', 'config', 'porti'].includes(vista)) vista = 'apps';
  if (estado.vista === 'porti' && vista !== 'porti' && vistas && vistas.porti) vistas.porti.podar();
  fecharMenuContexto(false);
  fecharPopMaquinas();
  fecharMenuPessoa();
  if (sidebar) sidebar.fecharGaveta();
  estado.vista = vista;
  if (subvista) estado.subvista[vista] = subvista;

  const tipo = tipoAbaDaVista(vista);
  if (abas) {
    if (vista === 'navegador' && capAtiva('navegador_interno')) {
      abas.abrir({ tipo: 'navegador', chave: `nav:${++seqAbaDin}`, titulo: 'Navegador interno', novaInstancia: true }, { dividir: !!opcoes.dividir, focar: true, persistir: true, push });
      return;
    }
    if (vista === 'terminal' && capAtiva('terminal')) {
      abas.abrir({ tipo: 'terminal', chave: `term:${++seqAbaDin}`, titulo: 'Terminal' }, { dividir: !!opcoes.dividir, focar: true, persistir: true, push });
      return;
    }
    abas.abrir({
      tipo,
      vista,
      subvista: subvista || estado.subvista[vista] || null,
      chave: `${tipo}:${vista}`,
      titulo: ROTULOS_VISTAS[vista] || vista,
    }, { dividir: !!opcoes.dividir, focar: true, persistir: true, push });
  } else {
    atualizarUrl(push);
  }
}

async function ativarVistaNaAba(aba, _painel = null, push = true) {
  if (!aba) return;
  sincronizarVisibilidadeNav();
  if (aba.tipo === 'conversa' && aba.sessao) {
    abrirSessao(aba.sessao, null, push);
    return;
  }
  const ehFoco = !_painel || !abas || _painel.id === abas.painelFoco;
  if (!aba.vista && (aba.tipo === 'arquivo' || aba.tipo === 'navegador' || aba.tipo === 'terminal' || (aba.tipo === 'app' && aba.slug))) {
    if (ehFoco) {
      const vMap = aba.tipo === 'arquivo' ? 'arquivos' : aba.tipo === 'app' ? 'apps' : aba.tipo;
      estado.vista = vMap;
      if (sidebar) sidebar.marcarAtiva(vMap, painelLat ? painelLat.modo : 'fechado');
      atualizarUrl(push);
    }
    return;
  }
  const v = aba.vista;
  if (!v) {
    if (ehFoco) atualizarUrl(push);
    return;
  }
  if (ehFoco) {
    estado.vista = v;
    if (sidebar) sidebar.marcarAtiva(v, painelLat ? painelLat.modo : 'fechado');
  }

  if (v === 'caixa' && vistas && vistas.caixa) vistas.caixa.render();
  else if (v === 'porti' && vistas && vistas.porti) {
    if (aba.subvista) vistas.porti.definirSubvista(aba.subvista);
    else vistas.porti.render();
  } else if (v === 'conversas' && vistas && vistas.conversas) {
    vistas.conversas.render();
  } else {
    const inst = await garantirVistaLazy(v);
    if (inst) {
      if (v === 'arquivos' && typeof inst.carregarPasta === 'function' && inst.estadoRaiz === 'ocioso') inst.carregarPasta('', false);
      else if (aba.subvista && typeof inst.definirSubvista === 'function') inst.definirSubvista(aba.subvista);
      else if (aba.subvista && typeof inst.definirSecao === 'function') inst.definirSecao(aba.subvista);
      else if (typeof inst.render === 'function') inst.render();
      if (v === 'conexoes' && estado.nosSituacao !== 'carregando') carregarNos();
    }
  }
  if (ehFoco) atualizarUrl(push);
  repintarTodos();
}

function abrirApp(app, dividir = false) {
  if (!app) return;
  const slug = txt(app.slug || app.id);
  const nome = txt(app.nome, slug);
  const urlIso = app.url_isolada || app.url || '';
  // C-F1 / PS-C5 / CM-20.5 (fail-closed): só vira aba do palco em desktop largo (>= 1280px)
  // com origem na lista fechada do servidor; senão abre em aba própria do navegador (W-62).
  if (app.modo_abertura === 'aba_isolada' && abas && validarOrigemAppIsolado(urlIso) && largo()) {
    abas.abrir({
      tipo: 'app',
      slug,
      modoAbertura: 'aba_isolada',
      urlIsolada: urlIso,
      chave: `app:${slug}`,
      titulo: nome,
    }, { dividir: !!dividir, focar: true, persistir: true });
    return;
  }
  const url = urlIso;
  if (/^https?:\/\//.test(url)) {
    window.open(url, '_blank', 'noopener,noreferrer');
  } else if (abas) {
    abas.abrir({
      tipo: 'app',
      slug,
      modoAbertura: 'janela_externa',
      urlIsolada: url,
      chave: `app:${slug}`,
      titulo: nome,
    }, { focar: true, persistir: true });
  }
}

function abrirPedidoNaCaixa(textoPrefill) {
  if (conversa && !largo()) fecharSessao(false);
  navegar('caixa');
  if (vistas && vistas.caixa) {
    if (textoPrefill && vistas.caixa.campoTexto) vistas.caixa.campoTexto.value = textoPrefill;
    vistas.caixa.focarCompositor();
  }
}

function irNovoPedido() {
  abrirPedidoNaCaixa('');
}

async function iniciarPareamento() {
  if (conversa && !largo()) fecharSessao(false);
  navegar('conexoes', true, 'parear');
  const inst = await garantirVistaLazy('conexoes');
  if (inst && typeof inst.parear === 'function') inst.parear();
}

function largo() {
  return typeof matchMedia === 'function' ? matchMedia('(min-width: 1280px)').matches : true;
}

function abrirSessao(id, origem, push = true) {
  if (!id) return;
  marcarSessaoLida(id, false);
  if (conversa && conversa.sessao === id) {
    conversa.focarCompositor();
    return;
  }
  if (conversa) conversa.fechar();
  origemConversa = origem || document.activeElement;
  estado.sessaoAberta = id;
  const raiz = $('conversa');
  raiz.hidden = false;
  $('palco').classList.add('com-conversa');
  document.body.classList.add('com-conversa');
  if (!largo()) document.documentElement.classList.add('trava-rolagem');
  conversa = new Conversa(id, raiz, {
    aoFechar: () => fecharSessao(true),
    aoFoco: () => {
      const ligado = $('palco').classList.toggle('foco');
      if (divisorChat) divisorChat.sincronizar();
      return ligado;
    },
    ao401: () => naoAutenticado(),
  });
  if (rascunho && rascunho.sessao === id && estado.eu && rascunho.pessoa === estado.eu.pessoa) {
    conversa.texto.value = rascunho.texto;
    rascunho = null;
  }
  conversa.abrir();
  if (divisorChat) {
    if (typeof requestAnimationFrame === 'function') requestAnimationFrame(() => divisorChat && divisorChat.sincronizar());
    else divisorChat.sincronizar();
  }
  emitir('sessao-aberta', id);
  atualizarUrl(push);
  if (!largo()) {
    const v = raiz.querySelector('[data-acao="voltar"]');
    if (v) v.focus();
  } else {
    conversa.focarCompositor();
  }
}

function fecharSessao(restaurarFoco, atualizarHistorico = restaurarFoco) {
  if (!conversa) return;
  conversa.fechar();
  conversa = null;
  estado.sessaoAberta = null;
  const raiz = $('conversa');
  raiz.hidden = true;
  raiz.replaceChildren();
  $('palco').classList.remove('com-conversa', 'foco');
  document.body.classList.remove('com-conversa');
  document.documentElement.classList.remove('trava-rolagem');
  if (divisorChat) divisorChat.sincronizar();
  emitir('sessao-aberta', null);
  if (estado.eu && atualizarHistorico) atualizarUrl(true);
  if (restaurarFoco && origemConversa) {
    const alvo = origemConversa.isConnected ? origemConversa : cartaoDaOrigem(origemConversa);
    if (alvo) alvo.focus();
  }
  origemConversa = null;
}

// ---------- Ações rápidas e Menu de Contexto (botão direito) ----------
function abrirConversaEmAba(sessaoId, { dividir = false } = {}) {
  if (!sessaoId || !abas) return;
  const s = estado.sessoes.get(sessaoId);
  const titulo = (s && (txt(s.titulo) || resumoPasta(s.pasta))) || sessaoId;
  abas.abrir({
    tipo: 'conversa',
    sessao: sessaoId,
    chave: `conversa:${sessaoId}`,
    titulo,
  }, { dividir: !!dividir, focar: true, persistir: true });
}

async function cancelarTurnoSessao(sessaoId) {
  if (!sessaoId || !podeEscrever()) return;
  if (conversa && conversa.sessao === sessaoId && typeof conversa.parar === 'function') {
    conversa.parar();
    return;
  }
  try {
    const r = await new Intencao().executar(`/api/v1/sessoes/${enc(sessaoId)}/parar`, { metodo: 'POST', corpo: {} });
    if (r && r.status === 202) avisar('Pedido de parada enviado à máquina.');
    else avisar('Turno cancelado.');
  } catch (e) {
    if (!(e instanceof ErroApi && e.status === 401)) avisar(`${mensagemAmigavel(e)} (${e.codigo || 'erro'})`, true);
  }
}

async function encerrarSessaoPorId(sessaoId) {
  if (!sessaoId || !podeEscrever()) return;
  if (conversa && conversa.sessao === sessaoId && typeof conversa.encerrarSessao === 'function') {
    conversa.encerrarSessao();
    return;
  }
  const ok = await confirmar({
    titulo: 'Encerrar conversa?',
    texto: 'A conversa será encerrada no nó. O histórico continua disponível em modo leitura.',
    rotuloOk: 'Encerrar conversa',
    perigo: true,
  });
  if (!ok) return;
  try {
    const r = await new Intencao().executar(`/api/v1/sessoes/${enc(sessaoId)}/fechar`, { metodo: 'POST', corpo: {} });
    if (r && r.status === 202) avisar('Comando aceito pelo nó; aguardando a conclusão ao vivo.');
    else {
      atualizarSessao(sessaoId, { estado: 'fechada' });
      avisar('Conversa encerrada.');
    }
  } catch (e) {
    if (!(e instanceof ErroApi && e.status === 401)) avisar(`${mensagemAmigavel(e)} (${e.codigo || 'erro'})`, true);
  }
}

function recarregarVista(vista) {
  if (vista === 'caixa' || vista === 'conversas') carregarSessoes();
  else if (vista === 'porti') { recarregarPendentes(); carregarOrqEstado(); }
  else if (vista === 'conexoes') carregarNos();
  else if (vista === 'apps') carregarApps();
  else if (['subir', 'equipe', 'agenda', 'conhecimento'].includes(vista)) carregarOrqEstado();
  else if (vista === 'ideias') emitir('ideias-recarregar');
  else if (vista === 'arquivos' && painelLat) painelLat.carregarArvore();
}

function ctxMenuContexto() {
  return {
    ehDesktopLargo: largo,
    emModoFoco: () => Boolean($('palco') && $('palco').classList.contains('foco')),
    temAbaConversa: (id) => Boolean(abas && abas.encontrarPorChave(`conversa:${id}`)),
    abrirSessao: (id) => abrirSessao(id, null, true),
    abrirEmAba: (id, op) => abrirConversaEmAba(id, op),
    alternarFixar: (id) => {
      const fix = alternarFixarSessao(id);
      avisar(fix ? 'Conversa fixada.' : 'Conversa desafixada.');
    },
    alternarNaoLida: (id) => {
      const nl = marcarSessaoLida(id, !sessaoNaoLida(id));
      avisar(nl ? 'Marcada como não lida.' : 'Marcada como lida.');
    },
    alternarFoco: () => {
      if (!conversa) return;
      const ligado = $('palco').classList.toggle('foco');
      const bt = $('conversa') && $('conversa').querySelector('[data-acao="foco"]');
      if (bt) bt.setAttribute('aria-pressed', ligado ? 'true' : 'false');
      if (divisorChat) divisorChat.sincronizar();
    },
    verPlano: () => conversa && conversa.dialogoPlano(),
    verContexto: () => conversa && conversa.dialogoContexto(),
    fecharPainelConversa: () => fecharSessao(true),
    cancelarTurno: (id) => cancelarTurnoSessao(id),
    encerrarSessao: (id) => encerrarSessaoPorId(id),
    rotaDaVista: (v) => ROTAS[v] || '',
    recarregarVista: (v) => recarregarVista(v),
    pedirAppNaCaixa: (aba) => abrirPedidoNaCaixa(`Sobre o app ${aba.titulo}: `),
    totalPaineis: () => (abas ? abas.paineis.length : 1),
    outroPainelId: (id) => {
      const outro = abas && abas.paineis.find((p) => p.id !== id);
      return outro ? outro.id : null;
    },
    estaMaximizado: (id) => Boolean(abas && abas.maximizadoId === id),
    ativarAba: (abaId, painelId) => abas && abas.ativar(abaId, painelId, true),
    moverAba: (abaId, destId) => abas && abas.moverAba(abaId, destId, null),
    dividirPainel: (dir) => abas && abas.dividirPainel(dir),
    alternarMaximizar: (painelId) => abas && abas.alternarMaximizarPainel(painelId),
    alternarRecolher: (painelId) => abas && abas.alternarRecolherPainel(painelId),
    fecharAba: (abaId) => abas && abas.fechar(abaId),
    fecharOutras: (abaId) => abas && abas.fecharOutras(abaId),
    fecharADireita: (abaId) => abas && abas.fecharADireita(abaId),
    fecharPainel: (painelId) => abas && abas.fecharPainel(painelId),
    navegar: (v, op) => {
      if (conversa && !largo()) fecharSessao(false);
      navegar(v, true, null, op);
    },
    abrirApp: (app, div) => abrirApp(app, div),
    irNovoPedido: () => irNovoPedido(),
    novaConversa: () => abrirDialogoNovaSessao(),
    novaAba: () => abas && abas.abrir({ tipo: 'nova', titulo: 'Nova aba' }),
    abrirPainelLat: (modo) => {
      if (!painelLat) return;
      painelLat.definirModo(painelLat.modo === modo ? 'fechado' : modo);
      if (sidebar) sidebar.marcarAtiva(estado.vista, painelLat.modo);
    },
    parearMaquina: () => iniciarPareamento(),
  };
}

function fecharPopoversParaContexto() {
  fecharPopMaquinas();
  fecharMenuPessoa();
  if (sidebar && typeof sidebar.fecharMenuArea === 'function') sidebar.fecharMenuArea();
  if (conversa && typeof conversa.fecharMenu === 'function') conversa.fecharMenu();
}

function abrirMenuDaAba(aba, painel, evento, ancora) {
  const pt = evento ? { clientX: evento.clientX, clientY: evento.clientY } : null;
  const ger = estado.geracaoArea;
  fecharPopoversParaContexto();
  garantirMenuContexto().then((m) => {
    if (!logado() || !geracaoValida(ger)) return;
    m.abrirMenuAlvoCasca({ kind: 'aba', aba, painel }, ctxMenuContexto(), pt, ancora);
  });
}

const SEL_MENU_CASCA = '.aba-nav[data-aba-id], .abas-pop-ir[data-aba-id], .folha-aba-bt[data-aba-id], #conversa .conv-topo, [data-sessao], #bt-nova-aba, #bt-mob-nova, .rail-app-item[data-app-slug], .rail-item[data-vista], .mob-nav-bt[data-mob-vista], #bt-lat-conversas, #bt-lat-arquivos, #bt-nos-topo, #bt-sino';

function tratarMenuContextoCasca(e, alvoExplicito = null) {
  if (!logado()) return false;
  const bruto = alvoExplicito || e.target;
  const alvo = bruto && bruto.nodeType === 3 ? bruto.parentElement : bruto;
  if (!alvo || typeof alvo.closest !== 'function') return false;
  if (alvo.closest('input, textarea, select, [contenteditable="true"], .menu-ctx, .menu')) return false;
  if (!alvo.closest(SEL_MENU_CASCA)) return false;
  e.preventDefault();
  fecharPopoversParaContexto();
  const pt = { clientX: e.clientX, clientY: e.clientY };
  const ger = estado.geracaoArea;
  garantirMenuContexto().then((m) => {
    if (!logado() || !geracaoValida(ger)) return;
    m.resolverEAbrirMenuCasca(alvo, pt, { abas, vistasLista: VISTAS, rotulosVistas: ROTULOS_VISTAS, ctx: ctxMenuContexto() });
  });
  return true;
}

// ---------- Paleta Ctrl K (lazy/busca.js) ----------
let buscaMod = null;
async function abrirBusca(tudo) {
  if (document.querySelector('dialog[open]')) return;
  fecharMenuContexto(false);
  fecharPopMaquinas();
  fecharMenuPessoa();
  if (sidebar) sidebar.fecharGaveta();
  buscaMod = buscaMod || await import('./lazy/busca.js');
  if (!logado() || document.querySelector('dialog[open]')) return;
  buscaMod.abrirDialogoBusca({
    abas, vistas, painelLat, sidebar,
    temaEfetivo, alternarTemaClaroEscuro,
    irNovoPedido, abrirEspacos, iniciarPareamento,
    trocarArea, navegar, abrirSessao,
    fecharSessaoMovel: () => { if (conversa && !largo()) fecharSessao(false); },
    rotulosVistas: ROTULOS_VISTAS, rotas: ROTAS, vistasLista: VISTAS,
    ancoraBusca: $('bt-busca'), tudo: tudo === true,
  });
}

// ---------- Popover de Máquinas & Menu da Pessoa ----------
function fecharPopMaquinas(focar) {
  const pop = $('pop-maquinas');
  if (!pop || pop.hidden) return;
  pop.hidden = true;
  $('bt-nos-topo').setAttribute('aria-expanded', 'false');
  if (focar) $('bt-nos-topo').focus();
}

function renderPopMaquinas() {
  const pop = $('pop-maquinas');
  if (!pop) return;
  const itens = estado.nos.map((n) => {
    const st = txt(n.estado_conexao, 'desconectado');
    const pode = souDonoOuAutorizado(n) && st === 'conectado';
    return h('li.pop-maq-item',
      h('div.pop-maq-info',
        h('span', { classe: `led estado-${st}`, 'aria-hidden': 'true' }),
        h('div',
          h('div.pop-maq-nome', txt(n.maquina) || txt(n.no)),
          h('div.apoio', `${ROTULO_CONEXAO[st] || st} · dono: ${txt(n.dono, '—')}`),
        ),
      ),
      pode
        ? botao('Abrir conversa', { classe: 'pequeno' }, () => { fecharPopMaquinas(); abrirDialogoNovaSessao(n.no); })
        : null,
    );
  });
  limpar(pop,
    h('div.pop-cab', h('strong', 'Máquinas'), h('span.apoio', `${estado.nos.filter((n) => n.estado_conexao === 'conectado').length} de ${estado.nos.length} online`)),
    itens.length ? h('ul.pop-maq-lista', itens) : h('p.apoio.pop-vazio', 'Nenhuma máquina pareada ainda.'),
    h('div.pop-acoes',
      botao('Abrir Máquinas', { classe: 'pequeno' }, () => { fecharPopMaquinas(); navegar('conexoes', true, 'servidores'); }),
      estado.eu && estado.eu.tipo_ator === 'pessoa'
        ? botao('Parear máquina', { classe: 'primario pequeno' }, () => { fecharPopMaquinas(); iniciarPareamento(); })
        : null,
    ),
  );
}

function fecharMenuPessoa(focar) {
  const m = $('menu-pessoa');
  if (!m || m.hidden) return;
  m.hidden = true;
  $('bt-pessoa').setAttribute('aria-expanded', 'false');
  if (focar) $('bt-pessoa').focus();
}

function atualizarIndicadorNos() {
  const total = estado.nos.length;
  const con = estado.nos.filter((n) => n.estado_conexao === 'conectado').length;
  $('nos-longo').textContent = `${con} de ${total} máquinas`;
  $('nos-curto').textContent = `${con}/${total}`;
  const classeLed = con > 0 ? 'estado-conectado' : total > 0 ? 'estado-esperando_permissao' : 'estado-desconectado';
  $('led-nos').className = `led ${classeLed}`;
  $('bt-nos-topo').setAttribute('aria-label', `${con} de ${total} máquinas conectadas. Abrir resumo de máquinas`);
  if (!$('pop-maquinas').hidden) renderPopMaquinas();
}

let porTiN3a = false;
function ligarPorTiN3a() {
  porTiN3a = true;
  if (vistas) import('./lazy/n3a-porti.js').then((m) => vistas && m.ligar(vistas.porti), () => {});
}

// ---------- Montagem das vistas iniciais ----------
function montarVistasBase() {
  vistas = {
    caixa: new VistaCaixa($('vista-caixa'), {
      aoRecarregar: () => carregarSessoes(),
      aoIrMaquinas: () => navegar('conexoes', true, 'servidores'),
      aoParear: () => iniciarPareamento(),
      aoVerConversas: () => navegar('conversas'),
    }),
    porti: new VistaPorTi($('vista-porti'), { aoRecarregar: () => recarregarPendentes() }),
    conversas: new VistaConversas($('vista-conversas'), { aoRecarregar: () => carregarSessoes(), aoNova: () => abrirDialogoNovaSessao() }),
  };
  for (const v of Object.values(vistas)) v.render();
}

function prepararCasca() {
  prepararTema();
  prepararTecladoVirtual();

  divisorChat = montarDivisorChat({
    palco: $('palco'),
    divisor: $('divisor-chat'),
    conversaEl: $('conversa'),
    ehLargo: largo,
  });

  sidebar = new Sidebar({
    aoNavegar: (v, sub) => navegar(v, true, sub || null),
    aoTrocarArea: (id) => trocarArea(id),
    aoNovaArea: () => navegar('config', true, 'areas'),
    aoGerenciarAreas: () => navegar('config', true, 'areas'),
    aoAbrirApp: (app) => abrirApp(app),
    aoLancarApps: () => navegar('apps', true, 'apps'),
    aoAlternarPainelLat: (modo) => {
      if (painelLat) painelLat.alternar(modo);
      if (sidebar) sidebar.marcarAtiva(estado.vista, painelLat ? painelLat.modo : 'fechado');
    },
    aoNovoPedido: () => irNovoPedido(),
    aoBusca: () => abrirBusca(),
    aoTema: () => alternarTemaClaroEscuro(),
    aoAbrirAbasMobile: () => abas && abas.abrirFolhaMobile(),
    aoNovaAba: () => abas && abas.abrir({ tipo: 'nova', titulo: 'Nova aba' }),
  });

  painelLat = new PainelLateral({
    aoAbrirSessao: (s, orig) => abrirSessao(s, orig),
    aoAbrirArquivo: (it, opc) => abrirArquivoVps(it, opc),
    aoCitarArquivo: (cam) => citarArquivoNaConversa(cam),
    aoMudarModo: (m) => { if (sidebar) sidebar.marcarAtiva(estado.vista, m); },
  });

  abas = new GerenciadorAbas({
    aoAtivar: (aba, painel, push) => ativarVistaNaAba(aba, painel, push),
    aoAbrirConversa: (s) => abrirSessao(s, null, true),
    aoFecharConversa: () => fecharSessao(false),
    aoPedirAppNaCaixa: (aba) => abrirPedidoNaCaixa(`Sobre o app ${aba.titulo}: `),
    aoMudarContagem: (n) => { if (sidebar) sidebar.atualizarContadorAbas(n); },
    aoMontarArquivo: (aba, box) => montarVisualizadorNaAba(aba, box),
    aoDesmontarArquivo: (abaId) => desmontarVisualizadorAba(abaId),
    aoMontarDinamico: montarDinamicoNaAba,
    aoDesmontarDinamico: desmontarDinamicoAba,
    aoSoltarArquivo: (arq) => abrirArquivoVps(arq, { push: true }),
    aoMenuContextoAba: (aba, painel, e, el) => abrirMenuDaAba(aba, painel, e, el),
    obterElementoVista: (v) => $(`vista-${v}`),
    ehDesktopLargo: largo,
  });

  // Liga botões da rail esquerda
  for (const v of VISTAS) {
    const bt = $(`aba-${v}`);
    if (!bt) continue;
    bt.addEventListener('click', (e) => {
      if (v === 'arquivos' && !e.altKey && largo()) {
        painelLat.alternar('arquivos');
        sidebar.marcarAtiva(estado.vista, painelLat.modo);
        return;
      }
      if (conversa && !largo()) fecharSessao(false);
      navegar(v, true, null, { dividir: e.altKey });
    });
  }

  $('bt-busca').addEventListener('click', abrirBusca);
  if ($('bt-espacos')) $('bt-espacos').addEventListener('click', () => { if (sidebar) sidebar.fecharGaveta(); abrirEspacos(); });
  $('bt-nos-topo').addEventListener('click', () => {
    const pop = $('pop-maquinas');
    const abrir = pop.hidden;
    fecharMenuPessoa();
    if (abrir) {
      renderPopMaquinas();
      pop.hidden = false;
      $('bt-nos-topo').setAttribute('aria-expanded', 'true');
      const primeiro = pop.querySelector('button');
      if (primeiro) primeiro.focus();
    } else fecharPopMaquinas();
  });
  $('marca').addEventListener('click', (e) => {
    e.preventDefault();
    if (conversa && !largo()) fecharSessao(false);
    navegar('caixa');
  });
  $('bt-pessoa').addEventListener('click', () => {
    const abrir = $('menu-pessoa').hidden;
    fecharPopMaquinas();
    $('menu-pessoa').hidden = !abrir;
    $('bt-pessoa').setAttribute('aria-expanded', abrir ? 'true' : 'false');
    if (abrir) $('bt-conta-menu').focus();
  });
  $('bt-conta-menu').addEventListener('click', () => {
    fecharMenuPessoa();
    if (conversa && !largo()) fecharSessao(false);
    navegar('config', true, 'conta');
  });
  $('bt-sair').addEventListener('click', sair);

  // Menu de contexto (botão direito + Shift+F10 / ContextMenu) nas abas, conversas e botões da casca
  const cascaEl = $('casca');
  if (cascaEl) {
    cascaEl.addEventListener('contextmenu', (e) => tratarMenuContextoCasca(e));
    cascaEl.addEventListener('keydown', (e) => {
      if (e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) tratarMenuContextoCasca(e, document.activeElement);
    });
  }

  document.addEventListener('pointerdown', (e) => {
    if (!$('menu-pessoa').hidden && !e.target.closest('.pessoa')) fecharMenuPessoa();
    if (!$('pop-maquinas').hidden && !e.target.closest('.topo-maq-wrap')) fecharPopMaquinas();
  });

  document.addEventListener('keydown', (e) => {
    if (!estado.eu) return;
    // Suprime atalhos globais quando o foco está no terminal ou no navegador em Assumir (UX §3.4)
    const tgt = e.target;
    if (tgt && typeof tgt.closest === 'function' && (tgt.closest('.term-saida, .term-input') || (tgt.classList && tgt.classList.contains('nav-tela') && tgt.closest('[data-nav-modo="assumir"]')))) {
      return;
    }
    const mod = (e.ctrlKey || e.metaKey) && !e.altKey;
    if (mod && (e.key === 'k' || e.key === 'K')) { e.preventDefault(); abrirBusca(e.shiftKey); return; }
    if (mod && (e.key === 'b' || e.key === 'B')) { e.preventDefault(); sidebar.alternarRail(); return; }
    if (mod && e.key === '\\') { e.preventDefault(); painelLat.alternar('conversas'); return; }
    if (mod && (e.key === 'j' || e.key === 'J')) { e.preventDefault(); navegar('apps'); return; }

    // Atalhos Alt+* estilo navegador (sem conflito com browser/inputs)
    const emCampo = e.target && /^(INPUT|TEXTAREA|SELECT)$/.test(e.target.tagName);
    if (e.altKey && !e.ctrlKey && !e.metaKey && !emCampo) {
      const k = e.key.toLowerCase();
      if (k === 'n') { e.preventDefault(); irNovoPedido(); return; }
      if (k === 't') { e.preventDefault(); abas.abrir({ tipo: 'nova', titulo: 'Nova aba' }); return; }
      if (k === 'w') { const a = abas.abaAtiva(); if (a) { e.preventDefault(); abas.fechar(a.id); } return; }
      if (k === '\\' && largo()) { e.preventDefault(); abas.dividirPainel('h'); return; }
      if (k === '[') { e.preventDefault(); abas.navegarRelativo(-1); return; }
      if (k === ']') { e.preventDefault(); abas.navegarRelativo(1); return; }
      if (/^[1-9]$/.test(k)) { e.preventDefault(); abas.navegarIndice(Number(k)); return; }
    }

    if (e.key !== 'Escape' || e.defaultPrevented) return;
    if (menuContextoAberto()) { fecharMenuContexto(true); return; }
    if (document.querySelector('dialog[open]')) return;
    if (abas && abas.folha && !abas.folha.hidden) { abas.fecharFolhaMobile(true); return; }
    if (abas && abas.popListaAberto) { abas.fecharPopLista(); return; }
    if (sidebar && sidebar.menuArea && !sidebar.menuArea.hidden) { sidebar.fecharMenuArea(true); return; }
    if (sidebar && sidebar.gavetaAberta) { sidebar.fecharGaveta(true); return; }
    if (!$('pop-maquinas').hidden) { fecharPopMaquinas(true); return; }
    if (!$('menu-pessoa').hidden) { fecharMenuPessoa(true); return; }
    if (conversa && conversa.menuAberto()) { conversa.fecharMenu(true); return; }
    if (conversa && !largo()) fecharSessao(true);
  });

  window.addEventListener('popstate', () => {
    if (!estado.eu) return;
    const r = rotaAtual();
    // B-7: o histórico guarda conversas de outras áreas; só reabre a que está na lista da área ativa.
    if (r.sessao && !ehSoApps() && sessaoDaAreaAtiva(r.sessao)) abrirSessao(r.sessao, null, false);
    else if (r.sessao) {
      fecharSessao(false);
      navegar(estado.vista || 'caixa', false);
      atualizarUrl(false);
    } else if (r.caminho && !ehSoApps()) {
      fecharSessao(false);
      abrirArquivoVps(r.caminho, { linha: r.linha || null, push: false });
    } else {
      fecharSessao(false);
      navegar(r.vista, false, r.subvista);
    }
  });

  if (typeof document !== 'undefined') {
    document.addEventListener('visibilitychange', () => {
      if (!document.hidden && logado()) emitir('tela-visivel');
    });
  }

  if (typeof matchMedia === 'function') {
    const mq = matchMedia('(min-width: 1280px)');
    const ajustar = () => {
      if (conversa && !mq.matches) document.documentElement.classList.add('trava-rolagem');
      else document.documentElement.classList.remove('trava-rolagem');
      if (divisorChat) divisorChat.sincronizar();
      if (abas) abas.render();
    };
    if (mq.addEventListener) mq.addEventListener('change', ajustar);
  }

  ouvir('abrir-sessao', ({ sessao, origem, emAba, dividir }) => (emAba ? abrirConversaEmAba(sessao, { dividir }) : abrirSessao(sessao, origem)));
  ouvir('contador', () => { if (sidebar) sidebar.atualizarBadges(); });
  ouvir('nos-lista', atualizarIndicadorNos);
  ouvir('navegar', (x) => navegar(x.vista, true, x.subvista || null));
  ouvir('espacos', () => import('./lazy/n3a-espacos.js').then((m) => m.abrir(abas)));
  aoReceber401(() => naoAutenticado());
  setTimeout(() => {
    ligarPorTiN3a();
    import('./lazy/n3a-pwa.js').then((m) => m.iniciarPwa(), () => {});
  }, estado.vista === 'porti' ? 0 : 1200);
}

async function iniciar() {
  prepararCasca();
  if (window.Capacitor || window.__TAURI_INTERNALS__) await import('./lazy/nativo.js').then((m) => m.iniciarNativo(), () => {});
  // App Mobile/Desktop: token Bearer em memória
  if (typeof window !== 'undefined' && window.orquestradorNativo && typeof window.orquestradorNativo.obterToken === 'function') {
    try {
      const tok = await window.orquestradorNativo.obterToken();
      if (tok) definirToken(tok);
    } catch { /* segue com cookie */ }
  }
  try {
    const { dados } = await api.atual();
    entrar(dados);
  } catch (e) {
    if (e instanceof ErroApi && e.status === 401) {
      mostrarAcesso();
      return;
    }
    const ini = $('inicial');
    ini.removeAttribute('aria-busy');
    limpar(ini, blocoErro(e, () => location.reload()));
  }
}

if (typeof document !== 'undefined' && $('casca')) iniciar();

export {
  carregarPareamentos,
  carregarNos,
  carregarAreas,
  trocarArea,
  iniciarFluxoGlobal,
  pararFluxoGlobal,
  tratarErroFatalFluxoGlobal,
  avisar,
  aplicarGlobal,
  urlFluxoGlobal,
  rotaAtual,
  caminhoArquivoValido,
  SECOES_CONFIG_URL,
  CHAT_LARG_MIN,
  CHAT_LARG_MAX,
  CHAT_LARG_PADRAO,
  DIVISOR_LARG_PX,
  validarLarguraChat,
  limitarLarguraChat,
  faixaEfetivaChat,
  sessaoDaUrlPodeAbrir,
  calcularLarguraChatPx,
  montarDivisorChat,
};
