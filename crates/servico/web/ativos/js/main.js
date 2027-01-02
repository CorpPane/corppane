// Casca do Orquestrador.

import { h, botao, limpar } from './dom.js';
import { api, Intencao, definirToken, aoReceber401, aoReconectando, ErroApi, mensagemAmigavel, ehIndisponivel, enc, ehErroImportModulo } from './api.js';
import { Fluxo } from './sse.js';
import {
  estado, ouvir, emitir, limparEstado, limparArmazenamentoSessao,
  registrarPermissao, permissaoDeEvento, encerrarPermissao,
  contarPendentes, contarAtencaoCaixa, atualizarSessao, atualizarEquipeSessao,
  souDonoOuAutorizado, normalizarAreas, iniciarTrocaArea, sinalAreaAtual, geracaoValida,
  lerPref, salvarPref, removerPref, ehSoApps, logado, aindaValido,
  eventoDeOutraArea, sessaoDaAreaAtiva, podeEscrever, souAdmin,
  carregarPrefsConversas, alternarFixarSessao, marcarSessaoLida, sessaoNaoLida, rotuloNo,
} from './estado.js';
import { recarregarPendentes } from './permissao.js';
import { Conversa, blocoErro } from './conversa.js';
import { resolverRaizSessaoId } from './multiAgente.js';
import { VistaCaixa } from './caixa.js';
import { cartaoDaOrigem, camposConta } from './vistas.js';
import { Sidebar } from './sidebar.js';
import { GerenciadorAbas, ROTULOS_VISTAS, validarOrigemAppIsolado } from './abas.js';
import { confirmar, avisar } from './dialogos.js';
let menuCtxMod = null;
const garantirMenuContexto = async () => (menuCtxMod ||= await imp(import('./lazy/menuContexto.js')));
const fecharMenuContexto = (r = false) => menuCtxMod?.fecharMenuContexto(r);
const menuContextoAberto = () => Boolean(menuCtxMod?.menuContextoAberto());
import { repintarTodos } from './avatar.js';
import { ROTULO_CONEXAO, txt, resumoPasta, PRODUTO } from './util.js';

const $ = (id) => document.getElementById(id);
const linkMod = (e) => !!(e && (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey));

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

const SECOES_CONFIG_URL = ['conta', 'pessoas', 'avisos', 'agentes', 'trabalho', 'filtros-revisao', 'ditado', 'empresa', 'instalacao', 'rede', 'meu-uso-rede', 'atualizacoes', 'areas', 'aparencia', 'ajuda', 'sobre'];

const ICONE = new URL('../icone.svg', import.meta.url).pathname;

let conversa = null;
let divisorChat = null;
let sidebar = null;
let abas = null;
let painelLat = null;
let origemConversa = null;
let fluxoGlobal = null;
let vistas = null;
let rascunho = null;
let seqTrocaArea = 0;
let seqAbaDin = 0;
let arqVisMod = null;
let palcoMod = null;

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
    try { window.orquestradorNativo.definirTema(efetivo); } catch {}
  }
  if (palcoMod) palcoMod.enviarTemaParaIframes(pref);
  repintarTodos();
}

function trocarVistaSuave(fn) {
  const reduz = typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;
  if (!reduz && typeof document !== 'undefined' && typeof document.startViewTransition === 'function') {
    let rodou = false;
    try {
      return document.startViewTransition(() => { rodou = true; fn(); });
    } catch {
      if (rodou) return undefined;
    }
  }
  return fn();
}

function definirPreferenciaTema(pref) {
  if (pref === 'claro' || pref === 'escuro') salvarPref('portal.tema', pref);
  else removerPref('portal.tema');
  trocarVistaSuave(() => aplicarTema(pref));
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

function abrirTelaAcesso() {
  if ($('inicial')) $('inicial').hidden = true;
  if ($('casca')) $('casca').hidden = true;
  const cx = $('acesso');
  if (cx) cx.hidden = false;
  return cx;
}

function mostrarAcesso(mensagem) {
  const caixa = abrirTelaAcesso();
  const alerta = h('div.alerta', { role: 'alert', hidden: !mensagem }, mensagem || '');
  const { pessoa, senha } = camposConta();
  senha.id = 'acesso-senha';
  const btOlho = botao('', {
    classe: 'fantasma pequeno icone acesso-olho',
    icone: 'olho',
    rotuloAria: 'Mostrar senha',
    'aria-pressed': 'false',
    title: 'Mostrar senha',
    'data-acao': 'acesso-olho',
  }, () => {
    const ver = (senha.type || senha.getAttribute('type')) === 'password';
    const tipo = ver ? 'text' : 'password';
    senha.type = tipo;
    senha.setAttribute('type', tipo);
    btOlho.setAttribute('aria-pressed', ver ? 'true' : 'false');
    btOlho.setAttribute('aria-label', ver ? 'Ocultar senha' : 'Mostrar senha');
    btOlho.setAttribute('title', ver ? 'Ocultar senha' : 'Mostrar senha');
  });
  const btEntrar = botao('Entrar', { classe: 'primario', tipo: 'submit' });
  const form = h('form.form-grade', { 'aria-label': 'Entrar com conta' },
    h('label.rotulo', 'Pessoa', pessoa),
    h('div.acesso-senha', h('label.rotulo', { for: 'acesso-senha' }, 'Senha'), h('div.acesso-campo-senha', senha, btOlho)),
    btEntrar,
  );
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    btEntrar.setAttribute('aria-busy', 'true');
    btEntrar.disabled = true;
    try {
      const m = await imp(import('./lazy/login-dois-passos.js'));
      if (m) await m.entrar(form, alerta, pessoa, senha, btEntrar, iniciarSessaoWeb);
    } finally {
      btEntrar.removeAttribute('aria-busy');
      btEntrar.disabled = false;
    }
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
    h('h1', { id: 'acesso-tit' }, `Entrar no ${PRODUTO}`),
    h('p.texto-2', 'Entre para acompanhar pedidos, permissões e máquinas.'),
    alerta,
    form,
    h('details.acesso-tec', h('summary', 'Acesso técnico'), formToken),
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

function mostrar2faPendente() {
  const cx = abrirTelaAcesso();
  if (!cx) return;
  limpar(cx, h('section.cartao.acesso-caixa', { 'data-2fa-obrigatorio': '1' },
    h('div.alerta', { role: 'status', 'data-banner': '2fa-obrigatorio' }, '2FA obrigatório.'),
    botao('Sair', { classe: 'fantasma', 'data-acao': 'sair-2fa-obrigatorio' }, sair)));
  import('./lazy/n4t-config-a.js').then((m) => {
    if (estado.eu?.dois_fatores_pendente && !cx.hidden) m.montarFluxo2faObrigatorio(cx, { aoConcluir: iniciarSessaoWeb, aoSair: sair, icone: ICONE, produto: PRODUTO });
  }, () => {});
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
    dois_fatores_pendente: !!eu.dois_fatores_pendente,
  };
  if (eu.dois_fatores_pendente === true) return mostrar2faPendente();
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
  if (r.rascunhoId && !ehSoApps()) garantirPalcoMod().then((m) => m?.consumirRascunhoDaUrl(r.rascunhoId, { aoAplicarRascunho: aplicarRascunhoDeApp }));
  else if (!ehSoApps() && capAtiva('apps')) garantirPalcoMod().then((m) => m?.carregarTelasApps());
  if (rascunho && rascunho.pessoa !== estado.eu.pessoa) rascunho = null;
}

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
  rascunho = null;
  encerrarSessaoNaTela();
  try { await api.sair(); } catch {}
  definirToken(null);
  mostrarAcesso();
}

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
  } catch {}
}

async function carregarAreas() {
  if (!logado()) return null;
  const ger = estado.geracaoArea;
  try {
    const { dados } = await api.areas(false, sinalAreaAtual());
    if (!aindaValido(ger)) return null;
    const lista = Array.isArray(dados.areas) ? dados.areas : Array.isArray(dados) ? dados : null;
    if (lista) {
      estado.areas = lista.length ? normalizarAreas(lista, estado.areaAtiva, estado.areas) : [];
      emitir('areas-lista');
      return estado.areas;
    }
  } catch (e) {
    if (e && e.name === 'AbortError') return null;
  }
  return null;
}

let orqVoo, orqP, orqAg, nosAg;
const agendar = (t, fn) => { clearTimeout(t); return setTimeout(fn, 250); };

async function carregarOrqEstado() {
  if (!logado() || ehSoApps()) return;
  const area = estado.areaAtiva, ger = estado.geracaoArea;
  if (orqVoo === ger) return void (orqP = 1);
  clearTimeout(orqAg); orqVoo = ger; orqP = 0;
  try {
    const r = await api.orqEstado(area, '', '', sinalAreaAtual());
    const { dados } = r;
    if (!aindaValido(ger, area)) return;

    if (dados === estado.orqEstado && dados.duvidas === estado.orqDuvidas && estado.orqDisponivel) return;
    const mudou = r.mudou instanceof Set ? r.mudou : new Set(Object.keys(dados || {}));
    try { Object.defineProperty(dados, 'mudou', { value: mudou, configurable: true, enumerable: false }); } catch {}
    estado.orqEstado = dados;
    estado.orqMudou = mudou;
    estado.orqDisponivel = true;
    estado.orqDuvidas = Array.isArray(dados.duvidas) ? dados.duvidas : [];
    estado.orqAvisos = Array.isArray(dados.avisos) ? dados.avisos : [];
    emitir('orq-estado', dados);
    emitir('orq-delta', { dados, mudou });
    emitir('contador', contarPendentes());
  } catch (e) {
    if (e?.name === 'AbortError' || !aindaValido(ger, area)) return;
    if (ehIndisponivel(e)) estado.orqDisponivel = false;
  } finally {
    if (orqVoo === ger) orqVoo = 0;
    if (orqP && aindaValido(ger, area)) orqAg = agendar(orqAg, carregarOrqEstado);
  }
}

async function carregarApps() {
  if (!logado()) return;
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
    const { dados } = await api.sessoes(area, sinalAreaAtual(), { limite: 100 });
    if (!aindaValido(ger, area)) return;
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
    estado.sessoesCursor = dados.proximo_cursor || null;
    estado.sessoesOcultasTotal = Number(dados.ocultas_total) || 0;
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
  if (!inicial || !estado.areas.length || (souAdmin() && !estado.areas.some((a) => a.caminho))) carregarAreas();
  if (!ehSoApps()) {
    const ger = estado.geracaoArea;
    carregarSessoes().then(() => { if (aindaValido(ger)) recarregarPendentes(); });
    carregarNos();
    carregarOrqEstado();
    import('./lazy/n4t-faixa-cota.js').catch(() => {});
    import('./lazy/login-cli.js').catch(() => {});
  }
  carregarApps();
  if (souAdmin()) import('./lazy/n4t-faixa-rede.js').catch(() => {});
}

async function trocarArea(novaAreaId) {
  if (!logado() || !novaAreaId || novaAreaId === estado.areaAtiva) return false;
  const seq = ++seqTrocaArea;
  const gerAntes = estado.geracaoArea;
  const sinal = sinalAreaAtual();

  try {
    try { await api.definirAreaAtiva(novaAreaId, sinal); }
    catch (e) {
      if (seq !== seqTrocaArea || !aindaValido(gerAntes)) return false;
      if (!ehIndisponivel(e)) throw e;
      try { await api.orqDefinirArea(novaAreaId, sinal); }
      catch (e2) { if (!ehIndisponivel(e2)) throw e2; }
    }
  } catch (e) {
    if (seq !== seqTrocaArea || !aindaValido(gerAntes) || e?.name === 'AbortError' || (e instanceof ErroApi && e.status === 401)) return false;
    avisar(mensagemAmigavel(e), 'erro');
    carregarAreas();
    return false;
  }
  if (seq !== seqTrocaArea || !aindaValido(gerAntes)) return false;

  abas?.salvar();
  fecharSessao(false);
  limparVisualizadoresArquivo();
  limparModulosOnda3(false);
  abas?.limparTudoParaTroca();
  iniciarTrocaArea(novaAreaId);
  // reabre fluxo SSE na nova area
  iniciarFluxoGlobal();
  carregarPrefsConversas(novaAreaId);
  abas?.restaurarParaArea(novaAreaId, null);
  sidebar?.renderArea();
  carregarTudo();
  return true;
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

  if (n === 'area.alterada' || n === 'area.ativa') return carregarAreas();
  if (!s) emitir('n4t-evento', { nome: n, dados: d });
  if (n === 'arquivo.alterado') {
    if (!d.area || d.area === estado.areaAtiva) emitir('arquivo-alterado', d);
    return;
  }
  if (n === 'tela.abrir_arquivo') {
    if ((!d.area || d.area === estado.areaAtiva) && caminhoArquivoValido(d.caminho)) abrirArquivoVps(d.caminho, { linha: d.linha || null, dividir: !!d.ao_lado, push: true });
    return;
  }
  if (n === 'orq.atualizado' || n === 'agenda.evento' || n === 'agenda.execucao' || n === 'subir.entrega') {
    orqAg = agendar(orqAg, carregarOrqEstado);
    if (n.startsWith('agenda.')) emitir('agenda-evento', { nome: n, dados: d });
    return;
  }
  if (n === 'navegador.estado' || n === 'navegador.ajuda') return palcoMod?.notificarEventoOnda3(n, d);
  if (n === 'app.estado') return carregarApps();
  if (n === 'equipe.atualizada' && typeof d.sessao === 'string' && d.equipe && typeof d.equipe === 'object') return atualizarEquipeSessao(d.sessao, d.equipe);
  if (n === 'gasto.atualizado' && typeof d.sessao === 'string' && d.gasto && typeof d.gasto === 'object') {
    if (!eventoDeOutraArea(d.sessao, d)) atualizarSessao(d.sessao, { gasto: d.gasto });
    return;
  }
  if (n === 'conta.estado' && !s) return emitir('conta-estado', d);
  if (n === 'limite.troca_aplicada' && typeof d.sessao_anterior === 'string' && typeof d.sessao_id === 'string' && d.sessao_anterior !== d.sessao_id) {
    const ant = d.sessao_anterior;
    const nova = d.sessao_id;
    const infoAnt = estado.sessoes.get(ant) || {};
    atualizarSessao(ant, { estado: 'fechada', substituida_por: nova });
    const tit = (typeof d.titulo === 'string' && d.titulo.trim()) || txt(infoAnt.titulo) || '';
    const parcialNova = { continuacao_de: ant };
    if (typeof d.provedor === 'string' && d.provedor) parcialNova.agente = d.provedor;
    if (typeof d.modelo === 'string' && d.modelo) parcialNova.modelo = d.modelo;
    if (tit) parcialNova.titulo = tit;
    if (infoAnt.pasta) parcialNova.pasta = infoAnt.pasta;
    if (infoAnt.no) parcialNova.no = infoAnt.no;
    if (!estado.sessoes.has(nova)) parcialNova.estado = 'rodando';
    atualizarSessao(nova, parcialNova);
    const achouAnt = abas && abas.encontrarPorChave(`conversa:${ant}`);
    const estavaAtivaNaAba = !!(achouAnt && achouAnt.painel && achouAnt.painel.ativaId === achouAnt.aba.id);
    if (achouAnt) {
      const sNova = estado.sessoes.get(nova);
      const titNova = (sNova && (txt(sNova.titulo) || resumoPasta(sNova.pasta))) || nova;
      abas.abrir({
        tipo: 'conversa',
        sessao: nova,
        chave: `conversa:${nova}`,
        titulo: titNova,
      }, { dividir: false, focar: estavaAtivaNaAba, persistir: true });
      abas.fechar(achouAnt.aba.id, { forcar: true });
      if (estavaAtivaNaAba) {
        avisar(`Limite atingido — continuando automaticamente em ${txt(d.modelo) || txt(d.provedor) || 'outro modelo'}.`);
      }
    } else if (estado.sessaoAberta === ant) {
      abrirSessao(nova, null, false);
      avisar(`Limite atingido — continuando automaticamente em ${txt(d.modelo) || txt(d.provedor) || 'outro modelo'}.`);
    }
    carregarSessoes();
    return;
  }
  if (/^(por_ti|pergunta)\./.test(n)) emitir('n3a-porti', env);
  if (s) {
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
    sidebar?.atualizarBadges();
  }
  if (n === 'permissao.pedida' && s) registrarPermissao(permissaoDeEvento(env));
  else if (n === 'permissao.encerrada' && typeof d.pedido === 'string') encerrarPermissao(d.pedido, d.motivo, { opcao: d.opcao, tipo_opcao: d.tipo_opcao, quem: d.quem });
  if (!s && (n.startsWith('no.') || n.startsWith('pareamento') || n === 'aguardando_confirmacao')) {
    if (n.startsWith('pareamento') || n === 'aguardando_confirmacao') estado.pareamentoAoVivo = true;
    nosAg = agendar(nosAg, carregarNos);
  }
}

function urlFluxoGlobal(area = estado.areaAtiva) {
  return `/api/v1/fluxo?area=${enc(area || 'trabalho')}`;
}

const rec = { fluxo: false, api: false };
function desenharFaixaGlobal() {
  if (typeof document === 'undefined') return;
  const fg = $('faixa-global');
  if (fg) {
    fg.hidden = !(rec.fluxo || rec.api);
    fg.textContent = rec.api ? 'Reconectando…' : 'Reconectando às atualizações ao vivo…';
  }
  const ini = $('inicial');
  const av = ini?.querySelector?.('.inicial-reconectando');
  if (rec.api && ini?.querySelector && !av) ini.append(h('span.inicial-reconectando', { role: 'status' }, 'Reconectando…'));
  else if (!rec.api && av) av.remove();
}
function definirFaixaGlobalVisivel(v) { rec.fluxo = !!v; desenharFaixaGlobal(); }
aoReconectando((v) => { rec.api = v; desenharFaixaGlobal(); });
function pararFluxoGlobal() { fluxoGlobal?.parar(); fluxoGlobal = null; }

function limparAreaRevogada() {
  seqTrocaArea += 1;
  pararFluxoGlobal();
  definirFaixaGlobalVisivel(false);
  fecharSessao(false);
  abas?.limparTudoParaTroca();
  iniciarTrocaArea('');
  estado.areaAtiva = '';
  estado.apps = [];
  estado.appsFixados = [];
  estado.sessoesSituacao = 'ok';
  estado.permissoesSituacao = 'ok';
  for (const t of ['sessoes-lista', 'permissoes-lista', 'areas-lista', 'apps-lista', 'orq-estado']) emitir(t);
  emitir('contador', 0);
  sidebar?.renderArea();
  sidebar?.atualizarBadges();
}

async function tratarErroFatalFluxoGlobal(area, status) {
  if (!logado() || estado.areaAtiva !== area) return;
  definirFaixaGlobalVisivel(false);
  if (status !== 403 && status !== 409) { await carregarAreas(); return; }
  const lista = await carregarAreas();
  if (!logado() || estado.areaAtiva !== area) return;
  if (!lista) return avisar(status === 409 ? 'Esta área foi arquivada. Recarregue para atualizar suas áreas.' : 'Sem permissão para acompanhar esta área.', 'erro');
  const destino = estado.areas.find((a) => !a.arquivada && a.id !== area);
  if (destino) {
    const nm = destino.nome || destino.id;
    avisar(status === 409 ? `A área anterior foi arquivada. Trocando para ${nm}.` : `Seu acesso à área anterior foi removido. Trocando para ${nm}.`, 'erro');
    await trocarArea(destino.id);
    return;
  }
  if (!estado.areas.length) {
    limparAreaRevogada();
    return avisar(status === 409 ? 'Esta área foi arquivada e não há outra área ativa disponível.' : 'Você não tem acesso a nenhuma área ativa.', 'erro');
  }
  avisar(status === 409 ? 'Esta área está arquivada.' : 'Sem permissão para acompanhar esta área.', 'erro');
  sidebar?.renderArea();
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

const promessasLazy = new Map();
let vistasLazyMod = null;

function tratarFalhaLazy(e, raiz) {
  if (!ehErroImportModulo(e)) throw e;
  emitir('modulo-lazy', e);
  const msg = `O ${PRODUTO} foi atualizado. Recarregue.`;
  if (raiz) limpar(raiz, h('div.bloco-erro', { role: 'alert' }, h('strong', msg), h('div.acoes', botao('Recarregar', { classe: 'primario' }, () => location.reload()))));
  else avisar(msg, true);
  return null;
}
const imp = (p, r) => p.catch((e) => tratarFalhaLazy(e, r));

const aoAbrirPasta = (pasta) => { if (painelLat) { painelLat.definirModo('arquivos'); painelLat.expandirPasta(pasta); } };

async function garantirVistaLazy(chave) {
  if (vistas[chave]) return vistas[chave];
  if (promessasLazy.has(chave)) return promessasLazy.get(chave);

  const raiz = $(`vista-${chave}`);
  if (!raiz) return null;
  const p = imp((async () => {
    vistasLazyMod ||= await import('./lazy/vistas-lazy.js');
    const inst = await vistasLazyMod.instanciarVistaLazy(chave, raiz, {
      aoAbrirApp: abrirApp,
      aoNovoPedido: (texto) => abrirPedidoNaCaixa(texto),
      aoNovaSessao: (_el, no) => abrirDialogoNovaSessao(no),
      aoRecarregarSessoes: () => carregarSessoes(),
      aoRecarregarPorTi: () => Promise.allSettled([recarregarPendentes(), carregarOrqEstado()]),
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
  })(), raiz);

  promessasLazy.set(chave, p);
  try {
    return await p;
  } finally {
    promessasLazy.delete(chave);
  }
}

async function abrirDialogoNovaSessao(noPreferido) {
  (await imp(import('./lazy/novaSessao.js')))?.abrirNovaSessao(noPreferido);
}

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
  if (!(palcoMod ||= await imp(import('./lazy/apps-palco.js')))) return null;
  palcoMod.configurarPonteApps({ aoAplicarRascunho: aplicarRascunhoDeApp, obterTema: () => preferenciaTema() });
  return palcoMod;
}
const abrirEspacos = () => logado() && abas && garantirPalcoMod().then((m) => m?.abrirDialogoEspacos({ abas }));
const montarDinamicoNaAba = (aba, box) => logado() && garantirPalcoMod().then((m) => m?.montarAbaDinamica(aba, box, {
  abas, largo, ao401: naoAutenticado, aoAplicarRascunho: aplicarRascunhoDeApp,
  aoAbrirArquivo: (c) => abrirArquivoVps(c, { push: true }),
  aoPedirNaCaixa: (a) => abrirPedidoNaCaixa(`Sobre o app ${a.titulo}: `),
}));
const desmontarDinamicoAba = (id, tipo) => palcoMod && palcoMod.desmontarAbaDinamica(id, tipo);
const sincronizarVisibilidadeNav = () => palcoMod && palcoMod.sincronizarVisibilidadeNav(abas);

async function montarVisualizadorNaAba(aba, box) {
  if (!aba || !aba.caminho || !logado()) return;
  const ger = estado.geracaoArea;
  const area = aba.area || estado.areaAtiva;
  if (!(arqVisMod ||= await imp(import('./lazy/arquivos-vis.js'), box)) || !aindaValido(ger, estado.areaAtiva) || !abas || !abas.corposArquivo.has(aba.id)) return;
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
  const area = opc.area || estado.areaAtiva;
  const aba = abas.abrir({
    tipo: 'arquivo',
    area,
    caminho: cam,
    no: opc.no || null,
    linha: opc.linha || null,
    modo: opc.modo || null,
    meta: itemOuCaminho && typeof itemOuCaminho === 'object' ? itemOuCaminho : null,
    abrirVersoes: !!opc.abrirVersoes,
    chave: `arq:${area}:${cam}`,
    titulo: cam.split('/').pop() || cam,
  }, { dividir: !!opc.dividir, focar: opc.focar !== false, persistir: opc.persistir !== false, push: opc.push !== false });
  if (aba && arqVisMod) arqVisMod.notificarAbaArquivo(aba.id, opc);
  return aba;
}

function citarArquivoNaConversa(cam) {
  if (cam && typeof cam === 'object' && typeof cam.texto === 'string') {
    const t = cam.texto.trim();
    if (!t) return;
    if (conversa && conversa.texto) {
      const a = conversa.texto.value;
      conversa.texto.value = `${a}${a && !/\s$/.test(a) ? ' ' : ''}${t} `;
      conversa.focarCompositor();
      avisar(`Citado na conversa: ${txt(cam.rotulo, t)}`);
      return;
    }
    abrirPedidoNaCaixa(typeof cam.pedido === 'string' && cam.pedido.trim() ? cam.pedido : `${t} `);
    return;
  }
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
  if (p === '/') return { vista: 'caixa' };
  if (p === '/caixa' || p === '/orq/caixa') return { vista: 'caixa', explicita: true };
  if (p === '/por-ti' || p === '/orq/por-ti') return { vista: 'porti' };
  const mp = /^\/(?:orq\/)?por-ti\/([a-z-]{2,20})$/.exec(p);
  if (mp) return { vista: 'porti', subvista: mp[1] };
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
  if (mc && (SECOES_CONFIG_URL.includes(mc[1]) || mc[1] === 'voz')) return { vista: 'config', subvista: mc[1] === 'voz' ? 'ditado' : mc[1] };
  return { vista: 'caixa' };
}

function atualizarUrl(push) {
  let url = ROTAS[estado.vista] || '/caixa';
  const ativa = abas ? abas.abaAtiva() : null;
  if (ativa && ativa.tipo === 'arquivo' && ativa.caminho && !estado.sessaoAberta) {
    url = `/vps/arquivo?caminho=${enc(ativa.caminho)}`;
  } else {
    if (estado.vista === 'porti' && estado.subvista.porti && estado.subvista.porti !== 'tudo') url = `/por-ti/${estado.subvista.porti}`;
    if (estado.vista === 'agenda' && estado.subvista.agenda === 'gatilhos') url = '/agenda/gatilhos';
    if (estado.vista === 'config' && SECOES_CONFIG_URL.includes(estado.subvista.config)) url = `/config/${estado.subvista.config}`;
    if (estado.vista === 'apps' && estado.subvista.apps === 'publicados') url = '/apps/publicados';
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
    if (aba.subvista) estado.subvista[v] = aba.subvista;
    if (sidebar) sidebar.marcarAtiva(v, painelLat ? painelLat.modo : 'fechado');
  }

  if (v === 'caixa' && vistas && vistas.caixa) vistas.caixa.render();
  else {
    const inst = await garantirVistaLazy(v);
    if (inst) {
      if (v === 'porti') {
        if (porTiN3a && !inst.n3a) await import('./lazy/n3a-porti.js').then((m) => m.ligar(inst), () => {});
        inst.definirSubvista(aba.subvista || inst.subvista);
      } else if (v === 'conversas') {
        if (aba.subvista) {
          inst.definirSubvista(aba.subvista);
          aba.subvista = null;
        } else inst.render();
      } else if (v === 'arquivos' && typeof inst.carregarPasta === 'function' && inst.estadoRaiz === 'ocioso') inst.carregarPasta('', false);
      else if (aba.subvista && typeof inst.definirSubvista === 'function') inst.definirSubvista(aba.subvista);
      else if (aba.subvista && typeof inst.definirSecao === 'function') inst.definirSecao(aba.subvista);
      else if (typeof inst.render === 'function') inst.render();
      if (v === 'conexoes' && estado.nosSituacao !== 'carregando') carregarNos();
    }
  }
  if (ehFoco) atualizarUrl(push);
  repintarTodos();
}

function abrirApp(app, dividir = true, opc = {}) {
  if (!app) return;
  const slug = txt(app.slug || app.id), nome = txt(app.nome, slug), urlIso = app.url_isolada || app.url || '', fora = !!(opc && opc.novaJanela);
  if (!fora && app.modo_abertura === 'aba_isolada' && abas && validarOrigemAppIsolado(urlIso) && largo()) {
    abas.abrir({ tipo: 'app', slug, modoAbertura: 'aba_isolada', urlIsolada: validarOrigemAppIsolado(urlIso), chave: `app:${slug}`, titulo: nome }, { dividir: !!dividir, focar: true, persistir: true });
    return;
  }
  const url = validarOrigemAppIsolado(urlIso) || (slug ? `/apps/${enc(slug)}/abrir` : '');
  if (!fora && abas && largo()) {
    const s = typeof urlIso === 'string' ? urlIso.trim() : '';
    let mesmo = /^\/(?!\/)/.test(s);
    if (!mesmo && typeof location !== 'undefined' && /^https?:\/\//.test(s)) try { mesmo = new URL(s).origin === location.origin; } catch {}
    const up = validarOrigemAppIsolado(urlIso) || (mesmo ? s : url);
    abas.abrir({ tipo: 'app', slug, modoAbertura: up ? 'aba_isolada' : 'janela_externa', urlIsolada: up, chave: `app:${slug}`, titulo: nome }, { dividir: !!dividir, focar: true, persistir: true });
    return;
  }
  if (/^https?:\/\//.test(url) || (fora && url)) window.open(url, '_blank', 'noopener,noreferrer');
  else if (abas) abas.abrir({ tipo: 'app', slug, modoAbertura: 'janela_externa', urlIsolada: url, chave: `app:${slug}`, titulo: nome }, { focar: true, persistir: true });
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

function abrirSessao(id, origem, push = true, op = {}) {
  if (!id) return;
  const raizId = op.isolada ? id : resolverRaizSessaoId(id, estado.sessoes);
  const filhaAlvo = op.filha || (raizId !== id ? id : null);
  id = raizId;
  marcarSessaoLida(id, false);
  if (filhaAlvo) marcarSessaoLida(filhaAlvo, false);
  if (conversa && conversa.sessao === id) {
    if (typeof conversa.selecionarFilha === 'function') conversa.selecionarFilha(filhaAlvo);
    else if (filhaAlvo) conversa.o.filhaInicial = filhaAlvo;
    if (!filhaAlvo) conversa.focarCompositor();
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
    filhaInicial: filhaAlvo,
    aoRedirecionarRaiz: (maeId, fId) => abrirSessao(maeId, null, false, { filha: fId }),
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
  else if (vista === 'porti') {
    if (vistas && vistas.porti) vistas.porti.atualizar();
    else Promise.allSettled([recarregarPendentes(), carregarOrqEstado()]);
  }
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
      navegar(v, true, op && op.subvista ? op.subvista : null, op);
    },
    abrirApp,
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
    if (!m || !logado() || !geracaoValida(ger)) return;
    m.abrirMenuAlvoCasca({ kind: 'aba', aba, painel }, ctxMenuContexto(), pt, ancora);
  });
}

const SEL_MENU_CASCA = '.aba-nav[data-aba-id], .abas-pop-ir[data-aba-id], .folha-aba-bt[data-aba-id], #conversa .conv-topo, [data-sessao], #bt-nova-aba, #bt-mob-nova, .rail-app-item[data-app-slug], .rail-item[data-vista], .mob-nav-bt[data-mob-vista], #bt-lat-conversas, #bt-lat-arquivos, #bt-nos-topo, #bt-sino';

function tratarMenuContextoCasca(e, alvoExplicito = null) {
  if (!logado() || (!alvoExplicito && e && e.shiftKey)) return false;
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
    if (!m || !logado() || !geracaoValida(ger)) return;
    m.resolverEAbrirMenuCasca(alvo, pt, { abas, vistasLista: VISTAS, rotulosVistas: ROTULOS_VISTAS, ctx: ctxMenuContexto() });
  });
  return true;
}

let buscaMod = null;
let atalhosMod = null;
async function garantirAtalhosMod() { return (atalhosMod ||= await imp(import('./lazy/atalhos-folha.js'))); }
async function abrirAtalhos() {
  if (document.querySelector('dialog[open]')) return;
  fecharMenuContexto(false);
  if (sidebar) sidebar.fecharGaveta();
  (await garantirAtalhosMod())?.abrirFolhaAtalhos();
}
async function abrirMaisMobile() {
  const m = await garantirAtalhosMod();
  if (!m) return;
  m.abrirFolhaMaisMobile({
    aoNavegar: (v, sub) => { if (conversa && !largo()) fecharSessao(false); navegar(v, true, sub || null); },
    aoAlternarPainelLat: (modo) => painelLat && painelLat.alternar(modo),
    aoAtalhos: () => abrirAtalhos(),
  });
}
async function abrirBusca(tudo) {
  if (document.querySelector('dialog[open]')) return;
  fecharMenuContexto(false);
  fecharPopMaquinas();
  fecharMenuPessoa();
  if (sidebar) sidebar.fecharGaveta();
  if (!(buscaMod ||= await imp(import('./lazy/busca.js'))) || !logado() || document.querySelector('dialog[open]')) return;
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
          h('div.pop-maq-nome', { title: txt(n.maquina) }, rotuloNo(n) || txt(n.no)),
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
  if (!vistas) return;
  Promise.all([garantirVistaLazy('porti'), import('./lazy/n3a-porti.js')]).then(([v, m]) => {
    if (v && m) m.ligar(v);
  }, () => {});
}

let painelLatInst = null;
let promPainelLat = null;
function garantirPainelLat() {
  if (painelLatInst) return Promise.resolve(painelLatInst);
  if (promPainelLat) return promPainelLat;
  promPainelLat = imp(import('./lazy/painelLateral.js')).then((m) => {
    if (!m) return null;
    const p = (painelLatInst = new m.PainelLateral({
      aoAbrirSessao: (s, orig) => abrirSessao(s, orig),
      aoAbrirArquivo: (it, opc) => abrirArquivoVps(it, opc),
      aoCitarArquivo: (cam) => citarArquivoNaConversa(cam),
      aoMudarModo: (md) => { if (sidebar) sidebar.marcarAtiva(estado.vista, md); },
    }));
    if (p.modo === 'arquivos' && p.arvoreEstado === 'ocioso' && logado()) p.carregarArvore();
    else if (p.modo !== 'fechado') p.render();
    return p;
  }).finally(() => { promPainelLat = null; });
  return promPainelLat;
}

function montarVistasBase() {
  vistas = {
    caixa: new VistaCaixa($('vista-caixa'), {
      aoRecarregar: () => carregarSessoes(),
      aoIrMaquinas: () => navegar('conexoes', true, 'servidores'),
      aoParear: () => iniciarPareamento(),
      aoVerConversas: () => navegar('conversas'),
    }),
  };
  vistas.caixa.render();
}

function prepararCasca() {
  prepararTema();
  prepararTecladoVirtual();

  const larg = String(lerPref('portal.chatLarg') ?? '').trim();
  if (/^\d+$/.test(larg) && +larg >= 25 && +larg <= 90 && $('palco')) $('palco').setAttribute('data-chat-larg', String(+larg));
  import('./lazy/divisor-chat.js').then((m) => {
    divisorChat = m.montarDivisorChat({ palco: $('palco'), divisor: $('divisor-chat'), conversaEl: $('conversa'), ehLargo: largo });
  }, () => {});

  sidebar = new Sidebar({
    aoNavegar: (v, sub) => navegar(v, true, sub || null),
    aoTrocarArea: (id) => trocarArea(id),
    aoNovaArea: () => navegar('config', true, 'areas'),
    aoGerenciarAreas: () => navegar('config', true, 'areas'),
    aoAbrirApp: abrirApp,
    aoLancarApps: () => navegar('apps', true, 'apps'),
    aoAlternarPainelLat: (modo) => {
      if (painelLat) painelLat.alternar(modo);
      if (sidebar) sidebar.marcarAtiva(estado.vista, painelLat ? painelLat.modo : 'fechado');
    },
    aoNovoPedido: () => irNovoPedido(),
    aoBusca: () => abrirBusca(),
    aoTema: () => alternarTemaClaroEscuro(),
    aoAbrirAbasMobile: () => abas && abas.abrirFolhaMobile(),
    aoMaisMobile: () => abrirMaisMobile(),
    aoNovaAba: () => abas && abas.abrir({ tipo: 'nova', titulo: 'Nova aba' }),
  });

  const prefLat = lerPref('nucleo.lat');
  let modoLatPendente = prefLat === 'arquivos' || prefLat === 'conversas' ? prefLat : 'fechado';
  painelLat = {
    get modo() { return painelLatInst ? painelLatInst.modo : modoLatPendente; },
    definirModo(m) {
      modoLatPendente = m;
      if (painelLatInst) return painelLatInst.definirModo(m);
      if (m === 'fechado') return;
      garantirPainelLat().then((p) => p && p.definirModo(modoLatPendente));
    },
    alternar(preferido = 'conversas') {
      if (painelLatInst) return painelLatInst.alternar(preferido);
      const prox = modoLatPendente === 'fechado' ? preferido : 'fechado';
      modoLatPendente = prox;
      garantirPainelLat().then((p) => {
        if (!p) return;
        p.definirModo(modoLatPendente);
        if (sidebar) sidebar.marcarAtiva(estado.vista, p.modo);
      });
    },
    expandirPasta(c) { garantirPainelLat().then((p) => p && p.expandirPasta(c)); },
    carregarArvore(c = '') { garantirPainelLat().then((p) => p && p.carregarArvore(c)); },
  };
  if (modoLatPendente !== 'fechado') garantirPainelLat();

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

  for (const v of VISTAS) {
    const bt = $(`aba-${v}`);
    if (!bt) continue;
    bt.addEventListener('click', (e) => {
      if (linkMod(e)) return;
      e.preventDefault();
      if (v === 'arquivos' && !e.altKey && largo()) {
        painelLat.alternar('arquivos');
        sidebar.marcarAtiva(estado.vista, painelLat.modo);
        return;
      }
      if (conversa && !largo()) fecharSessao(false);
      navegar(v, true, v === 'apps' ? 'apps' : null, { dividir: e.altKey });
    });
  }
  const btPub = $('aba-publicados');
  if (btPub) {
    btPub.addEventListener('click', (e) => {
      if (linkMod(e)) return;
      e.preventDefault();
      if (conversa && !largo()) fecharSessao(false);
      navegar('apps', true, 'publicados', { dividir: e.altKey });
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
    if (linkMod(e)) return;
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
  $('bt-conta-menu').addEventListener('click', (e) => {
    fecharMenuPessoa();
    if (linkMod(e)) return;
    e.preventDefault();
    if (conversa && !largo()) fecharSessao(false);
    navegar('config', true, 'conta');
  });
  $('bt-sair').addEventListener('click', sair);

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
    const tgt = e.target;
    if (tgt && typeof tgt.closest === 'function' && (tgt.closest('.term-saida, .term-input') || (tgt.classList && tgt.classList.contains('nav-tela') && tgt.closest('[data-nav-modo="assumir"]')))) {
      return;
    }
    const mod = (e.ctrlKey || e.metaKey) && !e.altKey;
    const km = e.key.toLowerCase();
    const emCampo = tgt && /^(INPUT|TEXTAREA|SELECT)$/.test(tgt.tagName);
    if (mod && km === 'k') { e.preventDefault(); abrirBusca(e.shiftKey); return; }
    if (mod && km === 'b') { e.preventDefault(); sidebar.alternarRail(); return; }
    if (mod && e.key === '\\') { e.preventDefault(); painelLat.alternar('conversas'); return; }
    if (mod && km === 'j') { e.preventDefault(); navegar('apps'); return; }
    if (mod && km === 'w' && !e.shiftKey) { const a = abas.abaAtiva(); if (a) { e.preventDefault(); abas.fechar(a.id); } return; }
    if (mod && km === 't') { e.preventDefault(); if (e.shiftKey) abas.reabrirUltima(); else abas.abrir({ tipo: 'nova', titulo: 'Nova aba' }); return; }
    if (mod && km === 'n' && !e.shiftKey && !emCampo) { e.preventDefault(); irNovoPedido(); return; }
    if (e.ctrlKey && !e.metaKey && !e.altKey && e.key === 'Tab') { e.preventDefault(); abas.navegarRelativo(e.shiftKey ? -1 : 1); return; }
    if (mod && (e.key === 'PageUp' || e.key === 'PageDown')) { e.preventDefault(); abas.navegarRelativo(e.key === 'PageUp' ? -1 : 1); return; }
    if (mod && !e.shiftKey && /^[1-9]$/.test(e.key) && !emCampo) {
      e.preventDefault();
      if (e.key === '9') { const p = abas.painel(); const u = p.abas[p.abas.length - 1]; if (u) abas.ativar(u.id, p.id, true); } else abas.navegarIndice(Number(e.key));
      return;
    }

    if (e.altKey && !e.ctrlKey && !e.metaKey && !emCampo) {
      if (km === 'n') { e.preventDefault(); irNovoPedido(); return; }
      if (km === 't') { e.preventDefault(); abas.abrir({ tipo: 'nova', titulo: 'Nova aba' }); return; }
      if (km === 'w') { const a = abas.abaAtiva(); if (a) { e.preventDefault(); abas.fechar(a.id); } return; }
      if (km === '\\' && largo()) { e.preventDefault(); abas.dividirPainel('h'); return; }
      if (km === '[' || e.key === 'ArrowLeft') { e.preventDefault(); abas.navegarRelativo(-1); return; }
      if (km === ']' || e.key === 'ArrowRight') { e.preventDefault(); abas.navegarRelativo(1); return; }
      if (/^[1-9]$/.test(km)) { e.preventDefault(); abas.navegarIndice(Number(km)); return; }
    }

    if (!emCampo && !e.ctrlKey && !e.metaKey && !e.altKey && e.key === '?') { e.preventDefault(); abrirAtalhos(); return; }
    if (e.key !== 'Escape' || e.defaultPrevented) return;
    if (menuContextoAberto()) { fecharMenuContexto(true); return; }
    if (document.querySelector('dialog[open]')) return;
    if (atalhosMod && atalhosMod.folhaMaisAberta()) { atalhosMod.fecharFolhaMaisMobile(true); return; }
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

  const folhaAbas = $('folha-abas');
  if (folhaAbas && typeof folhaAbas.addEventListener === 'function') {
    let sy = 0, sx = 0, ativo = false;
    folhaAbas.addEventListener('pointerdown', (e) => {
      if (folhaAbas.hidden) return;
      sx = e.clientX || 0; sy = e.clientY || 0; ativo = true;
    });
    folhaAbas.addEventListener('pointermove', (e) => {
      if (!ativo || folhaAbas.hidden) return;
      const dy = (e.clientY || 0) - sy;
      const dx = (e.clientX || 0) - sx;
      if (dy > 70 && dy > Math.abs(dx) * 1.4 && (folhaAbas.scrollTop || 0) <= 0) {
        ativo = false;
        if (typeof folhaAbas.animate === 'function') {
          try { folhaAbas.animate([{ transform: 'translateY(0)' }, { transform: 'translateY(40px)', opacity: 0.4 }], { duration: 150, easing: 'cubic-bezier(0.32, 0.72, 0, 1)' }); } catch {}
        }
        if (abas) abas.fecharFolhaMobile(true);
      }
    });
    const fim = () => { ativo = false; };
    folhaAbas.addEventListener('pointerup', fim);
    folhaAbas.addEventListener('pointercancel', fim);
  }
  ouvir('abrir-sessao', ({ sessao, filha, origem, emAba, dividir }) => (emAba ? abrirConversaEmAba(sessao, { dividir }) : abrirSessao(sessao, origem, true, { filha })));
  ouvir('contador', () => { if (sidebar) sidebar.atualizarBadges(); });
  ouvir('nos-lista', atualizarIndicadorNos);
  ouvir('navegar', (x) => navegar(x.vista, true, x.subvista || null));
  ouvir('espacos', () => imp(import('./lazy/n3a-espacos.js')).then((m) => m?.abrir(abas)));
  ouvir('arquivo:abrir', (x) => abrirArquivoVps(x.caminho, x));
  aoReceber401(() => naoAutenticado());
  import('./lazy/topo-mais.js').then((m) => m.ligarTopoMais(), () => {});
  setTimeout(() => {
    ligarPorTiN3a();
    import('./lazy/n3a-pwa.js').then((m) => m.iniciarPwa(), () => {});
    import('./lazy/auto-erro.js').then((m) => m.ligarAutoErro(), () => {});
  }, estado.vista === 'porti' ? 0 : 1200);
}

async function iniciar() {
  prepararCasca();
  if (window.Capacitor || window.__TAURI_INTERNALS__) await import('./lazy/nativo.js').then((m) => m.iniciarNativo(), () => {});
  if (typeof window !== 'undefined' && window.orquestradorNativo && typeof window.orquestradorNativo.obterToken === 'function') {
    try {
      const tok = await window.orquestradorNativo.obterToken();
      if (tok) definirToken(tok);
    } catch {}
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
  entrar,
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
  sessaoDaUrlPodeAbrir,
  tratarFalhaLazy,
};
