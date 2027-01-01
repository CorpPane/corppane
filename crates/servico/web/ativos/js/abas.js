// Gerenciador de Abas estilo Navegador + Tela Dividida H/V (data-split 20..80) + Apps isolados (PS-C5).
// 100% CSP C-8 / Trusted Types (PS-C3, PS-C4), persistência por (pessoa, area) (PS-C2),
// 1 aba cheia + folha em 3 grupos no mobile (< 1280px).
import { h, botao, limpar, icone } from './dom.js';
import {
  estado, ouvir, chaveAbasArea, lerPref, salvarPref,
  SPLITS_VALIDOS, validarLista, pendentesDaSessao, sessaoParada, sessaoFixada, sessaoNaoLida,
} from './estado.js';
import { criarAvatar, definirEstadoAvatar } from './avatar.js';
import { revelarEm } from './revelar.js';
import { confirmar } from './dialogos.js';
import { txt } from './util.js';

const $ = (id) => document.getElementById(id);

export const MAX_ABAS_PAINEL = 30;
export const TIPOS_ABA = new Set(['orq', 'conversa', 'arquivo', 'navegador', 'terminal', 'app', 'nova']);
const SANDBOX_APP_ISOLADO = 'allow-scripts allow-same-origin allow-forms allow-downloads allow-popups allow-popups-to-escape-sandbox';

export const ROTULOS_VISTAS = {
  caixa: 'Caixa',
  ideias: 'Ideias',
  porti: 'Por ti',
  subir: 'Subir',
  equipe: 'Equipe',
  agenda: 'Agenda',
  conversas: 'Conversas',
  conhecimento: 'Drive & Wiki',
  arquivos: 'Arquivos da VPS',
  navegador: 'Navegador interno',
  terminal: 'Terminal',
  apps: 'Apps',
  conexoes: 'Conexões',
  config: 'Configurações',
};

const ICONE_TIPO = {
  caixa: 'caixa',
  ideias: 'ideias',
  porti: 'porti',
  subir: 'subir',
  equipe: 'equipe',
  agenda: 'agenda',
  conversas: 'conversas',
  conhecimento: 'livro',
  arquivos: 'pasta',
  navegador: 'globo',
  terminal: 'terminal',
  apps: 'apps',
  conexoes: 'nos',
  config: 'config',
  arquivo: 'arquivo',
  app: 'apps',
  nova: 'novo',
};

export function validarSplit(v) {
  if (v === null || v === undefined || (typeof v === 'string' && !v.trim())) return '50';
  const n = Number(v);
  if (!Number.isFinite(n)) return '50';
  const r = Math.min(80, Math.max(20, Math.round(n / 5) * 5));
  return validarLista(String(r), SPLITS_VALIDOS, '50');
}

const RE_LOOPBACK = /^(127\.0\.0\.1|localhost|\[::1\])$/;

export function validarOrigemAppIsolado(urlBruta, origensPermitidas = estado.origensAppsPermitidas, origemPortal = typeof location !== 'undefined' ? location.origin : '') {
  if (typeof urlBruta !== 'string' || !urlBruta.trim()) return null;
  if (!Array.isArray(origensPermitidas) || !origensPermitidas.length) return null;
  let u;
  try {
    u = new URL(urlBruta.trim());
  } catch {
    return null;
  }
  if (u.username || u.password) return null;
  if (!u.hostname || u.hostname.endsWith('.')) return null;
  let portal = null;
  try {
    portal = origemPortal ? new URL(origemPortal) : null;
  } catch {
    portal = null;
  }
  const loopbackLocal = u.protocol === 'http:' && RE_LOOPBACK.test(u.hostname)
    && !!portal && portal.protocol === 'http:' && RE_LOOPBACK.test(portal.hostname);
  if (u.protocol !== 'https:' && !loopbackLocal) return null;
  if (portal && u.origin === portal.origin) return null;
  if (!origensPermitidas.includes(u.origin)) return null;
  return u.href;
}

export function criarIframeAppIsolado(urlSegura, titulo) {
  const ifr = document.createElement('iframe');
  ifr.className = 'app-iframe';
  ifr.setAttribute('sandbox', SANDBOX_APP_ISOLADO);
  ifr.setAttribute('referrerpolicy', 'no-referrer');
  ifr.setAttribute('title', txt(titulo, 'Aplicação isolada'));
  ifr.src = urlSegura;
  return ifr;
}

function grupoMobileDaAba(aba) {
  if (aba.tipo === 'arquivo') return 'arquivos';
  if (aba.tipo === 'navegador' || aba.tipo === 'terminal' || aba.tipo === 'app') return 'ferramentas';
  return 'orq';
}

export class GerenciadorAbas {
  constructor(opcoes = {}) {
    this.aoAtivar = opcoes.aoAtivar || (() => {});
    this.aoAbrirConversa = opcoes.aoAbrirConversa || (() => {});
    this.aoFecharConversa = opcoes.aoFecharConversa || (() => {});
    this.aoPedirAppNaCaixa = opcoes.aoPedirAppNaCaixa || (() => {});
    this.aoMudarContagem = opcoes.aoMudarContagem || (() => {});
    this.aoMontarArquivo = opcoes.aoMontarArquivo || null;
    this.aoDesmontarArquivo = opcoes.aoDesmontarArquivo || null;
    this.aoMontarDinamico = opcoes.aoMontarDinamico || null;
    this.aoDesmontarDinamico = opcoes.aoDesmontarDinamico || null;
    this.aoSoltarArquivo = opcoes.aoSoltarArquivo || null;
    this.aoMenuContextoAba = opcoes.aoMenuContextoAba || null;
    this.obterElementoVista = opcoes.obterElementoVista || (() => null);
    this.ehDesktopLargo = opcoes.ehDesktopLargo || (() => (typeof matchMedia === 'function' ? matchMedia('(min-width: 1280px)').matches : true));

    this.raiz = $('palco-abas');
    this.folhaVeu = $('folha-abas-veu');
    this.folha = $('folha-abas');

    this.paineis = [
      { id: 'p1', abas: [], ativaId: null, recolhido: false },
    ];
    this.splitDir = null; // null | 'h' | 'v'
    this.splitPct = '50';
    this.maximizadoId = null;
    this.painelFoco = 'p1';
    this.historico = []; // últimas abas visitadas para retorno ao fechar
    this.fechadas = [];
    this.uid = 1;
    this.iframesApp = new Map(); // aba.id -> HTMLElement (destruído na troca de área, PS-C2)
    this.corposArquivo = new Map(); // aba.id -> HTMLElement (destruído ao fechar aba ou trocar área, PS-C2)
    this.corposNav = new Map();
    this.corposTerm = new Map();
    this.popListaAberto = null;
    this.areaCarregada = null;

    this.preparar();
  }

  preparar() {
    if (this.folhaVeu) {
      this.folhaVeu.addEventListener('click', () => this.fecharFolhaMobile(true));
    }
    document.addEventListener('pointerdown', (e) => {
      if (this.popListaAberto && !e.target.closest('.abas-pop-wrap')) {
        this.fecharPopLista();
      }
    });
    ouvir('sessao', () => this.atualizarEstadosAbas());
    ouvir('sessao-trocada', (t) => t && this.trocarSessaoAba(t.de, t.para));
    ouvir('sessoes-lista', () => this.atualizarEstadosAbas());
    ouvir('contador', () => this.atualizarEstadosAbas());
    ouvir('sessao-prefs', () => this.render());
  }

  painel(id = this.painelFoco) {
    return this.paineis.find((p) => p.id === id) || this.paineis[0];
  }

  todasAbas() {
    return this.paineis.flatMap((p) => p.abas.map((a) => ({ painel: p, aba: a })));
  }

  abaAtiva() {
    const p = this.painel();
    return p.abas.find((a) => a.id === p.ativaId) || p.abas[0] || null;
  }

  encontrarPorChave(chave) {
    for (const p of this.paineis) {
      const a = p.abas.find((x) => x.chave === chave);
      if (a) return { painel: p, aba: a };
    }
    return null;
  }

  trocarSessaoAba(de, para) {
    if (!de || !para || de === para) return false;
    const ach = this.encontrarPorChave(`conversa:${de}`);
    if (!ach) return false;
    const dup = this.encontrarPorChave(`conversa:${para}`);
    if (dup && dup.aba !== ach.aba) {
      this.fechar(ach.aba.id, { forcar: true });
      return true;
    }
    ach.aba.sessao = para;
    ach.aba.chave = `conversa:${para}`;
    this.render();
    this.salvar();
    return true;
  }

  
  conversaAcoplada(sessaoId) {
    const el = $('conversa');
    return Boolean(sessaoId && el && !el.hidden && estado.sessaoAberta === sessaoId);
  }

  focarPainelConversa(sessaoId) {
    const el = $('conversa');
    if (!el || el.hidden || (sessaoId && estado.sessaoAberta !== sessaoId)) {
      if (sessaoId) this.aoAbrirConversa(sessaoId);
      return false;
    }
    const alvo = el.querySelector('textarea') || el.querySelector('[data-acao="voltar"]') || el.querySelector('button') || el;
    if (alvo && typeof alvo.focus === 'function') alvo.focus();
    return true;
  }

  abrir(def, { dividir = false, focar = true, persistir = true, push = persistir } = {}) {
    if (!def || !TIPOS_ABA.has(def.tipo)) return null;
    if (def.tipo === 'conversa' && def.sessao && !dividir && this.conversaAcoplada(def.sessao)) {
      if (focar) this.focarPainelConversa(def.sessao);
      const ja = this.encontrarPorChave(def.chave || `conversa:${def.sessao}`);
      return ja ? ja.aba : null;
    }
    const chave = def.chave || `${def.tipo}:${def.vista || def.sessao || def.caminho || def.slug || this.uid++}`;
    const existe = this.encontrarPorChave(chave);
    if (existe && !dividir) {
      if (def.titulo) existe.aba.titulo = def.titulo;
      if (def.subvista) existe.aba.subvista = def.subvista;
      if (def.linha !== undefined) existe.aba.linha = def.linha;
      if (def.abrirVersoes) existe.aba.abrirVersoes = true;
      if (focar) this.ativar(existe.aba.id, existe.painel.id, persistir, push);
      else this.render();
      return existe.aba;
    }
    if (existe && dividir && (def.vista || def.caminho || def.slug) && this.ehDesktopLargo()) {
      this.garantirSplit('h');
      const destino = this.paineis[1] || this.paineis[0];
      if (existe.painel.id !== destino.id && existe.painel.abas.length > 1) {
        this.moverAba(existe.aba.id, destino.id, null);
        return existe.aba;
      }
      return this.ativar(existe.aba.id, existe.painel.id, persistir, push), existe.aba;
    }

    let alvo = this.painel();
    if (dividir && this.ehDesktopLargo()) {
      this.garantirSplit('h');
      alvo = this.paineis[1] || this.paineis[0];
    } else if (this.paineis.length > 1) {
      const afin = this.paineis.find((p) => !p.recolhido && p.abas.some((a) => a.tipo === def.tipo));
      if (afin) alvo = afin;
    }

    if (alvo.recolhido) alvo.recolhido = false;
    while (alvo.abas.length >= MAX_ABAS_PAINEL) {
      const idx = alvo.abas.findIndex((a) => a.id !== alvo.ativaId && !a.suja);
      if (idx < 0) break;
      const removida = alvo.abas.splice(idx, 1)[0];
      this.descartarRecursosAba(removida);
    }

    const aba = {
      id: `aba-${this.uid++}`,
      chave,
      tipo: def.tipo,
      vista: def.vista || null,
      subvista: def.subvista || null,
      sessao: def.sessao || null,
      caminho: def.caminho || null,
      linha: def.linha || null,
      meta: def.meta || null,
      abrirVersoes: !!def.abrirVersoes,
      slug: def.slug || null,
      urlIsolada: def.urlIsolada || null,
      modoAbertura: def.modoAbertura || null,
      origemNav: def.origemNav || null,
      perfilNav: def.perfilNav || null,
      sessaoTerm: def.sessaoTerm || null,
      restaurada: !!def.restaurada,
      novaInstancia: !!def.novaInstancia,
      titulo: txt(def.titulo) || ROTULOS_VISTAS[def.vista] || 'Nova aba',
      suja: false,
    };
    alvo.abas.push(aba);
    if (focar) {
      this.ativar(aba.id, alvo.id, persistir, push);
    } else {
      this.render();
      if (persistir) this.salvar();
    }
    return aba;
  }

  ativar(abaId, painelId = null, persistir = true, push = persistir) {
    const p = painelId ? this.painel(painelId) : this.paineis.find((x) => x.abas.some((a) => a.id === abaId));
    if (!p) return;
    const aba = p.abas.find((a) => a.id === abaId);
    if (!aba) return;
    if (aba.tipo === 'conversa' && aba.sessao) {
      const acoplada = this.conversaAcoplada(aba.sessao);
      const temOutra = p.abas.some((x) => x.id !== aba.id && x.tipo !== 'conversa');
      if (acoplada || temOutra) {
        p.recolhido = false;
        this.painelFoco = p.id;
        if (acoplada) this.focarPainelConversa(aba.sessao);
        else {
          this.aoAtivar(aba, p, push);
          this.focarPainelConversa(aba.sessao);
        }
        return;
      }
    }
    p.ativaId = aba.id;
    p.recolhido = false;
    this.painelFoco = p.id;
    this.historico = [aba.id, ...this.historico.filter((x) => x !== aba.id)].slice(0, 20);
    this.render();
    if (persistir) this.salvar();
    this.aoAtivar(aba, p, push);
  }

  async fechar(abaId, { forcar = false } = {}) {
    const p = this.paineis.find((x) => x.abas.some((a) => a.id === abaId));
    if (!p) return false;
    const idx = p.abas.findIndex((a) => a.id === abaId);
    const aba = p.abas[idx];
    if (!aba) return false;
    if (aba.suja && !forcar) {
      const ok = await confirmar({
        titulo: 'Alterações não salvas',
        texto: `A aba "${aba.titulo}" tem alterações não salvas. Deseja fechar e descartar?`,
        rotuloOk: 'Descartar e fechar',
        perigo: true,
      });
      if (!ok) return false;
    }

    if (aba.tipo !== 'nova') this.fechadas = [...this.fechadas.slice(-14), { ...aba }];
    p.abas.splice(idx, 1);
    this.descartarRecursosAba(aba);
    this.historico = this.historico.filter((x) => x !== aba.id);

    if (aba.tipo === 'conversa' && aba.sessao && estado.sessaoAberta === aba.sessao) {
      this.aoFecharConversa(aba.sessao);
    }

    if (!p.abas.length) {
      if (this.paineis.length > 1) {
        this.fecharPainel(p.id);
        return true;
      }
      this.abrir({ tipo: 'orq', vista: 'caixa', chave: 'orq:caixa', titulo: 'Caixa' }, { focar: true, persistir: true });
      return true;
    }

    if (p.ativaId === aba.id) {
      const proxId = this.historico.find((id) => p.abas.some((a) => a.id === id)) || p.abas[Math.max(0, idx - 1)].id;
      this.ativar(proxId, p.id, true);
    } else {
      this.render();
      this.salvar();
    }
    return true;
  }

  definirSuja(abaId, suja) {
    const ach = this.todasAbas().find((x) => x.aba.id === abaId);
    if (!ach) return;
    const nv = !!suja;
    if (ach.aba.suja === nv) return;
    ach.aba.suja = nv;
    if (!this.raiz) return;
    const el = this.raiz.querySelector(`.aba-nav[data-aba-id="${abaId}"]`);
    if (!el) return;
    const antigo = el.querySelector('.aba-suja');
    if (nv && !antigo) {
      const fechar = el.querySelector('.aba-fechar');
      const dot = h('span.aba-suja', { title: 'Alteração não salva', 'aria-label': 'Não salvo' }, '●');
      if (fechar) el.insertBefore(dot, fechar);
      else el.append(dot);
    } else if (!nv && antigo) {
      antigo.remove();
    }
  }

  async fecharOutras(abaId) {
    const p = this.paineis.find((x) => x.abas.some((a) => a.id === abaId));
    if (!p) return 0;
    const alvos = p.abas.filter((a) => a.id !== abaId).map((a) => a.id);
    if (!alvos.length) return 0;
    if (p.ativaId !== abaId) this.ativar(abaId, p.id, false, false);
    let fechadas = 0;
    for (const id of alvos) {
      if (await this.fechar(id)) fechadas++;
    }
    return fechadas;
  }

  async fecharADireita(abaId) {
    const p = this.paineis.find((x) => x.abas.some((a) => a.id === abaId));
    if (!p) return 0;
    const idx = p.abas.findIndex((a) => a.id === abaId);
    if (idx < 0 || idx >= p.abas.length - 1) return 0;
    const alvos = p.abas.slice(idx + 1).map((a) => a.id);
    let fechadas = 0;
    for (const id of alvos) {
      if (await this.fechar(id)) fechadas++;
    }
    return fechadas;
  }

  limparMidia(el) {
    if (!el) return;
    for (const m of el.querySelectorAll('video, audio')) {
      try { m.pause(); } catch {  }
      m.removeAttribute('src');
      try { m.load(); } catch {  }
    }
    for (const ifr of el.querySelectorAll('iframe')) {
      ifr.removeAttribute('src');
      ifr.remove();
    }
  }

  definirTituloAba(abaId, titulo) {
    const ach = this.todasAbas().find((x) => x.aba.id === abaId);
    if (!ach || !titulo) return;
    ach.aba.titulo = txt(titulo).slice(0, 80);
    this.render();
    this.salvar();
  }

  descartarRecursosAba(aba) {
    if (!aba) return;
    for (const [m, cb] of [
      [this.iframesApp, this.aoDesmontarDinamico],
      [this.corposArquivo, this.aoDesmontarArquivo],
      [this.corposNav, this.aoDesmontarDinamico],
      [this.corposTerm, this.aoDesmontarDinamico],
    ]) {
      const box = m.get(aba.id);
      if (!box) continue;
      if (cb) cb(aba.id, aba.tipo);
      this.limparMidia(box);
      box.remove();
      m.delete(aba.id);
    }
  }

  
  limparTudoParaTroca() {
    for (const { aba } of this.todasAbas()) this.descartarRecursosAba(aba);
    this.iframesApp.clear();
    this.corposArquivo.clear();
    this.corposNav.clear();
    this.corposTerm.clear();
    this.limparMidia(this.raiz);
    this.fecharPopLista();
    this.fecharFolhaMobile(false);
    this.paineis = [{ id: 'p1', abas: [], ativaId: null, recolhido: false }];
    this.splitDir = null;
    this.splitPct = '50';
    this.maximizadoId = null;
    this.painelFoco = 'p1';
    this.historico = [];
    this.areaCarregada = null;
  }

  
  esvaziarPalco() {
    this.limparTudoParaTroca();
    if (!this.raiz) return;
    const deposito = $('vistas-deposito');
    if (deposito) {
      for (const v of this.raiz.querySelectorAll('.vista[id^="vista-"]')) {
        v.hidden = true;
        deposito.append(v);
      }
    }
    this.raiz.replaceChildren();
    if (this.folha) this.folha.replaceChildren();
    this.aoMudarContagem(0);
  }

  garantirSplit(dir = 'h') {
    if (!this.ehDesktopLargo()) return;
    const d = dir === 'v' ? 'v' : 'h';
    if (this.paineis.length < 2) {
      this.paineis.push({ id: 'p2', abas: [], ativaId: null, recolhido: false });
      this.splitDir = d;
      this.splitPct = validarSplit(this.splitPct);
      this.maximizadoId = null;
    } else {
      this.splitDir = d;
    }
  }

  dividirPainel(dir = 'h') {
    if (!this.ehDesktopLargo()) return;
    this.garantirSplit(dir);
    const p2 = this.paineis[1];
    if (p2 && !p2.abas.length) {
      const nova = {
        id: `aba-${this.uid++}`,
        chave: `nova:${this.uid}`,
        tipo: 'nova',
        vista: null,
        titulo: 'Nova aba',
        suja: false,
      };
      p2.abas.push(nova);
      p2.ativaId = nova.id;
      this.painelFoco = p2.id;
    }
    this.render();
    this.salvar();
  }

  fecharPainel(painelId) {
    if (this.paineis.length <= 1) return;
    const idx = this.paineis.findIndex((p) => p.id === painelId);
    if (idx < 0) return;
    const removido = this.paineis.splice(idx, 1)[0];
    const restante = this.paineis[0];
    for (const a of removido.abas) {
      if (a.tipo === 'nova') this.descartarRecursosAba(a);
      else if (!restante.abas.some((x) => x.chave === a.chave)) restante.abas.push(a);
    }
    this.splitDir = null;
    this.maximizadoId = null;
    restante.recolhido = false;
    this.painelFoco = restante.id;
    if (!restante.ativaId && restante.abas.length) restante.ativaId = restante.abas[0].id;
    this.render();
    this.salvar();
    const ativa = this.abaAtiva();
    if (ativa) this.aoAtivar(ativa, restante);
  }

  alternarRecolherPainel(painelId) {
    if (this.paineis.length <= 1) return;
    const p = this.painel(painelId);
    const abertos = this.paineis.filter((x) => !x.recolhido);
    if (!p.recolhido && abertos.length <= 1) return; // nunca recolher último aberto
    p.recolhido = !p.recolhido;
    this.maximizadoId = null;
    this.render();
    this.salvar();
  }

  alternarMaximizarPainel(painelId) {
    if (this.paineis.length <= 1) return;
    this.maximizadoId = this.maximizadoId === painelId ? null : painelId;
    this.render();
    this.salvar();
  }

  moverAba(abaId, destinoPainelId, antesAbaId = null) {
    const orig = this.paineis.find((p) => p.abas.some((a) => a.id === abaId));
    const dest = this.painel(destinoPainelId);
    if (!orig || !dest) return;
    const idx = orig.abas.findIndex((a) => a.id === abaId);
    const [aba] = orig.abas.splice(idx, 1);
    if (antesAbaId) {
      const pos = dest.abas.findIndex((a) => a.id === antesAbaId);
      if (pos >= 0) dest.abas.splice(pos, 0, aba);
      else dest.abas.push(aba);
    } else {
      dest.abas.push(aba);
    }
    if (!orig.abas.length && this.paineis.length > 1) {
      this.paineis = this.paineis.filter((p) => p.id !== orig.id);
      this.splitDir = null;
      this.maximizadoId = null;
    } else if (orig.ativaId === aba.id && orig.abas.length) {
      orig.ativaId = orig.abas[Math.max(0, idx - 1)].id;
    }
    dest.ativaId = aba.id;
    this.painelFoco = dest.id;
    this.render();
    this.salvar();
    this.aoAtivar(aba, dest);
  }

  navegarIndice(indice1Based) {
    const p = this.painel();
    const a = p.abas[indice1Based - 1];
    if (a) this.ativar(a.id, p.id, true);
  }

  reabrirUltima() {
    const s = this.fechadas.pop();
    return s ? this.abrir(s) : null;
  }

  navegarRelativo(delta) {
    const p = this.painel();
    if (!p.abas.length) return;
    const i = p.abas.findIndex((a) => a.id === p.ativaId);
    const prox = p.abas[(i + delta + p.abas.length) % p.abas.length];
    if (prox) this.ativar(prox.id, p.id, true);
  }

  exportarArranjo() {
    const serializarAba = (a) => {
      if (a.tipo === 'nova') return null; // não persiste aba nova vazia
      const out = { tipo: a.tipo, chave: a.chave, titulo: String(a.titulo || '').slice(0, 80) };
      if (a.vista) out.vista = a.vista;
      if (a.subvista) out.subvista = a.subvista;
      if (a.sessao) out.sessao = a.sessao;
      if (a.caminho) out.caminho = a.caminho;
      if (a.slug) out.slug = a.slug;
      if (a.modoAbertura) out.modoAbertura = a.modoAbertura;
      if (a.urlIsolada) {
        try { out.origemApp = new URL(a.urlIsolada).origin; } catch {  }
      }
      if (a.origemNav) out.origemNav = a.origemNav; // PS-C2: só origem, sem caminho/query
      if (a.perfilNav) out.perfilNav = a.perfilNav;
      return out;
    };
    return {
      v: 1,
      splitDir: this.splitDir,
      splitPct: validarSplit(this.splitPct),
      paineis: this.paineis.map((p) => {
        const abas = p.abas.map(serializarAba).filter(Boolean).slice(0, MAX_ABAS_PAINEL);
        const ativa = p.abas.find((a) => a.id === p.ativaId);
        return { id: p.id, recolhido: !!p.recolhido, ativaChave: ativa ? ativa.chave : null, abas };
      }),
    };
  }

  
  salvar() {
    if (!this.areaCarregada || this.areaCarregada !== estado.areaAtiva) return;
    const pessoa = estado.eu && estado.eu.pessoa;
    const k = chaveAbasArea(pessoa, estado.areaAtiva);
    if (!k) return;
    salvarPref(k, JSON.stringify(this.exportarArranjo()));
  }

  aplicarArranjo(salvo, persistir = true) {
    if (!salvo || salvo.v !== 1 || !Array.isArray(salvo.paineis) || !salvo.paineis.length) return false;
    const area = this.areaCarregada || estado.areaAtiva;
    this.limparTudoParaTroca();
    this.areaCarregada = area;
    this.splitDir = salvo.splitDir === 'h' || salvo.splitDir === 'v' ? salvo.splitDir : null;
    this.splitPct = validarSplit(salvo.splitPct);
    this.paineis = salvo.paineis.slice(0, 2).map((sp, i) => {
      const id = i === 0 ? 'p1' : 'p2';
      const abas = (Array.isArray(sp.abas) ? sp.abas : [])
        .filter((a) => a && TIPOS_ABA.has(a.tipo) && a.tipo !== 'nova')
        .slice(0, MAX_ABAS_PAINEL)
        .map((a) => ({
          id: `aba-${this.uid++}`,
          chave: String(a.chave || `${a.tipo}:${a.vista || a.sessao || a.slug || this.uid}`),
          tipo: a.tipo,
          vista: a.vista || null,
          subvista: a.subvista || null,
          sessao: a.sessao || null,
          caminho: a.caminho || null,
          slug: a.slug || null,
          modoAbertura: a.modoAbertura || null,
          urlIsolada: null,
          origemNav: a.origemNav || null,
          perfilNav: a.perfilNav || null,
          restaurada: a.tipo === 'navegador', // UX §3.4: navegador restaurado sempre em desligado
          titulo: txt(a.titulo) || ROTULOS_VISTAS[a.vista] || 'Aba',
          suja: false,
        }));
      const ativa = abas.find((x) => x.chave === sp.ativaChave) || abas[0] || null;
      return { id, recolhido: !!sp.recolhido, ativaId: ativa ? ativa.id : null, abas };
    });
    if (this.paineis.length < 2) this.splitDir = null;
    if (!this.paineis[0].abas.length) {
      this.abrir({ tipo: 'orq', vista: 'caixa', chave: 'orq:caixa', titulo: 'Caixa' }, { focar: true, persistir: false });
    }
    this.render();
    for (const p of this.paineis) {
      if (p.id === this.painelFoco) continue;
      const aSec = p.abas.find((x) => x.id === p.ativaId);
      if (aSec) this.aoAtivar(aSec, p, false);
    }
    const ativa = this.abaAtiva();
    if (ativa) this.aoAtivar(ativa, this.painel(), false);
    if (persistir) this.salvar();
    return true;
  }

  
  restaurarParaArea(area = estado.areaAtiva, rotaInicial = null) {
    this.limparTudoParaTroca();
    this.areaCarregada = area;
    const pessoa = estado.eu && estado.eu.pessoa;
    const k = chaveAbasArea(pessoa, area);
    let salvo = null;
    if (k) {
      try {
        const bruto = lerPref(k);
        if (bruto) salvo = JSON.parse(bruto);
      } catch {
        salvo = null;
      }
    }

    const aplicou = salvo && this.aplicarArranjo(salvo, false);
    if (!aplicou) {
      this.abrir({ tipo: 'orq', vista: 'caixa', chave: 'orq:caixa', titulo: 'Caixa' }, { focar: true, persistir: false });
    }

    if (rotaInicial && rotaInicial.caminho) {
      const cam = rotaInicial.caminho;
      this.abrir({
        tipo: 'arquivo',
        caminho: cam,
        linha: rotaInicial.linha || null,
        chave: `arq:${area}:${cam}`,
        titulo: cam.split('/').pop() || cam,
      }, { focar: true, persistir: false, push: false });
    } else if (rotaInicial && rotaInicial.vista && (rotaInicial.vista !== 'caixa' || rotaInicial.explicita)) {
      const v = rotaInicial.vista;
      const tipo = ['apps', 'conexoes', 'config'].includes(v) ? 'app' : v === 'navegador' ? 'navegador' : v === 'terminal' ? 'terminal' : v === 'arquivos' ? 'arquivo' : 'orq';
      const semVista = this.aoMontarDinamico && (
        (v === 'navegador' && !(estado.eu && estado.eu.capacidades && estado.eu.capacidades.navegador_interno === false))
        || (v === 'terminal' && !(estado.eu && estado.eu.capacidades && estado.eu.capacidades.terminal === false))
      );
      this.abrir({
        tipo,
        vista: semVista ? null : v,
        subvista: rotaInicial.subvista || null,
        chave: `${tipo}:${v}`,
        titulo: ROTULOS_VISTAS[v] || v,
      }, { focar: true, persistir: false, push: false });
    }
  }

  fecharPopLista() {
    if (!this.popListaAberto) return;
    this.popListaAberto.remove();
    this.popListaAberto = null;
  }

  abrirPopLista(painel, ancora) {
    this.fecharPopLista();
    const pop = h('div.abas-pop', { role: 'dialog', 'aria-label': 'Todas as abas do painel' });
    const campoBusca = painel.abas.length >= 8
      ? h('input.campo.abas-pop-busca', { type: 'search', placeholder: 'Buscar aba aberta…', 'aria-label': 'Buscar aba aberta', autocomplete: 'off' })
      : null;
    const ul = h('ul.abas-pop-lista');

    const desenhar = () => {
      const q = campoBusca ? campoBusca.value.trim().toLowerCase() : '';
      const vis = painel.abas.filter((a) => !q || `${a.titulo} ${a.vista || ''} ${a.caminho || ''}`.toLowerCase().includes(q));
      limpar(ul, vis.length
        ? vis.map((a) => h('li.abas-pop-item',
          h('button.botao.fantasma.abas-pop-ir', {
            type: 'button',
            'data-aba-id': a.id,
            classe: a.id === painel.ativaId ? 'ativa' : '',
            on: {
              click: () => { this.fecharPopLista(); this.ativar(a.id, painel.id, true); },
              contextmenu: (e) => {
                if (!this.aoMenuContextoAba) return;
                e.preventDefault();
                e.stopPropagation();
                const ancora = e.currentTarget;
                this.fecharPopLista();
                this.aoMenuContextoAba(a, painel, e, ancora);
              },
              keydown: (e) => {
                if ((e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) && this.aoMenuContextoAba) {
                  e.preventDefault();
                  e.stopPropagation();
                  const ancora = e.currentTarget;
                  this.fecharPopLista();
                  this.aoMenuContextoAba(a, painel, e, ancora);
                }
              },
            },
          }, this.iconeDaAba(a), this.tituloM73(a.titulo)),
          botao('', { classe: 'fantasma pequeno icone', icone: 'fechar', rotuloAria: `Fechar ${a.titulo}` }, () => {
            this.fechar(a.id);
            this.fecharPopLista();
          }),
        ))
        : h('li.apoio.abas-pop-vazio', 'Nenhuma aba encontrada.'),
      );
    };

    if (campoBusca) campoBusca.addEventListener('input', desenhar);
    desenhar();
    limpar(pop, campoBusca, ul);
    ancora.parentNode.append(pop);
    this.popListaAberto = pop;
    if (campoBusca) campoBusca.focus();
  }

  abrirFolhaMobile() {
    if (!this.folha || !this.folhaVeu) return;
    this.renderFolhaMobile();
    this.folhaVeu.hidden = false;
    this.folha.hidden = false;
    const primeiro = this.folha.querySelector('input, button');
    if (primeiro) primeiro.focus();
  }

  fecharFolhaMobile(focar = false) {
    if (!this.folha || this.folha.hidden) return;
    this.folha.hidden = true;
    if (this.folhaVeu) this.folhaVeu.hidden = true;
    if (focar && $('bt-mob-abas')) $('bt-mob-abas').focus();
  }

  renderFolhaMobile() {
    if (!this.folha) return;
    const todas = this.todasAbas();
    const campo = todas.length >= 8
      ? h('input.campo', { type: 'search', placeholder: 'Buscar aba aberta…', 'aria-label': 'Buscar aba aberta', autocomplete: 'off' })
      : null;
    const corpo = h('div.folha-abas-grupos');

    const desenhar = () => {
      const q = campo ? campo.value.trim().toLowerCase() : '';
      const grupos = [
        ['orq', 'Orquestração e Conversas'],
        ['arquivos', 'Arquivos da VPS'],
        ['ferramentas', 'Navegador, Terminal e Apps'],
      ];
      const blocos = [];
      for (const [id, rot] of grupos) {
        const itens = todas.filter(({ aba }) => grupoMobileDaAba(aba) === id && (!q || aba.titulo.toLowerCase().includes(q)));
        if (!itens.length) continue;
        blocos.push(h('section.folha-abas-grupo',
          h('h3', `${rot} (${itens.length})`),
          h('ul.folha-abas-lista', itens.map(({ painel, aba }) => {
            const ativa = aba.id === this.abaAtiva()?.id;
            return h('li.folha-abas-item',
              h('button.botao.fantasma.folha-aba-bt', {
                type: 'button',
                'data-aba-id': aba.id,
                classe: ativa ? 'ativa' : '',
                on: {
                  click: () => { this.fecharFolhaMobile(); this.ativar(aba.id, painel.id, true); },
                  contextmenu: (e) => {
                    if (!this.aoMenuContextoAba) return;
                    e.preventDefault();
                    e.stopPropagation();
                    const ancora = e.currentTarget;
                    this.fecharFolhaMobile(false);
                    this.aoMenuContextoAba(aba, painel, e, ancora);
                  },
                  keydown: (e) => {
                    if ((e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) && this.aoMenuContextoAba) {
                      e.preventDefault();
                      e.stopPropagation();
                      const ancora = e.currentTarget;
                      this.fecharFolhaMobile(false);
                      this.aoMenuContextoAba(aba, painel, e, ancora);
                    }
                  },
                },
              }, this.iconeDaAba(aba), this.tituloM73(aba.titulo)),
              botao('', { classe: 'fantasma icone', icone: 'fechar', rotuloAria: `Fechar ${aba.titulo}` }, async () => {
                await this.fechar(aba.id);
                if (!this.folha.hidden) this.renderFolhaMobile();
              }),
            );
          })),
        ));
      }
      limpar(corpo, blocos.length ? blocos : h('p.apoio', 'Nenhuma aba encontrada.'));
    };

    if (campo) campo.addEventListener('input', desenhar);
    desenhar();
    limpar(this.folha,
      h('div.mais-cab',
        h('strong', `Abas abertas (${todas.length})`),
        botao('', { classe: 'fantasma icone', icone: 'fechar', rotuloAria: 'Fechar lista de abas' }, () => this.fecharFolhaMobile(true)),
      ),
      campo,
      corpo,
    );
  }

  iconeDaAba(aba) {
    if (aba.tipo === 'conversa' && aba.sessao) {
      const s = estado.sessoes.get(aba.sessao);
      return criarAvatar((s && s.agente) || aba.sessao, (s && s.estado) || 'livre', 'pp', undefined, { animar: !!(s && s.estado === 'rodando') });
    }
    const nome = ICONE_TIPO[aba.vista] || ICONE_TIPO[aba.tipo] || 'arquivo';
    return icone(nome);
  }

  tituloM73(texto) {
    const sp = h('span.aba-nav-tit');
    revelarEm(sp, txt(texto));
    return sp;
  }

  sinalEstadoAba(aba) {
    if (aba.suja) return h('span.aba-suja', { title: 'Alteração não salva', 'aria-label': 'Não salvo' }, '●');
    if (aba.tipo === 'conversa' && aba.sessao) {
      const s = estado.sessoes.get(aba.sessao);
      if (s && s.estado === 'rodando') return h('span.ag-ativo', { 'aria-hidden': 'true' }, ...Array.from({ length: 8 }, () => h('i')));
      if (s && (s.estado === 'esperando_permissao' || pendentesDaSessao(s.sessao).length > 0)) return h('span.aba-ponto.vez', { 'aria-hidden': 'true' });
      if (s && sessaoParada(s)) return h('span.aba-ponto.erro', { 'aria-hidden': 'true' });
      if (sessaoNaoLida(aba.sessao)) return h('span.aba-ponto.nao-lida', { title: 'Não lida', 'aria-label': 'Não lida' });
    }
    if (aba.vista === 'porti' && estado.permissoes.size > 0) {
      const tem = [...estado.permissoes.values()].some((r) => r.situacao === 'pendente');
      if (tem) return h('span.aba-ponto.vez', { 'aria-hidden': 'true' });
    }
    return null;
  }

  montarBarraAbas(painel) {
    const ehSplit = this.paineis.length > 1 && this.ehDesktopLargo();
    const faixa = h('div.abas-faixa', { role: 'tablist', 'aria-label': `Abas do painel ${painel.id}` });

    for (const aba of painel.abas) {
      const ativa = aba.id === painel.ativaId;
      const item = h('div.aba-nav', {
        role: 'tab',
        tabindex: ativa ? '0' : '-1',
        'aria-selected': ativa ? 'true' : 'false',
        'data-aba-id': aba.id,
        'data-aba-tipo': aba.tipo,
        draggable: this.ehDesktopLargo() ? 'true' : 'false',
        title: aba.titulo,
        classe: `${ativa ? 'ativa' : ''}${aba.tipo === 'conversa' && aba.sessao && sessaoNaoLida(aba.sessao) ? ' nao-lida' : ''}${aba.tipo === 'conversa' && aba.sessao && sessaoFixada(aba.sessao) ? ' fixada' : ''}`.trim(),
        on: {
          click: (e) => {
            if (e.target.closest('.aba-fechar')) return;
            this.ativar(aba.id, painel.id, true);
          },
          contextmenu: (e) => {
            if (!this.aoMenuContextoAba) return;
            e.preventDefault();
            e.stopPropagation();
            this.aoMenuContextoAba(aba, painel, e, item);
          },
          auxclick: (e) => {
            if (e.button === 1) {
              e.preventDefault();
              this.fechar(aba.id);
            }
          },
          keydown: (e) => {
            if (e.key === 'Enter' || e.key === ' ') {
              e.preventDefault();
              this.ativar(aba.id, painel.id, true);
            } else if (e.key === 'ArrowRight') {
              e.preventDefault();
              this.navegarRelativo(1);
            } else if (e.key === 'ArrowLeft') {
              e.preventDefault();
              this.navegarRelativo(-1);
            } else if ((e.key === 'ContextMenu' || (e.shiftKey && e.key === 'F10')) && this.aoMenuContextoAba) {
              e.preventDefault();
              e.stopPropagation();
              this.aoMenuContextoAba(aba, painel, e, item);
            }
          },
          dragstart: (e) => {
            if (e.dataTransfer) {
              e.dataTransfer.setData('text/plain', aba.id);
              e.dataTransfer.effectAllowed = 'move';
            }
            item.classList.add('arrastando');
          },
          dragend: () => item.classList.remove('arrastando'),
          dragover: (e) => { e.preventDefault(); item.classList.add('drop-antes'); },
          dragleave: () => item.classList.remove('drop-antes'),
          drop: (e) => {
            e.preventDefault();
            item.classList.remove('drop-antes');
            const idOrigem = e.dataTransfer ? e.dataTransfer.getData('text/plain') : '';
            if (idOrigem && idOrigem !== aba.id) this.moverAba(idOrigem, painel.id, aba.id);
          },
        },
      },
        this.iconeDaAba(aba),
        this.tituloM73(aba.titulo),
        this.sinalEstadoAba(aba),
        botao('', {
          classe: 'fantasma pequeno icone aba-fechar',
          icone: 'fechar',
          rotuloAria: `Fechar aba ${aba.titulo}`,
          tabindex: '-1',
        }, (e) => {
          e.stopPropagation();
          this.fechar(aba.id);
        }),
      );
      faixa.append(item);
    }
    setTimeout(() => faixa.querySelector('.ativa')?.scrollIntoView?.({ block: 'nearest' }));

    const btNova = botao('', {
      id: painel.id === 'p1' ? 'bt-nova-aba' : undefined,
      classe: 'fantasma pequeno icone',
      icone: 'novo',
      rotuloAria: 'Nova aba (Alt T)',
      title: 'Nova aba (Alt+T)',
    }, () => this.abrir({ tipo: 'nova', chave: `nova:${this.uid}`, titulo: 'Nova aba' }, { focar: true, persistir: false }));

    const btLista = botao('', {
      classe: 'fantasma pequeno icone',
      icone: 'chevronBaixo',
      rotuloAria: 'Listar todas as abas',
      title: `Todas as abas (${painel.abas.length})`,
    }, (e) => this.abrirPopLista(painel, e.currentTarget));

    const acoes = h('div.barra-abas-acoes',
      btNova,
      h('span.abas-pop-wrap', btLista),
      this.ehDesktopLargo() ? botao('', {
        id: painel.id === 'p1' ? 'bt-dividir-painel' : undefined,
        classe: 'fantasma pequeno icone',
        icone: this.splitDir === 'h' ? 'dividirV' : 'dividir',
        rotuloAria: 'Dividir painel',
        title: this.paineis.length > 1 ? 'Alternar divisão H/V' : 'Dividir lado a lado (Alt+\\)',
      }, () => this.dividirPainel(this.splitDir === 'h' ? 'v' : 'h')) : null,
      ehSplit ? botao('', {
        classe: 'fantasma pequeno icone',
        icone: 'foco',
        rotuloAria: this.maximizadoId === painel.id ? 'Restaurar divisão' : 'Maximizar painel',
        title: this.maximizadoId === painel.id ? 'Restaurar divisão' : 'Maximizar painel',
      }, () => this.alternarMaximizarPainel(painel.id)) : null,
      ehSplit ? botao('', {
        classe: 'fantasma pequeno icone',
        icone: 'fechar',
        rotuloAria: 'Fechar painel dividido',
        title: 'Fechar este painel',
      }, () => this.fecharPainel(painel.id)) : null,
    );

    return h('div.barra-abas', {
      id: painel.id === 'p1' ? 'barra-abas' : undefined,
      on: {
        dragover: (e) => e.preventDefault(),
        drop: (e) => {
          if (e.target.closest('.aba-nav')) return;
          e.preventDefault();
          const arq = this.extrairArquivoDrop(e);
          if (arq && this.aoSoltarArquivo) {
            this.painelFoco = painel.id;
            this.aoSoltarArquivo(arq, painel.id);
            return;
          }
          const idOrigem = e.dataTransfer ? e.dataTransfer.getData('text/plain') : '';
          if (idOrigem && !idOrigem.startsWith('arq:')) this.moverAba(idOrigem, painel.id, null);
        },
      },
    }, faixa, acoes);
  }

  montarCorpoAba(aba) {
    if (!aba) return h('div.vazio', h('p.apoio', 'Nenhuma aba aberta.'));

    if (aba.tipo === 'nova') {
      const atalhos = [
        ['caixa', 'Caixa (Orquestração)', 'caixa', () => this.abrir({ tipo: 'orq', vista: 'caixa', chave: 'orq:caixa', titulo: 'Caixa' })],
        ['porti', 'Por ti (Permissões e Dúvidas)', 'porti', () => this.abrir({ tipo: 'orq', vista: 'porti', chave: 'orq:porti', titulo: 'Por ti' })],
        ['subir', 'Subir (Entregas e Fiscal)', 'subir', () => this.abrir({ tipo: 'orq', vista: 'subir', chave: 'orq:subir', titulo: 'Subir' })],
        ['equipe', 'Equipe (Funcionários e Memória)', 'equipe', () => this.abrir({ tipo: 'orq', vista: 'equipe', chave: 'orq:equipe', titulo: 'Equipe' })],
        ['agenda', 'Agenda (Tarefas, Rotinas e Webhooks)', 'agenda', () => this.abrir({ tipo: 'orq', vista: 'agenda', chave: 'orq:agenda', titulo: 'Agenda' })],
        ['arquivos', 'Arquivos da VPS', 'pasta', () => this.abrir({ tipo: 'arquivo', vista: 'arquivos', chave: 'arquivo:arquivos', titulo: 'Arquivos da VPS' })],
        ['navegador', 'Navegador interno', 'globo', () => this.abrir({ tipo: 'navegador', chave: `nav:${this.uid}`, titulo: 'Navegador interno', novaInstancia: true })],
        ['terminal', 'Terminal', 'terminal', () => this.abrir({ tipo: 'terminal', chave: `term:${this.uid}`, titulo: 'Terminal' })],
        ['apps', 'Apps e Publicados', 'apps', () => this.abrir({ tipo: 'app', vista: 'apps', chave: 'app:apps', titulo: 'Apps' })],
      ];
      return h('section.vista.nova-aba-vista',
        h('div.vista-cab', h('h1', 'Nova aba')),
        h('p.apoio', 'Escolha o que abrir neste painel. Use Alt+\\ no desktop para dividir lado a lado.'),
        h('ul.lista.grade', atalhos.map(([id, rot, ic, fn]) => h('li',
          h('button.cartao.nova-aba-card', { type: 'button', 'data-nova-atalho': id, on: { click: fn } },
            icone(ic),
            h('strong', rot),
          ),
        ))),
      );
    }

    if (!aba.vista) {
      const mapa = aba.tipo === 'app' && aba.slug ? [this.iframesApp, 'div.app-aba-host', 'data-aba-app', aba.slug, this.aoMontarDinamico]
        : aba.tipo === 'navegador' ? [this.corposNav, 'div.nav-aba-host', 'data-aba-nav', aba.id, this.aoMontarDinamico]
          : aba.tipo === 'terminal' ? [this.corposTerm, 'div.term-aba-host', 'data-aba-term', aba.id, this.aoMontarDinamico]
            : aba.tipo === 'arquivo' && aba.caminho ? [this.corposArquivo, 'div.arq-aba-host', 'data-aba-arquivo', aba.caminho, this.aoMontarArquivo]
              : null;
      if (mapa && mapa[4]) {
        let box = mapa[0].get(aba.id);
        if (!box) {
          box = h(mapa[1], { [mapa[2]]: mapa[3] });
          mapa[0].set(aba.id, box);
          mapa[4](aba, box);
        }
        return box;
      }
      if (aba.tipo === 'app' && aba.slug) {
        let box = this.iframesApp.get(aba.id);
        if (!box) {
          const urlSegura = aba.modoAbertura === 'aba_isolada' ? validarOrigemAppIsolado(aba.urlIsolada) : null;
          box = urlSegura ? h('div.app-aba-wrap', criarIframeAppIsolado(urlSegura, aba.titulo)) : h('div.vista', h('div.cartao.em-breve', h('h2', aba.titulo)));
          this.iframesApp.set(aba.id, box);
        }
        return box;
      }
    }

    if (aba.vista) {
      const el = this.obterElementoVista(aba.vista);
      if (el) {
        el.hidden = false;
        return el;
      }
    }

    if (aba.tipo === 'conversa' && aba.sessao) {
      if (this.conversaAcoplada(aba.sessao)) {
        const alt = this.painel().abas.find((a) => a.tipo !== 'conversa' && a.vista);
        const elAlt = alt ? this.obterElementoVista(alt.vista) : this.obterElementoVista('caixa');
        if (elAlt && (elAlt.hidden || (elAlt.parentNode && elAlt.parentNode.id === 'vistas-deposito'))) {
          elAlt.hidden = false;
          return elAlt;
        }
        return h('div.vista', { 'data-conversa-acoplada': aba.sessao, hidden: true });
      }
      return h('div.vista',
        h('div.cartao',
          h('h2', aba.titulo),
          botao('Abrir conversa', { classe: 'primario' }, () => this.focarPainelConversa(aba.sessao)),
        ),
      );
    }

    return h('div.vista', h('div.cartao.em-breve', h('h2', aba.titulo), h('p', 'Conteúdo da aba em preparação.')));
  }

  montarDivisoriaSplit(splitEl) {
    const dir = this.splitDir === 'v' ? 'v' : 'h';
    const div = h('div.split-div', {
      role: 'separator',
      'aria-orientation': dir === 'v' ? 'horizontal' : 'vertical',
      'aria-label': 'Redimensionar divisão dos painéis',
      'aria-valuemin': '20',
      'aria-valuemax': '80',
      'aria-valuenow': this.splitPct,
      tabindex: '0',
      title: 'Arraste para redimensionar · duplo clique iguala 50/50',
    });

    const aplicar = (v) => {
      this.splitPct = validarSplit(v);
      splitEl.setAttribute('data-split', this.splitPct);
      div.setAttribute('aria-valuenow', this.splitPct);
      this.salvar();
    };

    let arrastando = false;
    div.addEventListener('pointerdown', (e) => {
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      e.preventDefault();
      arrastando = true;
      div.classList.add('arrastando');
      if (typeof div.setPointerCapture === 'function' && e.pointerId !== undefined) {
        try { div.setPointerCapture(e.pointerId); } catch {  }
      }
    });
    div.addEventListener('pointermove', (e) => {
      if (!arrastando) return;
      const r = splitEl.getBoundingClientRect();
      if (!(r.width > 0 && r.height > 0)) return;
      const pct = dir === 'v'
        ? ((e.clientY - r.top) / r.height) * 100
        : ((e.clientX - r.left) / r.width) * 100;
      aplicar(pct);
    });
    const soltar = () => {
      if (!arrastando) return;
      arrastando = false;
      div.classList.remove('arrastando');
    };
    div.addEventListener('pointerup', soltar);
    div.addEventListener('pointercancel', soltar);
    div.addEventListener('lostpointercapture', soltar);
    div.addEventListener('dblclick', () => aplicar(50));
    div.addEventListener('keydown', (e) => {
      const atual = Number(this.splitPct) || 50;
      if ((dir === 'h' && e.key === 'ArrowLeft') || (dir === 'v' && e.key === 'ArrowUp')) {
        e.preventDefault(); aplicar(atual - 5);
      } else if ((dir === 'h' && e.key === 'ArrowRight') || (dir === 'v' && e.key === 'ArrowDown')) {
        e.preventDefault(); aplicar(atual + 5);
      } else if (e.key === 'Home') {
        e.preventDefault(); aplicar(20);
      } else if (e.key === 'End') {
        e.preventDefault(); aplicar(80);
      } else if (e.key === 'Enter' || e.key === '0') {
        e.preventDefault(); aplicar(50);
      }
    });
    return div;
  }

  extrairArquivoDrop(e) {
    if (!e || !e.dataTransfer) return null;
    const raw = e.dataTransfer.getData('application/x-nucleo-arquivo');
    if (raw) {
      try {
        const obj = JSON.parse(raw);
        if (obj && typeof obj.caminho === 'string' && obj.caminho) return obj;
      } catch {  }
    }
    const txtDado = e.dataTransfer.getData('text/plain') || '';
    if (txtDado.startsWith('arq:') && txtDado.length > 4) {
      const cam = txtDado.slice(4);
      return { caminho: cam, nome: cam.split('/').pop() || cam };
    }
    return null;
  }

  montarPainel(p) {
    const ativa = p.abas.find((a) => a.id === p.ativaId) || p.abas[0] || null;
    const focado = p.id === this.painelFoco;
    if (p.recolhido && this.paineis.length > 1) {
      return h('section.painel-aba.recolhido', { 'data-painel': p.id, 'aria-label': `Painel ${p.id} recolhido` },
        botao('', { classe: 'fantasma pequeno icone', icone: 'chevron', rotuloAria: 'Expandir painel recolhido' }, () => this.alternarRecolherPainel(p.id)),
        h('div.recolhido-abas', p.abas.map((a) => {
          const bt = botao('', {
            classe: 'fantasma pequeno icone',
            rotuloAria: a.titulo,
            title: a.titulo,
          }, () => this.ativar(a.id, p.id, true));
          bt.append(this.iconeDaAba(a));
          return bt;
        })),
      );
    }
    const corpo = h('div.aba-palco-corpo', this.montarCorpoAba(ativa));
    const sec = h('section.painel-aba', {
      'data-painel': p.id,
      classe: focado ? 'focado' : '',
      on: {
        pointerdown: () => { this.painelFoco = p.id; },
        dragover: (e) => {
          const tipos = e.dataTransfer && e.dataTransfer.types ? [...e.dataTransfer.types] : [];
          if (tipos.includes('application/x-nucleo-arquivo')) {
            e.preventDefault();
            sec.classList.add('drop-arquivo');
          }
        },
        dragleave: () => sec.classList.remove('drop-arquivo'),
        drop: (e) => {
          sec.classList.remove('drop-arquivo');
          const arq = this.extrairArquivoDrop(e);
          if (arq && this.aoSoltarArquivo) {
            e.preventDefault();
            this.painelFoco = p.id;
            this.aoSoltarArquivo(arq, p.id);
          }
        },
      },
    },
      this.montarBarraAbas(p),
      corpo,
    );
    return sec;
  }

  atualizarEstadosAbas() {
    if (!this.raiz) return;
    for (const el of this.raiz.querySelectorAll('.aba-nav[data-aba-id]')) {
      const id = el.getAttribute('data-aba-id');
      const ach = this.todasAbas().find((x) => x.aba.id === id);
      if (!ach || ach.aba.tipo !== 'conversa' || !ach.aba.sessao) continue;
      const s = estado.sessoes.get(ach.aba.sessao);
      const av = el.querySelector('.av-casulo');
      if (av && s) definirEstadoAvatar(av, s.estado || 'livre', { animar: s.estado === 'rodando' });
    }
  }

  render() {
    if (!this.raiz) return;
    const deposito = $('vistas-deposito');
    if (deposito) {
      for (const v of this.raiz.querySelectorAll('.vista[id^="vista-"]')) {
        v.hidden = true;
        deposito.append(v);
      }
    }

    const largo = this.ehDesktopLargo();
    const total = this.todasAbas().length;
    this.aoMudarContagem(total);

    if (!largo || this.paineis.length <= 1 || this.maximizadoId) {
      const alvo = this.maximizadoId ? this.painel(this.maximizadoId) : this.painel();
      limpar(this.raiz, this.montarPainel(alvo));
      return;
    }

    const splitEl = h('div.split-no', {
      'data-dir': this.splitDir === 'v' ? 'v' : 'h',
      'data-split': validarSplit(this.splitPct),
    });
    const p1 = this.montarPainel(this.paineis[0]);
    const div = this.montarDivisoriaSplit(splitEl);
    const p2 = this.montarPainel(this.paineis[1]);
    splitEl.append(p1, div, p2);
    limpar(this.raiz, splitEl);
  }
}
