// Vista Conexões (W-39, W-65..W-67, W-136, W-143): Servidores (padrão; /conexoes, /conexoes/maquinas e /nos
// são atalhos) + Navegadores, Conectores, Integrações e Chaves. O pareamento de Nó do Núcleo fica na tela
// própria /conexoes/servidores/parear (VistaNos), e a rede do nó em /conexoes/maquinas/{no}/rede.
// Contadores nas abas sinalizam pedidos pendentes (Navegadores, Conectores e Chaves).

import { h, botao, limpar } from '../dom.js';
import { estado, ouvir, emitir, logado, vistaVisivel, rotuloNo } from '../estado.js';
import { ehErroImportModulo } from '../api.js';
import { avisar } from '../dialogos.js';
import { txt, PRODUTO } from '../util.js';
import { VistaNos } from './nos.js';
import { carregarCssN4, blocoErroN4 } from './n4t-comum.js';
import { PainelConectores, PainelIntegracoes, PainelNavegadores, PainelChaves, lerContadores } from './n4t-conexoes.js';
import { PainelNuvemArquivos } from './nuvem-arquivos.js';
import { PainelUsoRede, podeVerRede } from './n4t-rede.js';

export const SUBVISTAS_CONEXOES = [
  ['servidores', 'Servidores'],
  ['computadores', 'Computadores'],
  ['navegadores', 'Navegadores'],
  ['proxies', 'Proxies'],
  ['conectores', 'Conectores'],
  ['integracoes', 'Integrações'],
  ['nuvem', 'Nuvem'],
  ['chaves', 'Chaves'],
  ['colab', 'Colab'],
];

export const GRUPOS_CONEXOES = [
  { id: 'maquinas', rotulo: 'Máquinas', itens: ['servidores', 'computadores'] },
  { id: 'rede_web', rotulo: 'Rede & Web', itens: ['navegadores', 'proxies'] },
  { id: 'apps_cofre', rotulo: 'Apps & Cofre', itens: ['conectores', 'integracoes', 'nuvem', 'chaves'] },
  { id: 'compute', rotulo: 'Compute', itens: ['colab'] },
];

const RE_NO = /^(?!\.+$)[A-Za-z0-9._:-]{1,128}$/;

let cssConexoesPedido = false;
export function garantirCssConexoes() {
  if (cssConexoesPedido || typeof document === 'undefined' || !document.head) return;
  cssConexoesPedido = true;
  if (document.getElementById('css-lazy-conexoes')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-conexoes';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/conexoes.css', import.meta.url).href;
  document.head.append(link);
}

/** URL canônica de uma sub-vista (a de Rede leva o nó). */
export function rotaSubvistaConexoes(id) {
  const m = /^rede:(.+)$/.exec(txt(id));
  if (m && RE_NO.test(m[1])) return `/conexoes/maquinas/${encodeURIComponent(m[1])}/rede`;
  if (id === 'parear') return '/conexoes/servidores/parear';
  return SUBVISTAS_CONEXOES.some((x) => x[0] === id) ? `/conexoes/${id}` : '/conexoes/servidores';
}

export class VistaConexoes {
  constructor(raiz, { aoNovaSessao, aoNovoPedido, obterAbas } = {}) {
    this.depsSrv = { aoNovaSessao, aoNovoPedido, obterAbas };
    carregarCssN4();
    garantirCssConexoes();
    this.raiz = raiz;
    this.subvista = 'servidores';
    this.noRede = '';
    this.abas = new Map();
    this.conts = new Map();
    this.optsSel = new Map();
    this.contadores = null;
    this.ctlCont = null;
    this.menuConectarAberto = false;

    const redesenhar = () => { if (vistaVisivel(this.raiz)) this.renderExtra(); };
    this.paineis = {
      conectores: new PainelConectores({ aoMudar: redesenhar, aoIrChaves: (nome) => this.irChaves(nome) }),
      integracoes: new PainelIntegracoes({ aoMudar: redesenhar, aoIrChaves: (nome) => this.irChaves(nome) }),
      navegadores: new PainelNavegadores({ aoMudar: redesenhar }),
      nuvem: new PainelNuvemArquivos({ aoMudar: redesenhar, aoIrChaves: (nome) => this.irChaves(nome) }),
      chaves: new PainelChaves({ aoMudar: redesenhar }),
    };
    this.rede = null;

    this.btParear = botao('Parear máquina', { classe: 'fantasma pequeno', icone: 'novo', 'data-acao': 'parear', hidden: true }, () => this.parear());
    this.btConectar = botao('+ Conectar', {
      classe: 'primario',
      'data-acao': 'conectar-rapido',
      'aria-expanded': 'false',
      'aria-haspopup': 'menu',
    }, (e) => {
      if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
      this.alternarMenuConectar();
    });
    this.menuConectar = h('div.cx-conectar-pop', { role: 'menu', 'aria-label': 'Adicionar conexão', hidden: true },
      botao('Servidor SSH', { classe: 'fantasma pequeno', icone: 'terminal', role: 'menuitem', 'data-conectar-opcao': 'ssh' }, () => this.conectarOpcao('ssh')),
      botao('Parear Nó', { classe: 'fantasma pequeno', icone: 'novo', role: 'menuitem', 'data-conectar-opcao': 'parear' }, () => this.conectarOpcao('parear')),
      botao('PC Desktop', { classe: 'fantasma pequeno', icone: 'globo', role: 'menuitem', 'data-conectar-opcao': 'computadores' }, () => this.conectarOpcao('computadores')),
      botao('Extensão Chrome', { classe: 'fantasma pequeno', icone: 'globo', role: 'menuitem', 'data-conectar-opcao': 'navegadores' }, () => this.conectarOpcao('navegadores')),
      botao('Proxy', { classe: 'fantasma pequeno', icone: 'chave', role: 'menuitem', 'data-conectar-opcao': 'proxies' }, () => this.conectarOpcao('proxies')),
      botao('Conta Colab', { classe: 'fantasma pequeno', icone: 'novo', role: 'menuitem', 'data-conectar-opcao': 'colab' }, () => this.conectarOpcao('colab')),
    );
    this.cabAcoes = h('div.cx-cab-acoes', this.btParear, this.btConectar, this.menuConectar);

    this.boxMaquinas = h('div.lista');
    this.boxRedeAtalho = h('div.n4t-rede-atalhos', { hidden: true });
    this.boxExtra = h('div.lista.n4t-corpo', { hidden: true });
    this.boxServidores = h('div', { hidden: true });
    this.boxComputadores = h('div.n4t-corpo', { hidden: true });
    this.boxProxies = h('div.n4t-corpo', { hidden: true });
    this.boxColab = h('div', { hidden: true });
    this.painelComp = null;
    this.compInst = null;
    this.painelProxies = null;
    this.proxiesInst = null;
    this.painelColab = null;
    this.colabInst = null;
    this.contadorColab = 0;
    this.vistaNos = new VistaNos(this.boxMaquinas, { aoNovaSessao, embutida: true });

    const mapaRotulo = new Map(SUBVISTAS_CONEXOES);
    this.selSubvista = h('select.campo.cx-subvista-sel', {
      'aria-label': 'Escolher sub-vista de Conexões',
      'data-cx-select': '1',
      on: { change: () => this.definirSubvista(this.selSubvista.value, true) },
    }, GRUPOS_CONEXOES.map((g) => h('optgroup', { label: g.rotulo },
      g.itens.map((id) => {
        const opt = h('option', { value: id, selected: id === this.subvista ? true : undefined }, mapaRotulo.get(id) || id);
        this.optsSel.set(id, opt);
        return opt;
      }))));

    const itensTrilho = [];
    GRUPOS_CONEXOES.forEach((g, gi) => {
      if (gi > 0) itensTrilho.push(h('span.cx-grupo-sep', { 'aria-hidden': 'true' }));
      for (const id of g.itens) {
        const rot = mapaRotulo.get(id) || id;
        const cont = h('span.sub-cont.n4t-cont', { hidden: true, 'data-cont': id });
        const b = h('a.sub-aba', {
          href: rotaSubvistaConexoes(id),
          role: 'tab',
          'aria-selected': id === this.subvista ? 'true' : 'false',
          'data-subvista': id,
          'data-grupo': g.id,
        }, rot, cont);
        b.addEventListener('click', (e) => {
          if (e && (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey)) return;
          if (e) e.preventDefault();
          this.definirSubvista(id, true);
        });
        this.abas.set(id, b);
        this.conts.set(id, cont);
        itensTrilho.push(b);
      }
    });

    const barra = h('div.sub-abas.cx-trilho', { role: 'tablist', 'aria-label': 'Sub-vistas de Conexões' }, ...itensTrilho);
    const navWrap = h('div.cx-nav-wrap', this.selSubvista, barra);

    limpar(raiz,
      h('div.vista-cab', h('h1', 'Conexões'), this.cabAcoes),
      navWrap,
      this.boxRedeAtalho,
      this.boxMaquinas,
      this.boxServidores,
      this.boxComputadores,
      this.boxProxies,
      this.boxColab,
      this.boxExtra,
    );

    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      this._fecharMenuFora = (e) => {
        if (!this.menuConectarAberto) return;
        const alvo = e && e.target;
        if (alvo && typeof alvo.closest === 'function' && alvo.closest('.cx-cab-acoes')) return;
        this.fecharMenuConectar();
      };
      this._teclaMenu = (e) => {
        if (this.menuConectarAberto && e && e.key === 'Escape') {
          this.fecharMenuConectar();
          if (typeof this.btConectar.focus === 'function') this.btConectar.focus();
        }
      };
      document.addEventListener('click', this._fecharMenuFora);
      document.addEventListener('keydown', this._teclaMenu);
    }

    ouvir('nos-lista', () => { if (this.subvista === 'parear' && vistaVisivel(this.raiz)) this.desenharAtalhosRede(); });
    // PS-C2: troca de área zera o cache. L-01: só busca de novo se a vista estiver na tela;
    // escondida, recarrega quando voltar (definirSubvista no ativarVistaNaAba).
    ouvir('area-trocada', () => {
      this._zerar();
      limpar(this.boxExtra);
      this.limparServidores();
      this.limparComputadores();
      this.limparProxies();
      this.limparColab();
      if (this.subvista !== 'parear' && vistaVisivel(this.raiz)) this.renderExtra();
    });
    // W-95: sair / 401 zera o cache e o que está desenhado, sem buscar nada.
    ouvir('estado-limpo', () => {
      this._zerar();
      limpar(this.boxExtra);
      this.limparServidores();
      this.limparComputadores();
      this.limparProxies();
      this.limparColab();
    });
    ouvir('n4t-evento', (ev) => {
      const n = ev && typeof ev.nome === 'string' ? ev.nome : '';
      if (n.startsWith('colab.')) {
        if (this.colabInst) this.colabInst.aplicarEventoSse(n, ev.dados || {});
        else if (this.subvista === 'colab' && vistaVisivel(this.raiz)) this.abrirColab();
        return;
      }
      const alvo = n.startsWith('conector.') ? 'conectores' : n.startsWith('navegador.') ? 'navegadores' : n.startsWith('chave.') ? 'chaves' : '';
      if (!alvo) return;
      this.paineis[alvo].zerar();
      this.contadores = null;
      if (vistaVisivel(this.raiz)) { this.carregarContadores(); if (this.subvista === alvo) this.renderExtra(); }
    });
  }

  _zerar() {
    for (const p of Object.values(this.paineis)) p.zerar();
    if (this.rede) this.rede.zerar();
    if (this.ctlCont) this.ctlCont.abort();
    this.ctlCont = null;
    this.contadores = null;
    this.pintarContadores();
  }

  alternarMenuConectar() {
    this.menuConectarAberto = !this.menuConectarAberto;
    this.menuConectar.hidden = !this.menuConectarAberto;
    this.btConectar.setAttribute('aria-expanded', String(this.menuConectarAberto));
    if (this.menuConectarAberto) {
      const prim = this.menuConectar.querySelector('button');
      if (prim && typeof prim.focus === 'function') prim.focus();
    }
  }

  fecharMenuConectar() {
    this.menuConectarAberto = false;
    this.menuConectar.hidden = true;
    this.btConectar.setAttribute('aria-expanded', 'false');
  }

  conectarOpcao(tipo) {
    this.fecharMenuConectar();
    if (tipo === 'ssh') {
      this.definirSubvista('servidores', true);
      import('./servidores-modais.js').then(
        (m) => m.abrirModalServidor('conectar', null, { aoIrParear: () => this.parear() }),
        (e) => { if (ehErroImportModulo(e)) this.falhaSubmodulo(null, e); else throw e; },
      );
      return;
    }
    if (tipo === 'parear') {
      this.parear();
      return;
    }
    this.definirSubvista(tipo, true);
  }

  parear() {
    this.fecharMenuConectar();
    this.definirSubvista('parear', true);
    return this.vistaNos.parear();
  }

  /** "Detalhe" do cartão do nó em Servidores: abre a tela de pareamento no cartão completo do nó (VistaNos). */
  detalheNo(no) {
    this.definirSubvista('parear', true);
    if (!RE_NO.test(txt(no))) return null;
    const el = [...this.boxMaquinas.querySelectorAll('[data-no]')].find((x) => x.getAttribute('data-no') === no) || null;
    if (el) {
      el.setAttribute('tabindex', '-1');
      if (typeof el.scrollIntoView === 'function') el.scrollIntoView({ block: 'start' });
      if (typeof el.focus === 'function') el.focus();
    }
    return el;
  }

  irChaves(nome) {
    this.paineis.chaves.destaque = txt(nome);
    this.definirSubvista('chaves', true);
  }

  definirSubvista(id, porClique = false) {
    let noRede = '';
    const m = /^rede:(.+)$/.exec(txt(id));
    if (m && RE_NO.test(m[1]) && podeVerRede()) {
      noRede = m[1];
      id = 'rede';
    } else if (id !== 'parear' && !SUBVISTAS_CONEXOES.some((x) => x[0] === id)) id = 'servidores'; // 'maquinas' e lixo viram Servidores
    if (this.rede && noRede !== this.noRede) { this.rede.zerar(); this.rede = null; }
    this.subvista = id;
    this.noRede = noRede;
    estado.subvista.conexoes = id === 'rede' ? `rede:${noRede}` : id;
    const abaMarcada = id === 'rede' || id === 'parear' ? 'servidores' : id;
    for (const [k, bt] of this.abas) bt.setAttribute('aria-selected', k === abaMarcada ? 'true' : 'false');
    if (this.selSubvista && this.selSubvista.value !== abaMarcada) this.selSubvista.value = abaMarcada;
    this.fecharMenuConectar();
    if (typeof history !== 'undefined' && typeof location !== 'undefined' && estado.vista === 'conexoes' && !estado.sessaoAberta) {
      const alvo = rotaSubvistaConexoes(estado.subvista.conexoes);
      if (location.pathname !== alvo) {
        if (porClique) history.pushState(null, '', alvo);
        else history.replaceState(null, '', alvo);
      }
    }
    const ehMaq = id === 'parear';
    const ehSrv = id === 'servidores';
    const ehComp = id === 'computadores';
    const ehProxies = id === 'proxies';
    const ehColab = id === 'colab';
    this.btParear.hidden = !ehMaq && !ehSrv;
    this.btConectar.hidden = ehMaq;
    this.boxMaquinas.hidden = !ehMaq;
    this.boxRedeAtalho.hidden = !ehMaq;
    this.boxServidores.hidden = !ehSrv;
    this.boxComputadores.hidden = !ehComp;
    this.boxProxies.hidden = !ehProxies;
    this.boxColab.hidden = !ehColab;
    if (!ehSrv) this.pararServidores();
    this.boxExtra.hidden = ehMaq || ehSrv || ehComp || ehProxies || ehColab;
    if (!vistaVisivel(this.raiz)) return;
    this.carregarContadores();
    if (ehMaq) {
      this.vistaNos.render();
      this.desenharAtalhosRede();
    } else this.renderExtra();
  }

  async carregarContadores() {
    if (!logado() || this.contadores || this.ctlCont) return;
    const ctl = typeof AbortController === 'function' ? new AbortController() : null;
    this.ctlCont = ctl;
    try {
      const c = await lerContadores(ctl ? ctl.signal : undefined);
      if (this.ctlCont !== ctl) return;
      this.contadores = c;
      this.pintarContadores();
    } catch { /* contador é só sinal: sem ele, a aba segue sem número */ } finally {
      if (this.ctlCont === ctl) this.ctlCont = null;
    }
  }

  pintarContadores() {
    for (const [id, el] of this.conts) {
      const n = id === 'colab' ? (Number(this.contadorColab) || 0) : (this.contadores ? Number(this.contadores[id]) || 0 : 0);
      el.hidden = n <= 0;
      el.textContent = n > 0 ? String(n) : '';
      const rot = SUBVISTAS_CONEXOES.find((x) => x[0] === id)[1];
      const bt = this.abas.get(id);
      if (bt) bt.setAttribute('aria-label', n > 0 ? `${rot}, ${n} pendente(s)` : rot);
      const opt = this.optsSel.get(id);
      if (opt) opt.textContent = n > 0 ? `${rot} (${n})` : rot;
    }
  }

  /** Atalho "Rede" por máquina (W-136), só para quem pode ver a rede. */
  desenharAtalhosRede() {
    if (!podeVerRede()) { limpar(this.boxRedeAtalho); this.boxRedeAtalho.hidden = true; return; }
    const nos = Array.isArray(estado.nos) ? estado.nos : [];
    if (!nos.length) { limpar(this.boxRedeAtalho); return; }
    limpar(this.boxRedeAtalho,
      h('span.apoio', 'Rede:'),
      ...nos.slice(0, 12).map((n) => {
        const id = txt(n.no);
        return RE_NO.test(id) ? botao(rotuloNo(n) || id, { classe: 'pequeno fantasma', icone: 'globo', 'data-rede-no': id, rotuloAria: `Rede da máquina ${rotuloNo(n) || id}` }, () => this.definirSubvista(`rede:${id}`, true)) : null;
      }));
  }

  falhaSubmodulo(box, e) {
    if (!ehErroImportModulo(e)) return;
    if (box && vistaVisivel(this.raiz)) limpar(box, blocoErroN4(e));
    else {
      emitir('modulo-lazy', e);
      avisar(`O ${PRODUTO} foi atualizado. Recarregue a página para continuar.`, true);
    }
  }

  /** W-140 / C-33 / TS-18: a aba Servidores só baixa `servidores-painel.js` (e o CSS) no 1º uso. */
  abrirServidores() {
    if (this.painelSrv) return this.painelSrv.then((p) => p && (this.ouvirServidores(), p.recarregar()));
    const prom = Promise.all([import('./servidores-painel.js'), import('./servidores-api.js'), import('./servidores-abas.js')]).then(([{ montarPainelServidores }, api, ab]) => {
      this.srvApi = api;
      this.abSrv = ab;
      if (this.painelSrv !== prom) return null; // sair ou troca de área durante o import: não monta
      return montarPainelServidores(this.boxServidores, {
        ...ab.depsAbasServidores(this.depsSrv),
        embutido: true,
        aoAbrirModal: (tipo, alvo, opc) => import('./servidores-modais.js').then(
          (m) => m.abrirModalServidor(tipo, alvo, { ...opc, aoIrParear: () => this.parear() }),
          (e) => { if (ehErroImportModulo(e)) this.falhaSubmodulo(null, e); else throw e; },
        ),
        aoAbrirRede: (it) => this.definirSubvista(`rede:${txt(it && (it.no || it.id))}`, true),
        aoDetalheNo: (it) => this.detalheNo(txt(it && (it.no || it.id))),
      });
    });
    this.painelSrv = prom;
    prom.then((p) => p && (this.ouvirServidores(), p.recarregar()), (e) => {
      if (this.painelSrv === prom) this.painelSrv = null;
      this.falhaSubmodulo(this.boxServidores, e);
    });
    return prom;
  }

  /** W-95 / PS-C2 (R1 A-1, A-2): sair, 401 ou troca de área desmontam o painel, limpam a aba e zeram o store. */
  limparServidores() {
    this.pararServidores();
    if (this.abSrv) this.abSrv.zerarServidores(); // fecha terminal/SFTP e zera o store
    else if (this.srvApi) this.srvApi.storeServidores.zerar(); // aborta a carga em curso; resposta atrasada é descartada
    const p = this.painelSrv;
    this.painelSrv = null;
    if (p) p.then((x) => x && x.destruir(), () => {});
    limpar(this.boxServidores);
  }

  // servidor.* do SSE da casca chega ao painel enquanto Servidores é a sub-vista de Conexões (mesmo com a vista
  // Conexões escondida); solta ao trocar de sub-vista, ao sair e na troca de área (R2 N-1).
  ouvirServidores() {
    if (!this.soltarSrv && this.abSrv && this.subvista === 'servidores') this.soltarSrv = this.abSrv.assinarRepasseSse();
  }

  pararServidores() {
    if (this.soltarSrv) { this.soltarSrv(); this.soltarSrv = null; }
  }

  /** Sub-vista Computadores: só baixa `n4t-computadores.js` (e o CSS) no 1º uso. */
  abrirComputadores() {
    if (this.painelComp) return this.painelComp.then((p) => p && p.recarregar());
    const prom = import('./n4t-computadores.js').then(({ montarPainelComputadores }) => {
      if (this.painelComp !== prom) return null;
      const inst = montarPainelComputadores(this.boxComputadores, {
        aoIrNavegadores: () => this.definirSubvista('navegadores', true),
      });
      this.compInst = inst;
      return inst;
    });
    this.painelComp = prom;
    prom.catch((e) => {
      if (this.painelComp === prom) this.painelComp = null;
      this.falhaSubmodulo(this.boxComputadores, e);
    });
    return prom;
  }

  limparComputadores() {
    this.compInst = null;
    const p = this.painelComp;
    this.painelComp = null;
    if (p) p.then((x) => x && x.destruir(), () => {});
    limpar(this.boxComputadores);
  }

  /** Sub-vista Proxies: só baixa `proxies-painel.js` (e `proxies.css`) no 1º uso. */
  abrirProxies() {
    if (this.painelProxies) return this.painelProxies.then((p) => p && p.recarregar());
    const prom = import('./proxies-painel.js').then(({ montarPainelProxies }) => {
      if (this.painelProxies !== prom) return null;
      const inst = montarPainelProxies(this.boxProxies);
      this.proxiesInst = inst;
      return inst;
    });
    this.painelProxies = prom;
    prom.catch((e) => {
      if (this.painelProxies === prom) this.painelProxies = null;
      this.falhaSubmodulo(this.boxProxies, e);
    });
    return prom;
  }

  limparProxies() {
    this.proxiesInst = null;
    const p = this.painelProxies;
    this.painelProxies = null;
    if (p) p.then((x) => x && x.destruir(), () => {});
    limpar(this.boxProxies);
  }

  /** CONTRATO.md §8.4: a aba Colab só baixa `colab-painel.js` (e `colab.css`) no 1º uso. */
  abrirColab() {
    if (this.painelColab) return this.painelColab.then((p) => p && p.recarregar());
    const prom = import('./colab-painel.js').then(({ montarPainelColab }) => {
      if (this.painelColab !== prom) return null; // sair ou troca de área durante o import: não monta
      const inst = montarPainelColab(this.boxColab, {
        aoContador: (n) => { this.contadorColab = Number(n) || 0; this.pintarContadores(); },
      });
      this.colabInst = inst;
      return inst;
    });
    this.painelColab = prom;
    prom.then((p) => p && p.recarregar(), (e) => {
      if (this.painelColab === prom) this.painelColab = null;
      this.falhaSubmodulo(this.boxColab, e);
    });
    return prom;
  }

  limparColab() {
    this.contadorColab = 0;
    this.colabInst = null;
    const p = this.painelColab;
    this.painelColab = null;
    if (p) p.then((x) => x && x.destruir(), () => {});
    limpar(this.boxColab);
    this.pintarContadores();
  }

  renderExtra() {
    if (!vistaVisivel(this.raiz)) return;
    if (this.subvista === 'servidores') { this.abrirServidores(); return; }
    if (this.subvista === 'computadores') { this.abrirComputadores(); return; }
    if (this.subvista === 'proxies') { this.abrirProxies(); return; }
    if (this.subvista === 'colab') { this.abrirColab(); return; }
    if (this.subvista === 'rede') {
      if (!this.rede) this.rede = new PainelUsoRede({ aoMudar: () => { if (vistaVisivel(this.raiz)) this.renderExtra(); }, no: this.noRede });
      limpar(this.boxExtra,
        h('div.n4t-cab', h('div.n4t-cab-txt', h('h2', 'Rede · ', h('span.mono', this.noRede)), h('p.apoio', 'Uso de rede medido na base: taxa ao vivo, histórico e cota.')),
          botao('Voltar aos servidores', { classe: 'pequeno', icone: 'voltar', 'data-acao': 'voltar-maquinas' }, () => this.definirSubvista('servidores', true))),
        this.rede.render());
      return;
    }
    const painel = this.paineis[this.subvista];
    if (!painel) return;
    limpar(this.boxExtra, painel.render());
  }

  render() {
    if (this.subvista === 'parear') {
      this.vistaNos.render();
      if (vistaVisivel(this.raiz)) { this.desenharAtalhosRede(); this.carregarContadores(); }
      return;
    }
    if (vistaVisivel(this.raiz)) this.carregarContadores();
    this.renderExtra();
  }
}
