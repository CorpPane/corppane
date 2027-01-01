// Menu lateral (.rail), seletor de Áreas, bloco dedicado de Orquestração,
// bloco de Apps (até 6 fixados 20×20 + Mais apps), gaveta mobile e barra inferior fixa (56 px).
// 100% compatível com CSP C-8 / Trusted Types (PS-C3, PS-C4) e revelação M-73.
import { h, botao, limpar, icone } from './dom.js';
import {
  estado, ouvir, emitir, normalizarCorArea, validarLista, ESTADOS_RAIL,
  contarPendenciasOutrasAreas, contarPendentes, contarAtencaoCaixa, contarSubirEsperando,
  souAdmin, ehSoApps, lerPref, salvarPref,
} from './estado.js';
import { ativasPorRaiz } from './multiAgente.js';
import { revelarEm, segmentar } from './revelar.js';
import { txt, resumoPasta } from './util.js';

const $ = (id) => document.getElementById(id);
const linkMod = (e) => !!(e && ((e.button != null && e.button !== 0) || e.metaKey || e.ctrlKey || e.shiftKey));

const TONS_APP = ['t0', 't1', 't2', 't3', 't4', 't5'];
const ICONES_SEM = new Set();
const ICONE_SLUG = { caixa: 'caixa', securo: 'cadeado', 'monitor-vps': 'nos', obscura: 'olho' };

function svgEmail() {
  const n = 'http://www.w3.org/2000/svg', s = document.createElementNS(n, 'svg');
  for (const [k, v] of [['viewBox', '0 0 24 24'], ['width', '13'], ['height', '13'], ['class', 'icone-svg'], ['aria-hidden', 'true']]) s.setAttribute(k, v);
  for (const d of ['M4 6h16v12H4z', 'M4 7l8 6l8-6']) { const p = document.createElementNS(n, 'path'); p.setAttribute('d', d); s.append(p); }
  return s;
}

function iconeApp(slug, nome) {
  const ic = ICONE_SLUG[slug] ? icone(ICONE_SLUG[slug]) : slug === 'email' ? svgEmail() : (nome.slice(0, 1).toUpperCase() || 'A');
  const fb = h(`span.appic.appic-p.${tomDoNome(nome)}`, { 'aria-hidden': 'true' }, ic);
  if (!slug || ICONES_SEM.has(slug)) return fb;
  const img = h('img.appic-img', { src: `/api/v1/apps/${encodeURIComponent(slug)}/icone`, width: '20', height: '20', alt: '', hidden: true });
  img.addEventListener('load', () => { img.hidden = false; fb.hidden = true; });
  img.addEventListener('error', () => { ICONES_SEM.add(slug); img.remove(); fb.hidden = false; });
  return [img, fb];
}

function tomDoNome(nome) {
  let acc = 0;
  const s = String(nome || '');
  for (let i = 0; i < s.length; i++) acc = (acc * 31 + s.charCodeAt(i)) >>> 0;
  return TONS_APP[acc % TONS_APP.length];
}

function textoComM73(classe, valor) {
  const sp = h(`span${classe ? '.' + classe : ''}`);
  revelarEm(sp, txt(valor));
  return sp;
}

function textoLimpoM73(valor) {
  return segmentar(txt(valor)).segs.map((x) => (x.t !== undefined ? x.t : x.u)).join('');
}

export const sessoesTrabalhandoAgora = (sessoes) => ativasPorRaiz(sessoes).map(([s]) => s);

export class Sidebar {
  constructor(opcoes = {}) {
    this.aoNavegar = opcoes.aoNavegar || (() => {});
    this.aoTrocarArea = opcoes.aoTrocarArea || (() => {});
    this.aoNovaArea = opcoes.aoNovaArea || (() => {});
    this.aoGerenciarAreas = opcoes.aoGerenciarAreas || (() => {});
    this.aoAbrirApp = opcoes.aoAbrirApp || (() => {});
    this.aoLancarApps = opcoes.aoLancarApps || (() => {});
    this.aoAlternarPainelLat = opcoes.aoAlternarPainelLat || (() => {});
    this.aoNovoPedido = opcoes.aoNovoPedido || (() => {});
    this.aoBusca = opcoes.aoBusca || (() => {});
    this.aoTema = opcoes.aoTema || (() => {});
    this.aoAbrirAbasMobile = opcoes.aoAbrirAbasMobile || (() => {});
    this.aoMaisMobile = opcoes.aoMaisMobile || null;
    this.aoNovaAba = opcoes.aoNovaAba || (() => {});

    this.casca = $('casca');
    this.rail = $('rail');
    this.veu = $('rail-veu');
    this.btRecolher = $('bt-rail-recolher');
    this.btArea = $('bt-area');
    this.menuArea = $('menu-area');
    this.areaCor = $('area-cor');
    this.areaNome = $('area-nome');
    this.areaSinal = $('area-sinal');
    this.appsLista = $('rail-apps-lista');
    this.btMaisApps = $('bt-rail-mais-apps');
    this.vivoSec = $('rail-vivo-sec');
    this.vivoLista = $('rail-vivo-lista');
    this.vivoCont = $('rail-vivo-cont');

    this.btMobMenu = $('bt-mob-menu');
    this.mobSinal = $('mob-menu-sinal');
    this.mobAreaCor = $('mob-area-cor');
    this.mobAreaNome = $('mob-area-nome');
    this.btMobAbas = $('bt-mob-abas');
    this.mobAbasCont = $('mob-abas-cont');
    this.btMobNova = $('bt-mob-nova');

    this.gavetaAberta = false;
    this._vivoManual = false;
    this.ultimoPainelLatModo = 'fechado';
    this.estadoRail = validarLista(lerPref('nucleo.rail'), ESTADOS_RAIL, 'aberta');
    this._vivoNos = new Map();
    this._vivoMais = null;
    this._tVivo = null;
    this.preparar();
  }

  preparar() {
    this.aplicarEstadoRail(this.estadoRail, false);

    if (this.btRecolher) {
      this.btRecolher.addEventListener('click', () => (this.gavetaAberta ? this.fecharGaveta(true) : this.alternarRail()));
    }
    if (this.btArea) {
      this.btArea.addEventListener('click', () => this.alternarMenuArea());
    }
    if (this.btMobMenu) {
      this.btMobMenu.addEventListener('click', () => this.alternarGaveta());
    }
    if (this.veu) {
      this.veu.addEventListener('click', () => this.fecharGaveta(true));
    }
    if (this.btMobAbas) {
      this.btMobAbas.addEventListener('click', () => this.aoAbrirAbasMobile());
    }
    if (this.btMobNova) {
      this.btMobNova.addEventListener('click', () => this.aoNovaAba());
    }
    if ($('bt-lanc-apps')) {
      $('bt-lanc-apps').addEventListener('click', () => this.aoLancarApps());
    }
    if (this.btMaisApps) {
      this.btMaisApps.addEventListener('click', (e) => {
        if (linkMod(e)) return;
        e.preventDefault();
        this.fecharGaveta();
        this.aoNavegar('apps');
      });
    }
    if ($('bt-tema-rapido')) {
      $('bt-tema-rapido').addEventListener('click', () => this.aoTema());
    }
    if ($('bt-sino')) {
      $('bt-sino').addEventListener('click', (e) => {
        if (linkMod(e)) return;
        e.preventDefault();
        this.fecharGaveta();
        this.aoNavegar('porti', 'avisos');
      });
    }

    const mobMapa = [
      ['mob-nav-caixa', () => this.aoNavegar('caixa'), true],
      ['mob-nav-porti', () => this.aoNavegar('porti'), true],
      ['mob-nav-conversas', () => this.aoNavegar('conversas'), true],
      ['mob-nav-mesa', () => (this.aoMaisMobile ? this.aoMaisMobile() : this.aoAlternarPainelLat('arquivos')), false],
    ];
    for (const [id, fn, ehLink] of mobMapa) {
      const el = $(id);
      if (el) el.addEventListener('click', (e) => {
        if (ehLink && linkMod(e)) return;
        if (ehLink) e.preventDefault();
        this.fecharGaveta();
        fn();
      });
    }
    if (this.vivoSec) {
      const cabVivo = this.vivoSec.querySelector ? this.vivoSec.querySelector('.rail-grp-cab') : null;
      if (cabVivo) {
        cabVivo.addEventListener('click', () => {
          if (this.vivoSec.getAttribute('data-recolhida') === '1') {
            this._vivoManual = true;
            this.vivoSec.removeAttribute('data-recolhida');
          } else {
            this._vivoManual = false;
            this.vivoSec.setAttribute('data-recolhida', '1');
          }
        });
      }
    }
    if (this.rail && typeof this.rail.addEventListener === 'function') {
      let sx = 0, sy = 0, rastreando = false;
      this.rail.addEventListener('pointerdown', (e) => {
        if (!this.gavetaAberta) return;
        sx = e.clientX || 0; sy = e.clientY || 0; rastreando = true;
      });
      this.rail.addEventListener('pointermove', (e) => {
        if (!rastreando || !this.gavetaAberta) return;
        const dx = (e.clientX || 0) - sx;
        const dy = (e.clientY || 0) - sy;
        if (dx < -60 && Math.abs(dx) > Math.abs(dy) * 1.4) {
          rastreando = false;
          if (typeof this.rail.animate === 'function') {
            try { this.rail.animate([{ transform: 'translateX(0)' }, { transform: 'translateX(-105%)' }], { duration: 160, easing: 'cubic-bezier(0.32, 0.72, 0, 1)' }); } catch {}
          }
          this.fecharGaveta(true);
        }
      });
      const pararSwipe = () => { rastreando = false; };
      this.rail.addEventListener('pointerup', pararSwipe);
      this.rail.addEventListener('pointercancel', pararSwipe);
    }

    document.addEventListener('pointerdown', (e) => {
      if (this.menuArea && !this.menuArea.hidden && !e.target.closest('#area-wrap')) {
        this.fecharMenuArea();
      }
    });

    ouvir('areas-lista', () => this.renderArea());
    ouvir('area-trocada', () => { this.renderArea(); this.renderVivo(); });
    ouvir('orq-estado', () => this.atualizarBadges());
    ouvir('contador', () => this.atualizarBadges());
    ouvir('sessao', () => this.agendarRenderVivo());
    ouvir('sessoes-lista', () => { this.atualizarBadges(); this.renderVivo(); });
    ouvir('apps-lista', () => this.renderApps());
    ouvir('apps-subvista', () => this.marcarAtiva(estado.vista, this.ultimoPainelLatModo));
    ouvir('estado-limpo', () => this.zerar());
  }

  zerar() {
    if (this._tVivo) {
      clearTimeout(this._tVivo);
      this._tVivo = null;
    }
    this._vivoNos.clear();
    this._vivoMais = null;
    this.fecharMenuArea();
    this.fecharGaveta();
    if (this.menuArea) this.menuArea.replaceChildren();
    for (const el of [this.areaNome, this.mobAreaNome, this.appsLista, this.vivoLista]) if (el) el.replaceChildren();
    if (this.vivoSec) this.vivoSec.hidden = true;
    if (this.vivoCont) this.vivoCont.textContent = '0';
    if (this.areaSinal) {
      this.areaSinal.hidden = true;
      this.areaSinal.textContent = '0';
    }
    if (this.btArea) this.btArea.setAttribute('aria-label', 'Trocar área');
    if (this.btMaisApps) this.btMaisApps.hidden = true;
    this.atualizarBadges();
    this.marcarAtiva('', 'fechado');
  }

  aplicarEstadoRail(valor, salvar = true) {
    const v = validarLista(valor, ESTADOS_RAIL, 'aberta');
    this.estadoRail = v;
    if (this.casca) this.casca.setAttribute('data-rail', v);
    if (this.btRecolher) {
      const aberta = v === 'aberta';
      this.btRecolher.setAttribute('aria-expanded', aberta ? 'true' : 'false');
      this.btRecolher.setAttribute('aria-label', aberta ? 'Recolher menu lateral (Ctrl B)' : 'Expandir menu lateral (Ctrl B)');
      this.btRecolher.setAttribute('title', aberta ? 'Recolher menu lateral (Ctrl+B)' : 'Expandir menu lateral (Ctrl+B)');
    }
    if (salvar) salvarPref('nucleo.rail', v);
  }

  alternarRail() {
    this.aplicarEstadoRail(this.estadoRail === 'aberta' ? 'recolhida' : 'aberta', true);
  }

  aplicarModoCasca() {
    if (!this.casca) return;
    const modo = ehSoApps() ? 'so_apps' : 'completo';
    this.casca.setAttribute('data-modo-casca', modo);
  }

  alternarGaveta(forcar) {
    const abrir = typeof forcar === 'boolean' ? forcar : !this.gavetaAberta;
    this.gavetaAberta = abrir;
    if (this.rail) this.rail.classList.toggle('gaveta-aberta', abrir);
    if (this.veu) this.veu.hidden = !abrir;
    if (this.btMobMenu) this.btMobMenu.setAttribute('aria-expanded', abrir ? 'true' : 'false');
    if (this.btRecolher) this.btRecolher.setAttribute('aria-label', abrir ? 'Fechar menu' : 'Recolher menu');
    if (abrir && this.rail) {
      const primeiro = this.rail.querySelector('button:not([hidden]), a:not([hidden])');
      if (primeiro) primeiro.focus();
    }
  }

  fecharGaveta(focar = false) {
    if (!this.gavetaAberta) return;
    this.gavetaAberta = false;
    if (this.rail) this.rail.classList.remove('gaveta-aberta');
    if (this.veu) this.veu.hidden = true;
    if (this.btMobMenu) {
      this.btMobMenu.setAttribute('aria-expanded', 'false');
      if (focar) this.btMobMenu.focus();
    }
  }

  fecharMenuArea(focar = false) {
    if (!this.menuArea || this.menuArea.hidden) return;
    this.menuArea.hidden = true;
    if (this.btArea) {
      this.btArea.setAttribute('aria-expanded', 'false');
      if (focar) this.btArea.focus();
    }
  }

  alternarMenuArea() {
    if (!this.menuArea) return;
    const abrir = this.menuArea.hidden;
    if (abrir) {
      this.renderMenuArea();
      this.menuArea.hidden = false;
      if (this.btArea) this.btArea.setAttribute('aria-expanded', 'true');
      const primeiro = this.menuArea.querySelector('button');
      if (primeiro) primeiro.focus();
    } else {
      this.fecharMenuArea();
    }
  }

  renderArea() {
    const semArea = estado.areas.length === 0;
    const atual = semArea
      ? { id: '', nome: 'Sem área', cor: 'neutro', pendencias: 0 }
      : (estado.areas.find((a) => a.id === estado.areaAtiva) || estado.areas[0]);
    const cor = normalizarCorArea(atual.cor);
    const outras = contarPendenciasOutrasAreas();

    if (this.areaCor) this.areaCor.setAttribute('data-cor-area', cor);
    if (this.areaNome) {
      this.areaNome.replaceChildren();
      revelarEm(this.areaNome, atual.nome || atual.id);
    }
    if (this.areaSinal) {
      this.areaSinal.hidden = outras === 0;
      this.areaSinal.textContent = String(outras);
      this.areaSinal.setAttribute('title', `${outras} pendência(s) em outras áreas`);
    }
    if (this.btArea) {
      this.btArea.setAttribute('aria-label', `Área ativa: ${atual.nome}${outras ? `, ${outras} pendências em outras áreas` : ''}. Trocar área`);
    }
    if (this.mobAreaCor) this.mobAreaCor.setAttribute('data-cor-area', cor);
    if (this.mobAreaNome) {
      this.mobAreaNome.replaceChildren();
      revelarEm(this.mobAreaNome, atual.nome || atual.id);
    }
    if (this.mobSinal) {
      this.mobSinal.hidden = outras === 0 && contarPendentes() === 0;
    }
    if (this.menuArea && !this.menuArea.hidden) this.renderMenuArea();
  }

  renderMenuArea() {
    if (!this.menuArea) return;
    const ativas = estado.areas.filter((a) => !a.arquivada);
    const itens = ativas.map((a) => {
      const ehAtual = a.id === estado.areaAtiva;
      const cor = normalizarCorArea(a.cor);
      const b = h('button.botao.fantasma.area-op', {
        type: 'button',
        role: 'menuitemradio',
        'aria-checked': ehAtual ? 'true' : 'false',
        'data-area-id': a.id,
        classe: ehAtual ? 'ativa' : '',
      },
        h('span.area-cor', { 'data-cor-area': cor, 'aria-hidden': 'true' }),
        textoComM73('area-op-nome', a.nome || a.id),
        a.pendencias > 0 ? h('span.contador-vez', { 'aria-label': `${a.pendencias} esperando` }, String(a.pendencias)) : null,
      );
      b.addEventListener('click', () => {
        this.fecharMenuArea();
        this.fecharGaveta();
        if (!ehAtual) this.aoTrocarArea(a.id);
      });
      return b;
    });

    const podeGerir = souAdmin() && estado.eu && estado.eu.tipo_ator === 'pessoa';
    const acoes = podeGerir
      ? h('div.area-menu-acoes',
        botao('Nova área', { classe: 'fantasma pequeno', icone: 'novo', 'data-acao': 'nova-area' }, () => {
          this.fecharMenuArea();
          this.fecharGaveta();
          this.aoNovaArea();
        }),
        botao('Gerenciar áreas', { classe: 'fantasma pequeno', 'data-acao': 'gerenciar-areas' }, () => {
          this.fecharMenuArea();
          this.fecharGaveta();
          this.aoGerenciarAreas();
        }),
      )
      : null;

    limpar(this.menuArea,
      h('div.area-menu-cab', h('strong', 'Áreas de trabalho')),
      h('div.area-menu-lista', itens),
      acoes,
    );
  }

  agendarRenderVivo() {
    if (this._tVivo) return;
    this._tVivo = setTimeout(() => {
      this._tVivo = null;
      this.renderVivo();
    }, 60);
  }

  renderVivo() {
    if (!this.vivoSec || !this.vivoLista) return;
    const ativas = ativasPorRaiz(estado.sessoes);
    if (!ativas.length) {
      this.vivoSec.hidden = true;
      if (this.vivoLista.childNodes.length) limpar(this.vivoLista);
      this._vivoNos.clear();
      this._vivoMais = null;
      if (this.vivoCont && this.vivoCont.textContent !== '0') this.vivoCont.textContent = '0';
      return;
    }
    this.vivoSec.hidden = false;
    const contTxt = String(ativas.length);
    if (this.vivoCont && this.vivoCont.textContent !== contTxt) this.vivoCont.textContent = contTxt;

    const desejados = [];
    const vistos = new Set();
    for (const [s, g] of ativas.slice(0, 4)) {
      const sid = txt(s.sessao);
      vistos.add(sid);
      const f = s.funcionario;
      const sl = f ? txt(f.slug || f).trim().replace(/^@+/, '') : '';
      const quem = (f && txt(f.nome).trim()) || (sl ? `@${sl}` : '') || txt(s.agente, 'Agente');
      const oque = txt(s.titulo) || resumoPasta(s.pasta) || sid;
      const esp = g.esperandoPermissao;
      const extras = g.totalAgentes > 1 ? `+${g.totalAgentes - 1}` : '';
      const estLed = `led estado-${txt(g.estado, 'rodando')} rail-vivo-led`;
      const rot = `${textoLimpoM73(quem)}${extras ? ` (${extras})` : ''}${esp ? ' (aguardando)' : ''} · ${textoLimpoM73(oque)}`;
      const assin = `${estLed}\u0000${quem}\u0000${extras}\u0000${esp ? 1 : 0}\u0000${oque}\u0000${rot}`;

      let rec = this._vivoNos.get(sid);
      if (!rec) {
        const led = h(`span.${estLed.split(' ').join('.')}`, { 'aria-hidden': 'true' });
        const quemEl = h('span.rail-vivo-quem');
        const oqueEl = h('span.rail-vivo-oque');
        const b = h('a.rail-item.rail-vivo-item', {
          href: `/sessoes/${encodeURIComponent(sid)}`,
          'data-sessao': sid,
          'data-vivo-sessao': sid,
          title: rot,
          'aria-label': rot,
        },
          led,
          h('span.rail-vivo-info.rail-txt', quemEl, oqueEl),
        );
        b.addEventListener('click', (e) => {
          if (linkMod(e)) return;
          e.preventDefault();
          this.fecharGaveta();
          emitir('abrir-sessao', { sessao: sid, origem: b });
        });
        rec = { b, led, quemEl, oqueEl, assin: '' };
        this._vivoNos.set(sid, rec);
      }
      if (rec.assin !== assin) {
        rec.assin = assin;
        if (rec.led.className !== estLed) rec.led.className = estLed;
        rec.b.setAttribute('title', rot);
        rec.b.setAttribute('aria-label', rot);
        limpar(rec.quemEl,
          textoComM73('', quem),
          extras ? h('span.rail-vivo-tag', extras) : null,
          esp ? h('span.rail-vivo-tag', 'aguardando') : null,
        );
        rec.oqueEl.replaceChildren();
        revelarEm(rec.oqueEl, oque);
      }
      desejados.push(rec.b);
    }
    for (const [k] of this._vivoNos) if (!vistos.has(k)) this._vivoNos.delete(k);

    const resto = ativas.length - desejados.length;
    if (resto > 0) {
      const txtMais = `+${resto} em curso`;
      if (!this._vivoMais) {
        const btMais = h('a.rail-item.rail-mais-apps', { href: '/conversas' }, txtMais);
        btMais.addEventListener('click', (e) => {
          if (linkMod(e)) return;
          e.preventDefault();
          this.fecharGaveta();
          this.aoNavegar('conversas', 'ativas');
        });
        this._vivoMais = btMais;
      } else if (this._vivoMais.textContent !== txtMais) {
        this._vivoMais.textContent = txtMais;
      }
      desejados.push(this._vivoMais);
    } else {
      this._vivoMais = null;
    }

    const pai = this.vivoLista;
    const desejadoSet = new Set(desejados);
    for (const f of [...pai.childNodes]) if (!desejadoSet.has(f)) f.remove();
    if (typeof pai.insertBefore === 'function') {
      let cursor = pai.firstChild;
      for (const no of desejados) {
        if (no === cursor) cursor = cursor.nextSibling;
        else pai.insertBefore(no, cursor);
      }
    } else {
      const iguais = pai.childNodes.length === desejados.length && desejados.every((n, i) => pai.childNodes[i] === n);
      if (!iguais) limpar(pai, desejados);
    }
  }

  renderApps() {
    if (!this.appsLista) return;
    const todos = Array.isArray(estado.apps) ? estado.apps : [];
    const fixIds = Array.isArray(estado.appsFixados) && estado.appsFixados.length
      ? estado.appsFixados
      : todos.filter((a) => a && a.origem !== 'comunidade').slice(0, 6).map((a) => a.slug || a.id);
    const fixados = fixIds
      .map((id) => todos.find((a) => a && (a.slug === id || a.id === id)))
      .filter(Boolean)
      .slice(0, 6);

    const itens = fixados.map((app) => {
      const slug = txt(app.slug || app.id);
      const nome = txt(app.nome, slug);
      const urlBruta = txt(app.url_isolada || app.url);
      const hrefApp = /^(?:https?:\/\/|\/(?!\/))/.test(urlBruta) ? urlBruta : `/apps/${encodeURIComponent(slug)}/abrir`;
      const b = h('a.rail-item.rail-app-item', { href: hrefApp, 'data-app-slug': slug, title: nome },
        iconeApp(slug, nome),
        textoComM73('rail-txt', nome),
      );
      b.addEventListener('click', (e) => { if (linkMod(e)) return; e.preventDefault(); this.fecharGaveta(); this.aoAbrirApp(app, true); });
      const ext = h('button.rail-app-ext', { type: 'button', title: 'Abrir em nova janela', 'aria-label': `Abrir ${nome} em nova janela` }, icone('externo'));
      ext.addEventListener('click', (ev) => { ev.stopPropagation(); this.fecharGaveta(); this.aoAbrirApp(app, false, { novaJanela: true }); });
      return h('div.rail-app-linha', b, ext);
    });

    limpar(this.appsLista, itens);
    if (this.btMaisApps) {
      const sobra = Math.max(0, todos.length - fixados.length);
      this.btMaisApps.hidden = sobra === 0;
      this.btMaisApps.textContent = `Mais apps (${sobra})`;
    }
  }

  marcarAtiva(vista, painelLatModo = 'fechado') {
    this.ultimoPainelLatModo = painelLatModo;
    if (this.vivoSec) {
      if (vista === 'caixa' && !this._vivoManual) this.vivoSec.setAttribute('data-recolhida', '1');
      else if (vista !== 'caixa') { this._vivoManual = false; this.vivoSec.removeAttribute('data-recolhida'); }
    }
    if (!this.rail) return;
    const sub = estado.subvista && estado.subvista[vista];
    for (const bt of this.rail.querySelectorAll('.rail-item[data-vista]')) {
      const v = bt.getAttribute('data-vista');
      const s = bt.getAttribute('data-subvista');
      const casaVista = s
        ? (v === vista && sub === s)
        : (v === vista && !(v === 'apps' && sub === 'publicados'));
      const ativa = casaVista || (v === 'arquivos' && painelLatModo === 'arquivos');
      bt.classList.toggle('ativa', ativa);
      bt.setAttribute('aria-current', casaVista ? 'page' : 'false');
    }
    const mob = [
      ['mob-nav-caixa', vista === 'caixa'],
      ['mob-nav-porti', vista === 'porti'],
      ['mob-nav-conversas', vista === 'conversas'],
      ['mob-nav-mesa', vista === 'arquivos' || painelLatModo === 'arquivos'],
    ];
    for (const [id, ativa] of mob) {
      const el = $(id);
      if (!el) continue;
      el.classList.toggle('ativa', ativa);
      el.setAttribute('aria-current', ativa ? 'page' : 'false');
    }
  }

  atualizarContadorAbas(n) {
    if (this.mobAbasCont) this.mobAbasCont.textContent = String(Math.max(0, Number(n) || 0));
  }

  atualizarBadges() {
    const nPorti = contarPendentes();
    const nCaixa = contarAtencaoCaixa();
    const nSubir = contarSubirEsperando();
    const nAvisos = Array.isArray(estado.orqAvisos) ? estado.orqAvisos.filter((x) => x && !x.lido).length : 0;

    const cPorti = $('contador-porti');
    if (cPorti) {
      cPorti.hidden = nPorti === 0;
      cPorti.textContent = String(nPorti);
    }
    const abaPorti = $('aba-porti');
    if (abaPorti) {
      abaPorti.setAttribute('aria-label', nPorti ? `Por ti, ${nPorti} ${nPorti === 1 ? 'pendência' : 'pendências'}` : 'Por ti');
    }
    const mPorti = $('mob-cont-porti');
    if (mPorti) {
      mPorti.hidden = nPorti === 0;
      mPorti.textContent = String(nPorti);
    }
    const cCaixa = $('contador-caixa');
    if (cCaixa) {
      cCaixa.hidden = nCaixa === 0;
      cCaixa.textContent = String(nCaixa);
    }
    const cSubir = $('contador-subir');
    if (cSubir) {
      cSubir.hidden = nSubir === 0;
      cSubir.textContent = String(nSubir);
    }
    const cSino = $('contador-sino');
    if (cSino) {
      cSino.hidden = nAvisos === 0;
      cSino.textContent = nAvisos > 99 ? '99+' : String(nAvisos);
    }
    const btSino = $('bt-sino');
    if (btSino) {
      const rotulo = nAvisos ? `Avisos do sistema (${nAvisos})` : 'Avisos do sistema';
      btSino.title = rotulo;
      btSino.setAttribute('aria-label', rotulo);
    }
    if (this.mobSinal) {
      this.mobSinal.hidden = nPorti === 0 && contarPendenciasOutrasAreas() === 0;
    }

    if (typeof window !== 'undefined' && window.orquestradorNativo && typeof window.orquestradorNativo.notificarBadge === 'function') {
      try {
        window.orquestradorNativo.notificarBadge(nPorti);
      } catch {
      }
    } else if (typeof navigator !== 'undefined' && typeof navigator.setAppBadge === 'function') {
      try {
        if (nPorti > 0) navigator.setAppBadge(nPorti).catch(() => {});
        else if (typeof navigator.clearAppBadge === 'function') navigator.clearAppBadge().catch(() => {});
      } catch {
      }
    }
  }
}
