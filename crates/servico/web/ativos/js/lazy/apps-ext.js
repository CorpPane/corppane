// Vista Apps (W-60.3, W-62..W-64): Apps (/apps/internos), Publicados (/apps/publicados),
// Habilidades (/apps/habilidades) e Biblioteca (/apps/biblioteca).
// Abertura de app em aba isolada segue EM-T6/PS-C5 via callback aoAbrirApp do gerenciador de abas.

import { h, limpar } from '../dom.js';
import { estado, emitir, ouvir, vistaVisivel } from '../estado.js';
import { PainelAppsInternos, PainelPublicados, PainelHabilidades, PainelBiblioteca } from './n4t-apps.js';

export const SUBVISTAS_APPS = [
  ['apps', 'Apps'],
  ['publicados', 'Páginas publicadas'],
  ['habilidades', 'Habilidades'],
  ['biblioteca', 'Biblioteca'],
];

/** Caminho canônico de cada sub-vista (W-62..W-64). */
export const ROTA_SUBVISTA_APPS = {
  apps: '/apps/internos',
  publicados: '/apps/publicados',
  habilidades: '/apps/habilidades',
  biblioteca: '/apps/biblioteca',
};

export class VistaApps {
  constructor(raiz, { aoAbrirApp, aoNovoPedido, aoAbrirPasta, aoCitar, aoRecarregarApps } = {}) {
    this.raiz = raiz;
    this.subvista = 'apps';
    this.titulo = h('h1', 'Apps');
    this.corpo = h('div.lista.n4t-corpo');
    this.abas = new Map();
    const redesenhar = () => { if (vistaVisivel(this.raiz)) this.render(); };
    const irParaBiblioteca = (filtroTipo) => {
      if (filtroTipo) this.biblioteca.filtroTipo = filtroTipo;
      this.definirSubvista('biblioteca', true);
    };
    const irParaHabilidades = () => this.definirSubvista('habilidades', true);
    this.internos = new PainelAppsInternos({ aoAbrirApp, aoNovoPedido, aoMudar: () => { if (aoRecarregarApps) aoRecarregarApps(); else redesenhar(); } });
    this.publicados = new PainelPublicados({ aoMudar: redesenhar, aoAbrirPasta, aoCitar, aoNovoPedido });
    this.habilidades = new PainelHabilidades({ aoMudar: redesenhar, aoNovoPedido, aoIrBiblioteca: irParaBiblioteca });
    this.biblioteca = new PainelBiblioteca({ aoMudar: redesenhar, aoNovoPedido, aoIrHabilidades: irParaHabilidades });

    const barra = h('div.sub-abas', { role: 'tablist', 'aria-label': 'Sub-vistas de Apps' },
      SUBVISTAS_APPS.map(([id, rot]) => {
        const b = h('a.sub-aba', {
          href: ROTA_SUBVISTA_APPS[id],
          role: 'tab',
          'aria-selected': id === this.subvista ? 'true' : 'false',
          'data-subvista': id,
        }, rot);
        b.addEventListener('click', (e) => {
          if (e && (e.button !== 0 || e.metaKey || e.ctrlKey || e.shiftKey)) return;
          if (e) e.preventDefault();
          this.definirSubvista(id, true);
        });
        this.abas.set(id, b);
        return b;
      }),
    );

    limpar(raiz,
      h('div.vista-cab', this.titulo),
      barra,
      this.corpo,
    );

    ouvir('apps-lista', () => { if (this.subvista === 'apps') redesenhar(); });
    // PS-C2: a troca de área zera o que veio do servidor; só busca de novo se estiver na tela.
    ouvir('area-trocada', () => {
      this.publicados.zerar();
      this.habilidades.zerar();
      this.biblioteca.zerar();
      redesenhar();
    });
    // W-95: sair / 401 apaga o que estava desenhado.
    ouvir('estado-limpo', () => {
      this.publicados.zerar();
      this.habilidades.zerar();
      this.biblioteca.zerar();
      limpar(this.corpo);
    });
    ouvir('n4t-evento', (ev) => {
      if (ev && typeof ev.nome === 'string' && ev.nome.startsWith('app.') && aoRecarregarApps) aoRecarregarApps();
    });
  }

  definirSubvista(id, porClique = false) {
    if (id === 'internos') id = 'apps';
    if (!SUBVISTAS_APPS.some((x) => x[0] === id)) id = 'apps';
    this.subvista = id;
    estado.subvista.apps = id;
    this.titulo.textContent = id === 'publicados' ? 'Páginas publicadas' : 'Apps';
    for (const [k, bt] of this.abas) bt.setAttribute('aria-selected', k === id ? 'true' : 'false');
    emitir('apps-subvista', id);
    if (typeof history !== 'undefined' && typeof location !== 'undefined' && estado.vista === 'apps' && !estado.sessaoAberta) {
      const alvo = ROTA_SUBVISTA_APPS[id];
      if (location.pathname !== alvo) {
        if (porClique) history.pushState(null, '', alvo);
        else history.replaceState(null, '', alvo);
      }
    }
    this.render();
  }

  render() {
    if (!vistaVisivel(this.raiz)) return;
    const painel = this.subvista === 'publicados'
      ? this.publicados
      : this.subvista === 'habilidades'
        ? this.habilidades
        : this.subvista === 'biblioteca'
          ? this.biblioteca
          : this.internos;
    limpar(this.corpo, painel.render());
  }
}
