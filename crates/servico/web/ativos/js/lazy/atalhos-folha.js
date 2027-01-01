// Folha compacta de atalhos de teclado (?) e sheet "Mais" da barra inferior mobile.
// Lazy (0 B na Faixa 1), 100% compatível com CSP style-src 'self' e Trusted Types.

import { h, botao, limpar, icone } from '../dom.js';
import { abrirDialogo } from '../dialogos.js';
import { animarEntrada, animarSaida, cancelarAnimacao } from './motion.js';

export const ATALHOS_CATALOGO = Object.freeze([
  ['Ctrl+K', 'Busca rápida unificada (comandos, conversas, páginas)'],
  ['Ctrl+B', 'Recolher ou expandir o menu lateral'],
  ['Ctrl+\\', 'Abrir ou recolher painel lateral'],
  ['Alt+T', 'Abrir nova aba'],
  ['Alt+\\', 'Dividir painel ao lado (desktop largo)'],
  ['Ctrl+1..9', 'Alternar entre abas abertas (9 = última)'],
  ['j / k', 'Navegar cartões em Por ti'],
  ['a / n', 'Permitir uma vez / Negar permissão selecionada em Por ti'],
  ['d / o', 'Descartar/marcar lido · Abrir conversa em Por ti'],
  ['?', 'Abrir esta folha de atalhos'],
]);

export const ITENS_MAIS_MOBILE = Object.freeze([
  { id: 'arquivos', rotulo: 'Arquivos', icone: 'pasta', tipo: 'painel' },
  { id: 'subir', rotulo: 'Subir', icone: 'subir', tipo: 'vista' },
  { id: 'equipe', rotulo: 'Equipe', icone: 'equipe', tipo: 'vista' },
  { id: 'agenda', rotulo: 'Agenda', icone: 'agenda', tipo: 'vista' },
  { id: 'apps', rotulo: 'Apps', icone: 'apps', tipo: 'vista' },
  { id: 'ideias', rotulo: 'Ideias', icone: 'ideias', tipo: 'vista' },
  { id: 'conhecimento', rotulo: 'Drive & Wiki', icone: 'livro', tipo: 'vista' },
  { id: 'atalhos', rotulo: 'Atalhos (?)', icone: 'menu', tipo: 'atalhos' },
]);

let dlgAtalhos = null;

export function abrirFolhaAtalhos() {
  if (dlgAtalhos && dlgAtalhos.isConnected) return dlgAtalhos;
  const lista = h('dl.atalhos-lista',
    ATALHOS_CATALOGO.map(([tecla, desc]) => h('div.atalhos-item',
      h('dt', h('kbd.atalho-kbd', tecla)),
      h('dd', desc),
    )),
  );
  dlgAtalhos = abrirDialogo({
    titulo: 'Atalhos de teclado',
    classe: 'atalhos-dlg',
    corpo: [lista],
    rodape: [botao('Fechar', { classe: 'primario' }, () => dlgAtalhos && dlgAtalhos.close())],
    aoFechar: () => { dlgAtalhos = null; },
  });
  return dlgAtalhos;
}

const elFolha = () => (typeof document !== 'undefined' ? document.getElementById('folha-mais') : null);
const elVeu = () => (typeof document !== 'undefined' ? document.getElementById('folha-abas-veu') : null);
const btMais = () => (typeof document !== 'undefined' ? document.getElementById('mob-nav-mesa') : null);

export function folhaMaisAberta() {
  const f = elFolha();
  return Boolean(f && !f.hidden);
}

export function fecharFolhaMaisMobile(focar = false) {
  const f = elFolha();
  if (!f || f.hidden) return false;
  const v = elVeu();
  const bt = btMais();
  const finalizar = () => {
    f.hidden = true;
    f.classList.remove('saindo');
    if (v) v.hidden = true;
    if (bt) {
      bt.setAttribute('aria-expanded', 'false');
      if (focar && typeof bt.focus === 'function') bt.focus();
    }
  };
  f.classList.add('saindo');
  animarSaida(f, finalizar, { duracao: 150 });
  return true;
}

function ligarSwipeFechar(folha) {
  if (!folha || folha._swipeMaisLigado || typeof folha.addEventListener !== 'function') return;
  folha._swipeMaisLigado = true;
  let sx = 0; let sy = 0; let ativo = false;
  folha.addEventListener('pointerdown', (e) => {
    if (folha.hidden) return;
    sx = e.clientX || 0; sy = e.clientY || 0; ativo = true;
  });
  folha.addEventListener('pointermove', (e) => {
    if (!ativo || folha.hidden) return;
    const dy = (e.clientY || 0) - sy;
    const dx = (e.clientX || 0) - sx;
    if (dy > 64 && dy > Math.abs(dx) * 1.4 && (folha.scrollTop || 0) <= 0) {
      ativo = false;
      fecharFolhaMaisMobile(true);
    }
  });
  const fim = () => { ativo = false; };
  folha.addEventListener('pointerup', fim);
  folha.addEventListener('pointercancel', fim);
}

export function abrirFolhaMaisMobile({ aoNavegar, aoAlternarPainelLat, aoAtalhos } = {}) {
  const f = elFolha();
  if (!f) {
    if (typeof aoAlternarPainelLat === 'function') aoAlternarPainelLat('arquivos');
    return false;
  }
  if (!f.hidden) return fecharFolhaMaisMobile(true);
  const v = elVeu();
  const bt = btMais();
  const fechar = botao('', { classe: 'fantasma icone', icone: 'fechar', rotuloAria: 'Fechar menu rápido' }, () => fecharFolhaMaisMobile(true));
  const grade = h('div.mais-grade', { role: 'group', 'aria-label': 'Atalhos rápidos' },
    ITENS_MAIS_MOBILE.map((it) => {
      const b = h('button.botao.fantasma.mais-item', { type: 'button', 'data-mais-item': it.id },
        icone(it.icone),
        h('span', it.rotulo),
      );
      b.addEventListener('click', () => {
        fecharFolhaMaisMobile(false);
        if (it.tipo === 'painel' && typeof aoAlternarPainelLat === 'function') aoAlternarPainelLat(it.id);
        else if (it.tipo === 'atalhos' && typeof aoAtalhos === 'function') aoAtalhos();
        else if (typeof aoNavegar === 'function') aoNavegar(it.id);
      });
      return b;
    }),
  );
  limpar(f,
    h('div.mais-alca', { 'aria-hidden': 'true' }),
    h('div.mais-cab', h('strong', 'Mais'), fechar),
    grade,
  );
  cancelarAnimacao(f);
  f.hidden = false;
  f.classList.remove('saindo');
  animarEntrada(f, { duracao: 180, deslocamentoY: 12 });
  if (v) {
    v.hidden = false;
    v.onclick = () => fecharFolhaMaisMobile(true);
  }
  if (bt) bt.setAttribute('aria-expanded', 'true');
  ligarSwipeFechar(f);
  const primeiro = grade.querySelector('button');
  if (primeiro && typeof primeiro.focus === 'function') primeiro.focus();
  return true;
}
