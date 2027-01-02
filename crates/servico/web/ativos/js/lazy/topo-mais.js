// Menu "Mais" da barra horizontal em 2 linhas (visual nucleo-ui, 0 B na Faixa 1).
// Agrupa ferramentas secundárias (Navegador interno, Terminal, Páginas publicadas, Espaços e
// Atalhos de apps) mantendo os links/listeners originais do DOM sem duplicar lógica.
import { h, icone } from '../dom.js';
import { ouvir } from '../estado.js';
import { definirNavegacao, lerNavegacao } from './config.js';

let ligado = false;

const ITENS_MAIS = [
  { id: 'aba-navegador', rotulo: 'Navegador interno', apoio: 'Sessões de navegador na VPS' },
  { id: 'aba-terminal', rotulo: 'Terminal', apoio: 'Shell remoto nas máquinas' },
  { id: 'aba-publicados', rotulo: 'Páginas publicadas', apoio: 'Links internos e externos' },
  { id: 'bt-espacos', rotulo: 'Espaços salvos', apoio: 'Conjuntos de abas e layouts' },
  { id: 'bt-lanc-apps', rotulo: 'Atalhos de apps', apoio: 'Lançador rápido (Ctrl+J)' },
];

export function ligarTopoMais(doc = typeof document !== 'undefined' ? document : null) {
  if (ligado || !doc || typeof doc.getElementById !== 'function') return false;
  const casca = doc.getElementById('casca');
  const rolagem = doc.querySelector('#rail .rail-rolagem');
  if (!casca || !rolagem) return false;
  if (doc.getElementById('topo-mais-wrap')) {
    ligado = true;
    return true;
  }

  const bt = h('button.rail-item.topo-mais-bt', {
    id: 'bt-topo-mais',
    type: 'button',
    'aria-haspopup': 'menu',
    'aria-expanded': 'false',
    'aria-controls': 'menu-topo-mais',
    title: 'Mais ferramentas (Navegador, Terminal, Publicados, Espaços)',
  }, h('span.topo-mais-rot', 'Mais'), icone('chevronBaixo'));

  const menu = h('div.menu.topo-mais-menu', {
    id: 'menu-topo-mais',
    role: 'menu',
    hidden: true,
  });

  const fechar = (focar = false) => {
    if (menu.hidden) return;
    menu.hidden = true;
    bt.setAttribute('aria-expanded', 'false');
    if (focar) bt.focus();
  };

  const sincronizarAtiva = () => {
    let temAtiva = false;
    for (const it of ITENS_MAIS) {
      const alvo = doc.getElementById(it.id);
      if (alvo && alvo.classList.contains('ativa')) temAtiva = true;
    }
    bt.classList.toggle('ativa', temAtiva);
  };

  const preencher = () => {
    menu.replaceChildren();
    for (const it of ITENS_MAIS) {
      const alvo = doc.getElementById(it.id);
      if (!alvo || alvo.hidden) continue;
      const ativa = alvo.classList.contains('ativa');
      const op = h('button.botao.fantasma.topo-mais-op', {
        type: 'button',
        role: 'menuitem',
        classe: ativa ? 'ativa' : '',
        'data-topo-alvo': it.id,
      },
        h('span.topo-mais-op-txt',
          h('strong', it.rotulo),
          h('span.apoio', it.apoio),
        ),
      );
      op.addEventListener('click', () => {
        fechar();
        alvo.click();
        sincronizarAtiva();
      });
      menu.append(op);
    }
    menu.append(
      h('div.topo-mais-sep', { role: 'separator' }),
      h('button.botao.fantasma.topo-mais-op', {
        type: 'button',
        role: 'menuitem',
        'data-topo-acao': 'usar-lateral',
      },
        h('span.topo-mais-op-txt',
          h('strong', 'Usar barra lateral'),
          h('span.apoio', 'Voltar ao menu lateral clássico'),
        ),
      ),
    );
    const btLat = menu.querySelector('[data-topo-acao="usar-lateral"]');
    if (btLat) {
      btLat.addEventListener('click', () => {
        fechar();
        definirNavegacao('lateral', doc);
      });
    }
  };

  bt.addEventListener('click', () => {
    if (menu.hidden) {
      preencher();
      menu.hidden = false;
      bt.setAttribute('aria-expanded', 'true');
      const primeiro = menu.querySelector('button');
      if (primeiro) primeiro.focus();
    } else {
      fechar(true);
    }
  });

  doc.addEventListener('pointerdown', (e) => {
    if (!menu.hidden && !e.target.closest('#topo-mais-wrap')) fechar();
  });
  doc.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && !menu.hidden) fechar(true);
  });

  const wrap = h('div.topo-mais-wrap.so-completo', { id: 'topo-mais-wrap' }, bt, menu);
  rolagem.append(wrap);
  casca.setAttribute('data-topo-mais', '1');

  ouvir('apps-subvista', sincronizarAtiva);
  ouvir('area-trocada', sincronizarAtiva);
  const obs = typeof MutationObserver === 'function' ? new MutationObserver(sincronizarAtiva) : null;
  if (obs) {
    for (const it of ITENS_MAIS) {
      const alvo = doc.getElementById(it.id);
      if (alvo) obs.observe(alvo, { attributes: true, attributeFilter: ['class'] });
    }
  }
  sincronizarAtiva();

  // Atalho no menu da conta (#menu-pessoa) para alternar barra no topo / lateral em qualquer modo
  const menuPessoa = doc.getElementById('menu-pessoa');
  const btSair = doc.getElementById('bt-sair');
  if (menuPessoa && !doc.getElementById('bt-menu-nav-modo')) {
    const rotuloNav = () => (lerNavegacao() === 'lateral' ? 'Usar barra no topo' : 'Usar barra lateral');
    const btNav = h('button.botao.fantasma', {
      id: 'bt-menu-nav-modo',
      type: 'button',
      role: 'menuitem',
      'data-acao': 'alternar-nav-modo',
    }, rotuloNav());
    btNav.addEventListener('click', () => {
      const prox = lerNavegacao() === 'lateral' ? 'topo' : 'lateral';
      definirNavegacao(prox, doc);
      btNav.textContent = rotuloNav();
      menuPessoa.hidden = true;
      const btPessoa = doc.getElementById('bt-pessoa');
      if (btPessoa) btPessoa.setAttribute('aria-expanded', 'false');
    });
    const btPessoa = doc.getElementById('bt-pessoa');
    if (btPessoa) btPessoa.addEventListener('click', () => { btNav.textContent = rotuloNav(); });
    if (btSair && btSair.parentNode === menuPessoa) menuPessoa.insertBefore(btNav, btSair);
    else menuPessoa.append(btNav);
  }

  ligado = true;
  return true;
}
