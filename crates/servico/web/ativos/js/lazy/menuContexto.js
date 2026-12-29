// Menu de contexto (botão direito / Shift+F10 / tecla ContextMenu) para abas, conversas e botões da casca.
// 100% CSP C-8 / Trusted Types (PS-C3, PS-C4): zero element.style, posicionamento por atributos data-mx/data-my
// no desktop e folha inferior (bottom sheet) com alvos >= 44px no mobile (<= 720px).

import { h, icone } from '../dom.js';
import { revelarEm } from '../revelar.js';
import { avisar } from '../dialogos.js';
import {
  estado, emitir, ouvir, podeEscrever, sessaoFixada, sessaoNaoLida,
} from '../estado.js';
import { ROTULO_ESTADO, txt, resumoPasta } from '../util.js';
import { resolverIdSessao } from './sessao-id.js';

let ativo = null; // { el, veu, origem, aoFechar, desligar }
let ouvintesGlobaisLigados = false;

/** Quantiza ponto (x, y) em degraus pares 0..96% + âncora esq|dir / cima|baixo (zero inline style). */
export function posicionarMenuContexto(x, y, vw = 1280, vh = 800, menuW = 0, menuH = 0) {
  const w = Number.isFinite(vw) && vw > 0 ? vw : 1280;
  const hgt = Number.isFinite(vh) && vh > 0 ? vh : 800;
  const px = Number.isFinite(x) ? Math.min(w, Math.max(0, x)) : 0;
  const py = Number.isFinite(y) ? Math.min(hgt, Math.max(0, y)) : 0;
  const margem = 8;

  const quantEixo = (posPx, total, tam, limiar) => {
    if (Number.isFinite(tam) && tam > 0) {
      const maxPct = Math.min(96, Math.max(0, Math.floor((((total - tam - margem) / total) * 100) / 2) * 2));
      const minPct = Math.min(maxPct, Math.max(0, Math.ceil(((margem / total) * 100) / 2) * 2));
      const clampPar = (pct) => {
        const par = Math.round(pct / 2) * 2;
        return String(Math.min(maxPct, Math.max(minPct, par)));
      };
      if (posPx + tam <= total - margem) {
        return { invertido: false, pct: clampPar((Math.max(margem, posPx) / total) * 100) };
      }
      if (posPx - tam >= margem) {
        return { invertido: true, pct: clampPar((Math.max(margem, total - posPx) / total) * 100) };
      }
      return { invertido: false, pct: clampPar((Math.max(margem, total - tam - margem) / total) * 100) };
    }
    const inv = posPx > total * limiar;
    const bruto = inv ? ((total - posPx) / total) * 100 : (posPx / total) * 100;
    return { invertido: inv, pct: String(Math.min(96, Math.max(0, Math.round(bruto / 2) * 2))) };
  };

  const ex = quantEixo(px, w, menuW, 0.66);
  const ey = quantEixo(py, hgt, menuH, 0.6);
  return {
    ancX: ex.invertido ? 'dir' : 'esq',
    ancY: ey.invertido ? 'baixo' : 'cima',
    mx: ex.pct,
    my: ey.pct,
  };
}

/** Limpa entradas nulas e colapsa separadores consecutivos ou nas pontas. */
export function normalizarItensMenu(itens) {
  const out = [];
  for (const it of Array.isArray(itens) ? itens : []) {
    if (!it) continue;
    if (it.tipo === 'separador') {
      if (out.length && out[out.length - 1].tipo !== 'separador') out.push(it);
      continue;
    }
    if (typeof it.rotulo !== 'string' || !it.rotulo.trim()) continue;
    out.push(it);
  }
  while (out.length && out[out.length - 1].tipo === 'separador') out.pop();
  return out;
}

export async function copiarTexto(valor, rotulo = 'Copiado') {
  const texto = String(valor || '');
  if (!texto) return false;
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(texto);
      avisar(`${rotulo} copiado.`);
      return true;
    }
  } catch {
    // cai no aviso abaixo
  }
  avisar('Não foi possível copiar automaticamente.', true);
  return false;
}

export function menuContextoAberto() {
  return Boolean(ativo && ativo.el && ativo.el.isConnected);
}

function focarSemRolar(el) {
  if (!el || !el.isConnected || typeof el.focus !== 'function') return;
  try {
    el.focus({ preventScroll: true });
  } catch {
    el.focus();
  }
}

export function fecharMenuContexto(restaurarFoco = false) {
  if (!ativo) return;
  const atual = ativo;
  ativo = null;
  for (const fn of atual.desligar) fn();
  if (atual.el) atual.el.remove();
  if (atual.veu) atual.veu.remove();
  if (atual.aoFechar) atual.aoFechar();
  if (restaurarFoco) focarSemRolar(atual.origem);
}

export function prepararMenuContexto() {
  if (ouvintesGlobaisLigados) return;
  ouvintesGlobaisLigados = true;
  ouvir('area-trocada', () => fecharMenuContexto(false));
  ouvir('estado-limpo', () => fecharMenuContexto(false));
}

function pontoDoEvento(evento, ancora) {
  const vw = typeof window !== 'undefined' && window.innerWidth ? window.innerWidth : 1280;
  const vh = typeof window !== 'undefined' && window.innerHeight ? window.innerHeight : 800;
  if (evento && Number.isFinite(evento.clientX) && Number.isFinite(evento.clientY) && (evento.clientX > 0 || evento.clientY > 0)) {
    return { x: evento.clientX, y: evento.clientY, vw, vh };
  }
  if (ancora && typeof ancora.getBoundingClientRect === 'function') {
    const r = ancora.getBoundingClientRect();
    return { x: r.left + Math.min(24, r.width / 2), y: r.bottom + 4, vw, vh };
  }
  return { x: Math.round(vw / 2), y: Math.round(vh / 2), vw, vh };
}

/**
 * Abre o menu de contexto flutuante.
 * `opcoes`: { titulo, subtitulo, itens, evento, ancora, rotuloAria, aoFechar }
 */
export function abrirMenuContexto(opcoes = {}) {
  prepararMenuContexto();
  fecharMenuContexto(false);

  const lista = normalizarItensMenu(opcoes.itens);
  if (!lista.length || typeof document === 'undefined' || !document.body) return null;

  const origem = opcoes.ancora || document.activeElement || null;
  const { x, y, vw, vh } = pontoDoEvento(opcoes.evento, opcoes.ancora);
  const pos = posicionarMenuContexto(x, y, vw, vh);

  const veu = h('div.menu-ctx-veu', { 'aria-hidden': 'true' });
  const menu = h('div.menu-ctx', {
    role: 'menu',
    'aria-label': txt(opcoes.rotuloAria || opcoes.titulo, 'Opções'),
    'data-anc-x': pos.ancX,
    'data-anc-y': pos.ancY,
    'data-mx': pos.mx,
    'data-my': pos.my,
    tabindex: '-1',
  });

  if (opcoes.titulo || opcoes.subtitulo) {
    const tit = opcoes.titulo ? h('div.menu-ctx-tit') : null;
    if (tit) revelarEm(tit, txt(opcoes.titulo));
    const sub = opcoes.subtitulo ? h('div.menu-ctx-sub', txt(opcoes.subtitulo)) : null;
    menu.append(h('div.menu-ctx-cab', tit, sub));
  }

  const botoes = [];
  for (const it of lista) {
    if (it.tipo === 'separador') {
      menu.append(h('div.menu-ctx-sep', { role: 'separator' }));
      continue;
    }
    const bt = h('button.botao.fantasma.menu-ctx-item', {
      type: 'button',
      role: 'menuitem',
      classe: `${it.perigo ? 'perigo' : ''}${it.ativo ? ' ativo' : ''}`.trim(),
      disabled: !!it.desabilitado,
      'data-ctx-acao': it.id || undefined,
    },
      it.icone ? icone(it.icone) : h('span.menu-ctx-esp', { 'aria-hidden': 'true' }),
      h('span.menu-ctx-rot', it.rotulo),
      it.atalho ? h('span.menu-ctx-atalho', it.atalho) : null,
    );
    bt.addEventListener('click', (e) => {
      e.stopPropagation();
      if (it.desabilitado) return;
      fecharMenuContexto(false);
      if (typeof it.acao === 'function') it.acao();
    });
    menu.append(bt);
    if (!it.desabilitado) botoes.push(bt);
  }

  const moverFoco = (delta) => {
    if (!botoes.length) return;
    const i = botoes.indexOf(document.activeElement);
    const prox = i < 0 ? (delta > 0 ? 0 : botoes.length - 1) : (i + delta + botoes.length) % botoes.length;
    botoes[prox].focus();
  };

  menu.addEventListener('keydown', (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      e.stopPropagation();
      fecharMenuContexto(true);
    } else if (e.key === 'ArrowDown') {
      e.preventDefault();
      moverFoco(1);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      moverFoco(-1);
    } else if (e.key === 'Home' && botoes.length) {
      e.preventDefault();
      botoes[0].focus();
    } else if (e.key === 'End' && botoes.length) {
      e.preventDefault();
      botoes[botoes.length - 1].focus();
    } else if (e.key === 'Tab') {
      fecharMenuContexto(false);
    }
  });

  menu.addEventListener('contextmenu', (e) => e.preventDefault());

  const aoFora = (e) => {
    if (!menu.contains(e.target)) fecharMenuContexto(false);
  };
  const aoFecharPassivo = () => fecharMenuContexto(false);
  const sx0 = typeof window !== 'undefined' && Number.isFinite(window.scrollX) ? window.scrollX : 0;
  const sy0 = typeof window !== 'undefined' && Number.isFinite(window.scrollY) ? window.scrollY : 0;
  const aoRolarJanela = () => {
    if (vw <= 720) return;
    const sx = typeof window !== 'undefined' && Number.isFinite(window.scrollX) ? window.scrollX : 0;
    const sy = typeof window !== 'undefined' && Number.isFinite(window.scrollY) ? window.scrollY : 0;
    if (Math.abs(sx - sx0) > 4 || Math.abs(sy - sy0) > 4) fecharMenuContexto(false);
  };

  veu.addEventListener('pointerdown', (e) => {
    e.preventDefault();
    fecharMenuContexto(false);
  });
  veu.addEventListener('contextmenu', (e) => {
    e.preventDefault();
    fecharMenuContexto(false);
  });
  if (vw > 720) veu.addEventListener('wheel', aoFecharPassivo, { passive: true });

  if (typeof document.addEventListener === 'function') {
    document.addEventListener('pointerdown', aoFora, true);
  }
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('scroll', aoRolarJanela, { passive: true });
    window.addEventListener('resize', aoFecharPassivo);
    window.addEventListener('blur', aoFecharPassivo);
  }

  const desligar = [
    () => {
      if (typeof document.removeEventListener === 'function') {
        document.removeEventListener('pointerdown', aoFora, true);
      }
    },
    () => {
      if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
        window.removeEventListener('scroll', aoRolarJanela);
        window.removeEventListener('resize', aoFecharPassivo);
        window.removeEventListener('blur', aoFecharPassivo);
      }
    },
  ];

  document.body.append(veu, menu);
  if (vw > 720 && typeof menu.getBoundingClientRect === 'function') {
    const r = menu.getBoundingClientRect();
    if (r && r.width > 0 && r.height > 0) {
      const posReal = posicionarMenuContexto(x, y, vw, vh, r.width, r.height);
      menu.setAttribute('data-anc-x', posReal.ancX);
      menu.setAttribute('data-anc-y', posReal.ancY);
      menu.setAttribute('data-mx', posReal.mx);
      menu.setAttribute('data-my', posReal.my);
    }
  }
  ativo = { el: menu, veu, origem, aoFechar: opcoes.aoFechar || null, desligar };
  if (botoes.length) focarSemRolar(botoes[0]);
  else focarSemRolar(menu);
  return menu;
}

// ---------- Construtores de itens (Conversa, Aba, Botões da Rail) ----------

function urlSessao(id) {
  const base = typeof location !== 'undefined' && location.origin ? location.origin : '';
  return `${base}/sessoes/${encodeURIComponent(id)}`;
}

function urlRota(caminho) {
  if (!caminho) return '';
  if (/^https?:\/\//.test(caminho)) return caminho;
  const base = typeof location !== 'undefined' && location.origin ? location.origin : '';
  return `${base}${caminho.startsWith('/') ? caminho : `/${caminho}`}`;
}

/**
 * Monta os itens de menu para qualquer conversa/chat (aba de conversa, cabeçalho do chat,
 * lista lateral de conversas, vista Conversas ou cartões da Caixa).
 */
export function construirMenuSessao(sessaoId, ctx = {}) {
  sessaoId = resolverIdSessao(sessaoId) || sessaoId;
  const s = estado.sessoes.get(sessaoId) || { sessao: sessaoId };
  const titulo = txt(s.titulo) || resumoPasta(s.pasta) || sessaoId;
  const st = s.estado || 'livre';
  const abertaNoPainel = estado.sessaoAberta === sessaoId;
  const temAba = Boolean(ctx.temAbaConversa && ctx.temAbaConversa(sessaoId));
  const fixada = sessaoFixada(sessaoId);
  const naoLidaLocal = sessaoNaoLida(sessaoId);
  const naoLidaServidor = s.nao_lida === true || Boolean(s.orq && s.orq.nao_lida);
  const naoLida = naoLidaLocal || naoLidaServidor;
  const escreve = podeEscrever();
  const ocupada = st === 'rodando' || st === 'esperando_permissao';
  const fechada = st === 'fechada';
  const link = urlSessao(sessaoId);
  const largo = Boolean(ctx.ehDesktopLargo && ctx.ehDesktopLargo());
  const focoAtivo = Boolean(ctx.emModoFoco && ctx.emModoFoco());
  const modo = ctx.modo || 'cartao'; // 'cartao' | 'aba' | 'cabecalho'

  const itens = [];

  if (modo !== 'cabecalho') {
    itens.push({
      id: 'abrir-conversa',
      rotulo: abertaNoPainel ? 'Focar conversa' : 'Abrir conversa',
      icone: 'conversas',
      acao: () => ctx.abrirSessao && ctx.abrirSessao(sessaoId),
    });
  }
  if (modo !== 'aba' && !temAba && ctx.abrirEmAba) {
    itens.push({
      id: 'abrir-em-aba',
      rotulo: 'Abrir em aba',
      icone: 'camadas',
      acao: () => ctx.abrirEmAba(sessaoId, { dividir: false }),
    });
  }
  if (modo !== 'aba' && largo && ctx.abrirEmAba) {
    itens.push({
      id: 'abrir-ao-lado',
      rotulo: 'Abrir ao lado',
      icone: 'dividir',
      acao: () => ctx.abrirEmAba(sessaoId, { dividir: true }),
    });
  }

  itens.push(
    {
      id: 'abrir-nova-janela',
      rotulo: 'Abrir em nova aba do navegador',
      icone: 'externo',
      acao: () => {
        if (typeof window !== 'undefined' && typeof window.open === 'function') {
          window.open(link, '_blank', 'noopener,noreferrer');
        }
      },
    },
    {
      id: 'copiar-link',
      rotulo: 'Copiar link da conversa',
      icone: 'link',
      acao: () => copiarTexto(link, 'Link da conversa'),
    },
    s.pasta ? {
      id: 'copiar-pasta',
      rotulo: 'Copiar pasta',
      icone: 'pasta',
      acao: () => copiarTexto(s.pasta, 'Caminho da pasta'),
    } : null,
    {
      id: 'copiar-id',
      rotulo: 'Copiar ID da conversa',
      icone: 'copiar',
      acao: () => copiarTexto(sessaoId, 'ID da conversa'),
    },
    { tipo: 'separador' },
    {
      id: 'fixar-conversa',
      rotulo: fixada ? 'Desafixar conversa' : 'Fixar conversa',
      icone: 'fixar',
      ativo: fixada,
      acao: () => ctx.alternarFixar && ctx.alternarFixar(sessaoId),
    },
    {
      id: 'alternar-lida',
      rotulo: naoLida ? 'Marcar como lida' : 'Marcar como não lida',
      icone: 'olho',
      ativo: naoLida,
      acao: () => {
        if (!naoLidaLocal && naoLidaServidor) {
          emitir('sessao-prefs', { sessao: sessaoId, naoLida: false });
          avisar('Marcada como lida.');
          return;
        }
        if (ctx.alternarNaoLida) ctx.alternarNaoLida(sessaoId);
      },
    },
    escreve ? {
      id: 'lembrar-conversa',
      rotulo: 'Lembrar…',
      icone: 'relogio',
      ativo: Boolean(s.orq && s.orq.lembrete),
      acao: () => {
        if (typeof ctx.lembrarConversa === 'function') return ctx.lembrarConversa(sessaoId);
        return import('./n3a-lembrete.js').then((m) => m.abrirDialogoLembrete(sessaoId));
      },
    } : null,
  );

  if (abertaNoPainel) {
    itens.push(
      { tipo: 'separador' },
      largo && ctx.alternarFoco ? {
        id: 'modo-foco',
        rotulo: focoAtivo ? 'Sair do modo foco' : 'Modo foco',
        icone: 'foco',
        ativo: focoAtivo,
        acao: () => ctx.alternarFoco(),
      } : null,
      ctx.verPlano ? {
        id: 'ver-plano',
        rotulo: 'Ver plano inteiro',
        icone: 'livro',
        acao: () => ctx.verPlano(),
      } : null,
      ctx.verContexto ? {
        id: 'ver-contexto',
        rotulo: 'Ver contexto e custo',
        icone: 'relogio',
        acao: () => ctx.verContexto(),
      } : null,
      modo === 'cabecalho' && ctx.fecharPainelConversa ? {
        id: 'fechar-painel-conversa',
        rotulo: 'Fechar painel da conversa',
        icone: 'fechar',
        acao: () => ctx.fecharPainelConversa(),
      } : null,
    );
  }

  if (escreve && (ocupada || !fechada)) {
    itens.push(
      { tipo: 'separador' },
      ocupada ? {
        id: 'cancelar-turno',
        rotulo: 'Cancelar turno',
        icone: 'parar',
        perigo: true,
        acao: () => ctx.cancelarTurno && ctx.cancelarTurno(sessaoId),
      } : null,
      !fechada ? {
        id: 'encerrar-conversa',
        rotulo: 'Encerrar conversa',
        icone: 'fechar',
        perigo: true,
        acao: () => ctx.encerrarSessao && ctx.encerrarSessao(sessaoId),
      } : null,
    );
  }

  const sub = [ROTULO_ESTADO[st] || txt(st), txt(s.agente)].filter(Boolean).join(' · ');
  return { titulo, subtitulo: sub, itens: normalizarItensMenu(itens) };
}

/**
 * Monta os itens de menu para uma aba na barra de abas (conversa/chat ou vista/app/arquivo).
 */
export function construirMenuAba(aba, painel, ctx = {}) {
  if (!aba || !painel) return { titulo: '', subtitulo: '', itens: [] };
  const largo = Boolean(ctx.ehDesktopLargo && ctx.ehDesktopLargo());
  const ehSplit = Boolean(ctx.totalPaineis && ctx.totalPaineis() > 1 && largo);
  const idx = painel.abas.findIndex((a) => a.id === aba.id);
  const temOutras = painel.abas.length > 1;
  const temADireita = idx >= 0 && idx < painel.abas.length - 1;
  const ativa = aba.id === painel.ativaId;
  const outroPainelId = ehSplit && ctx.outroPainelId ? ctx.outroPainelId(painel.id) : null;
  const maximizado = Boolean(ctx.estaMaximizado && ctx.estaMaximizado(painel.id));

  let titulo = txt(aba.titulo, 'Aba');
  let subtitulo = '';
  const itens = [];

  if (aba.tipo === 'conversa' && aba.sessao) {
    const menuConv = construirMenuSessao(aba.sessao, {
      ...ctx,
      modo: 'aba',
      abrirSessao: !ativa && ctx.ativarAba
        ? () => ctx.ativarAba(aba.id, painel.id)
        : ctx.abrirSessao,
    });
    titulo = menuConv.titulo;
    subtitulo = menuConv.subtitulo;
    itens.push(...menuConv.itens);
  } else {
    const rota = aba.vista && ctx.rotaDaVista ? ctx.rotaDaVista(aba.vista) : '';
    const link = aba.urlIsolada && /^https?:\/\//.test(aba.urlIsolada) ? aba.urlIsolada : (rota ? urlRota(rota) : '');
    if (!ativa) {
      itens.push({
        id: 'ativar-aba',
        rotulo: 'Ativar aba',
        icone: 'camadas',
        acao: () => ctx.ativarAba && ctx.ativarAba(aba.id, painel.id),
      });
    }
    if (aba.vista && ctx.recarregarVista) {
      itens.push({
        id: 'recarregar-vista',
        rotulo: 'Recarregar',
        icone: 'recarregar',
        acao: () => ctx.recarregarVista(aba.vista),
      });
    }
    if (aba.tipo === 'app' && aba.slug && ctx.pedirAppNaCaixa) {
      itens.push({
        id: 'conversar-app',
        rotulo: 'Conversar sobre este app',
        icone: 'conversas',
        acao: () => ctx.pedirAppNaCaixa(aba),
      });
    }
    if (link) {
      itens.push(
        {
          id: 'abrir-nova-janela',
          rotulo: 'Abrir em nova aba do navegador',
          icone: 'externo',
          acao: () => {
            if (typeof window !== 'undefined' && typeof window.open === 'function') {
              window.open(link, '_blank', 'noopener,noreferrer');
            }
          },
        },
        {
          id: 'copiar-link',
          rotulo: 'Copiar link',
          icone: 'link',
          acao: () => copiarTexto(link, 'Link'),
        },
      );
    }
  }

  // Ações de aba e painel (PLT-TELA-09)
  itens.push(
    { tipo: 'separador' },
    outroPainelId && ctx.moverAba ? {
      id: 'mover-outro-painel',
      rotulo: 'Mover para o outro painel',
      icone: 'dividir',
      acao: () => ctx.moverAba(aba.id, outroPainelId),
    } : null,
    largo && !ehSplit && ctx.dividirPainel ? {
      id: 'dividir-h',
      rotulo: 'Dividir lado a lado',
      icone: 'dividir',
      atalho: 'Alt+\\',
      acao: () => ctx.dividirPainel('h'),
    } : null,
    largo && !ehSplit && ctx.dividirPainel ? {
      id: 'dividir-v',
      rotulo: 'Dividir na vertical',
      icone: 'dividirV',
      acao: () => ctx.dividirPainel('v'),
    } : null,
    ehSplit && ctx.alternarMaximizar ? {
      id: 'maximizar-painel',
      rotulo: maximizado ? 'Restaurar divisão' : 'Maximizar painel',
      icone: 'foco',
      acao: () => ctx.alternarMaximizar(painel.id),
    } : null,
    ehSplit && ctx.alternarRecolher ? {
      id: 'recolher-painel',
      rotulo: 'Recolher painel',
      icone: 'recolher',
      acao: () => ctx.alternarRecolher(painel.id),
    } : null,
    { tipo: 'separador' },
    {
      id: 'fechar-aba',
      rotulo: 'Fechar aba',
      icone: 'fechar',
      atalho: 'Alt+W',
      acao: () => ctx.fecharAba && ctx.fecharAba(aba.id),
    },
    temOutras ? {
      id: 'fechar-outras',
      rotulo: 'Fechar outras abas',
      acao: () => ctx.fecharOutras && ctx.fecharOutras(aba.id),
    } : null,
    temADireita ? {
      id: 'fechar-direita',
      rotulo: 'Fechar abas à direita',
      acao: () => ctx.fecharADireita && ctx.fecharADireita(aba.id),
    } : null,
    ehSplit && ctx.fecharPainel ? {
      id: 'fechar-painel',
      rotulo: 'Fechar este painel',
      perigo: true,
      acao: () => ctx.fecharPainel(painel.id),
    } : null,
  );

  return { titulo, subtitulo, itens: normalizarItensMenu(itens) };
}

/**
 * Monta os itens de menu para botões da barra lateral (vistas, apps fixados, Novo pedido).
 */
export function construirMenuBotaoRail(alvo, ctx = {}) {
  const largo = Boolean(ctx.ehDesktopLargo && ctx.ehDesktopLargo());
  const escreve = podeEscrever();

  if (alvo.tipo === 'novo-pedido' || alvo.tipo === 'nova-aba') {
    const ehNovaAba = alvo.tipo === 'nova-aba';
    const base = [
      ctx.novaAba ? {
        id: 'nova-aba',
        rotulo: 'Nova aba',
        icone: 'novo',
        atalho: 'Alt+T',
        acao: () => ctx.novaAba(),
      } : null,
      {
        id: 'novo-pedido-caixa',
        rotulo: 'Novo pedido na Caixa',
        icone: 'caixa',
        atalho: 'Alt+N',
        acao: () => ctx.irNovoPedido && ctx.irNovoPedido(),
      },
      escreve && ctx.novaConversa ? {
        id: 'nova-conversa',
        rotulo: 'Nova conversa (máquina e agente)',
        icone: 'conversas',
        acao: () => ctx.novaConversa(),
      } : null,
    ];
    return {
      titulo: ehNovaAba ? 'Nova aba' : 'Novo pedido',
      subtitulo: 'Ações rápidas',
      itens: normalizarItensMenu(ehNovaAba ? base : [base[1], base[2], base[0]]),
    };
  }

  if (alvo.tipo === 'mesa') {
    return {
      titulo: 'Mesa & VPS',
      subtitulo: 'Acesso rápido',
      itens: normalizarItensMenu([
        {
          id: 'abrir-arquivos',
          rotulo: 'Abrir Arquivos da VPS',
          icone: 'pasta',
          acao: () => ctx.navegar && ctx.navegar('arquivos', { dividir: false }),
        },
        {
          id: 'abrir-navegador',
          rotulo: 'Abrir Navegador interno',
          icone: 'globo',
          acao: () => ctx.navegar && ctx.navegar('navegador', { dividir: false }),
        },
        {
          id: 'abrir-terminal',
          rotulo: 'Abrir Terminal',
          icone: 'terminal',
          acao: () => ctx.navegar && ctx.navegar('terminal', { dividir: false }),
        },
        ctx.abrirPainelLat ? { tipo: 'separador' } : null,
        ctx.abrirPainelLat ? {
          id: 'lat-arquivos',
          rotulo: 'Alternar árvore lateral',
          icone: 'pasta',
          acao: () => ctx.abrirPainelLat('arquivos'),
        } : null,
        ctx.abrirPainelLat ? {
          id: 'lat-conversas',
          rotulo: 'Lista lateral de conversas',
          icone: 'conversas',
          acao: () => ctx.abrirPainelLat('conversas'),
        } : null,
      ]),
    };
  }

  if (alvo.tipo === 'app' && alvo.app) {
    const app = alvo.app;
    const nome = txt(app.nome, txt(app.slug || app.id, 'App'));
    const url = app.url_isolada || app.url || '';
    const httpUrl = /^https?:\/\//.test(url) ? url : '';
    return {
      titulo: nome,
      subtitulo: 'Aplicação',
      itens: normalizarItensMenu([
        {
          id: 'abrir-app',
          rotulo: `Abrir ${nome}`,
          icone: 'apps',
          acao: () => ctx.abrirApp && ctx.abrirApp(app, false),
        },
        largo && app.modo_abertura === 'aba_isolada' ? {
          id: 'abrir-app-lado',
          rotulo: 'Abrir ao lado',
          icone: 'dividir',
          acao: () => ctx.abrirApp && ctx.abrirApp(app, true),
        } : null,
        httpUrl ? {
          id: 'abrir-app-externo',
          rotulo: 'Abrir em nova aba do navegador',
          icone: 'externo',
          acao: () => {
            if (typeof window !== 'undefined' && typeof window.open === 'function') {
              window.open(httpUrl, '_blank', 'noopener,noreferrer');
            }
          },
        } : null,
        { tipo: 'separador' },
        ctx.pedirAppNaCaixa ? {
          id: 'conversar-app',
          rotulo: 'Conversar sobre o app',
          icone: 'conversas',
          acao: () => ctx.pedirAppNaCaixa({ titulo: nome, slug: app.slug || app.id }),
        } : null,
        httpUrl ? {
          id: 'copiar-link-app',
          rotulo: 'Copiar link',
          icone: 'link',
          acao: () => copiarTexto(httpUrl, 'Link do app'),
        } : null,
      ]),
    };
  }

  // Botão de vista (Caixa, Por ti, Subir, Equipe, Agenda, Conversas, Drive & Wiki, Arquivos, etc.)
  const vista = alvo.vista;
  const nome = txt(alvo.rotulo, vista || 'Vista');
  const rota = alvo.rota || (ctx.rotaDaVista ? ctx.rotaDaVista(vista) : '');
  const link = rota ? urlRota(rota) : '';
  const itens = [
    {
      id: 'abrir-vista',
      rotulo: `Abrir ${nome}`,
      icone: 'camadas',
      acao: () => ctx.navegar && ctx.navegar(vista, { dividir: false, subvista: alvo.subvista || null }),
    },
    largo ? {
      id: 'abrir-vista-lado',
      rotulo: 'Abrir ao lado',
      icone: 'dividir',
      atalho: 'Alt+Clique',
      acao: () => ctx.navegar && ctx.navegar(vista, { dividir: true, subvista: alvo.subvista || null }),
    } : null,
    link ? {
      id: 'abrir-vista-janela',
      rotulo: 'Abrir em nova aba do navegador',
      icone: 'externo',
      acao: () => {
        if (typeof window !== 'undefined' && typeof window.open === 'function') {
          window.open(link, '_blank', 'noopener,noreferrer');
        }
      },
    } : null,
    link ? {
      id: 'copiar-link-vista',
      rotulo: 'Copiar link',
      icone: 'link',
      acao: () => copiarTexto(link, 'Link'),
    } : null,
  ];

  // Extras contextuais por vista
  const extras = [];
  if (vista === 'conversas') {
    if (escreve && ctx.novaConversa) {
      extras.push({ id: 'nova-conversa', rotulo: 'Nova conversa', icone: 'novo', acao: () => ctx.novaConversa() });
    }
    if (largo && ctx.abrirPainelLat) {
      extras.push({ id: 'lat-conversas', rotulo: 'Abrir lista lateral de conversas', icone: 'conversas', atalho: 'Ctrl+\\', acao: () => ctx.abrirPainelLat('conversas') });
    }
  } else if (vista === 'caixa') {
    if (escreve && ctx.irNovoPedido) {
      extras.push({ id: 'novo-pedido', rotulo: 'Novo pedido', icone: 'novo', atalho: 'Alt+N', acao: () => ctx.irNovoPedido() });
    }
  } else if (vista === 'arquivos' && largo && ctx.abrirPainelLat) {
    extras.push({ id: 'lat-arquivos', rotulo: 'Alternar árvore lateral', icone: 'pasta', atalho: 'Ctrl+\\', acao: () => ctx.abrirPainelLat('arquivos') });
  } else if (vista === 'conexoes' && estado.eu && estado.eu.tipo_ator === 'pessoa' && ctx.parearMaquina) {
    extras.push({ id: 'parear-maquina', rotulo: 'Parear máquina', icone: 'nos', acao: () => ctx.parearMaquina() });
  }
  if (ctx.recarregarVista && ['caixa', 'porti', 'conversas', 'subir', 'equipe', 'agenda', 'conhecimento', 'conexoes', 'apps'].includes(vista)) {
    extras.push({ id: 'recarregar-vista', rotulo: 'Recarregar dados', icone: 'recarregar', acao: () => ctx.recarregarVista(vista) });
  }
  if (extras.length) itens.push({ tipo: 'separador' }, ...extras);

  return { titulo: nome, subtitulo: rota || '', itens: normalizarItensMenu(itens) };
}

/** Constrói e abre o menu de contexto para um alvo resolvido pela casca. */
export function abrirMenuAlvoCasca(desc, ctx, evento, ancora) {
  let spec;
  let rotulo;
  if (desc.kind === 'aba') {
    spec = construirMenuAba(desc.aba, desc.painel, ctx);
    rotulo = `Opções da aba ${spec.titulo}`;
  } else if (desc.kind === 'sessao') {
    spec = construirMenuSessao(desc.sid, { ...ctx, modo: desc.modo });
    rotulo = `Opções da conversa ${spec.titulo}`;
  } else if (desc.kind === 'botao') {
    spec = construirMenuBotaoRail(desc.alvo, ctx);
    rotulo = desc.rotulo || `Opções de ${spec.titulo}`;
  } else {
    return;
  }
  abrirMenuContexto({ ...spec, evento, ancora, rotuloAria: rotulo });
}

/** Classifica um elemento da casca e abre o menu de contexto correspondente. */
export function resolverEAbrirMenuCasca(alvo, pt, { abas, vistasLista, rotulosVistas, ctx }) {
  if (!alvo || typeof alvo.closest !== 'function') return;
  const abaEl = alvo.closest('.aba-nav[data-aba-id], .abas-pop-ir[data-aba-id], .folha-aba-bt[data-aba-id]');
  if (abaEl && abas) {
    const ach = abas.todasAbas().find((x) => x.aba.id === abaEl.getAttribute('data-aba-id'));
    if (ach) {
      if (abaEl.classList.contains('folha-aba-bt')) abas.fecharFolhaMobile(false);
      else if (abaEl.classList.contains('abas-pop-ir')) abas.fecharPopLista();
      abrirMenuAlvoCasca({ kind: 'aba', aba: ach.aba, painel: ach.painel }, ctx, pt, abaEl);
      return;
    }
  }
  const convTopo = alvo.closest('#conversa .conv-topo');
  if (convTopo && estado.sessaoAberta) {
    abrirMenuAlvoCasca({ kind: 'sessao', sid: estado.sessaoAberta, modo: 'cabecalho' }, ctx, pt, convTopo);
    return;
  }
  const sessEl = alvo.closest('[data-sessao]');
  if (sessEl && sessEl.getAttribute('data-sessao')) {
    abrirMenuAlvoCasca({ kind: 'sessao', sid: sessEl.getAttribute('data-sessao'), modo: 'cartao' }, ctx, pt, sessEl);
    return;
  }
  // Pedido (04/12/2026): a barra lateral não tem mais o botão "Novo pedido".
  const btNovaAba = alvo.closest('#bt-nova-aba, #bt-mob-nova');
  if (btNovaAba) {
    abrirMenuAlvoCasca({ kind: 'botao', alvo: { tipo: 'nova-aba' }, rotulo: 'Opções de nova aba' }, ctx, pt, btNovaAba);
    return;
  }
  const appEl = alvo.closest('.rail-app-item[data-app-slug]');
  if (appEl) {
    const slug = appEl.getAttribute('data-app-slug');
    const app = (Array.isArray(estado.apps) ? estado.apps : []).find((a) => a && (a.slug === slug || a.id === slug));
    if (app) {
      abrirMenuAlvoCasca({ kind: 'botao', alvo: { tipo: 'app', app } }, ctx, pt, appEl);
      return;
    }
  }
  const vistaEl = alvo.closest('.rail-item[data-vista], .mob-nav-bt[data-mob-vista], #bt-lat-conversas, #bt-lat-arquivos, #bt-nos-topo, #bt-sino');
  if (vistaEl) {
    const mobVista = vistaEl.getAttribute('data-mob-vista');
    if (mobVista === 'mesa') {
      abrirMenuAlvoCasca({ kind: 'botao', alvo: { tipo: 'mesa' }, rotulo: 'Opções de Mesa & VPS' }, ctx, pt, vistaEl);
      return;
    }
    const idBt = vistaEl.id;
    const vista = vistaEl.getAttribute('data-vista') || mobVista
      || (idBt === 'bt-lat-conversas' ? 'conversas' : idBt === 'bt-lat-arquivos' ? 'arquivos' : idBt === 'bt-nos-topo' ? 'conexoes' : idBt === 'bt-sino' ? 'porti' : '');
    if (vista && vistasLista.includes(vista)) {
      const subvista = vistaEl.getAttribute('data-subvista') || null;
      const rotulo = idBt === 'bt-sino'
        ? 'Avisos'
        : idBt === 'aba-publicados'
          ? 'Páginas publicadas'
          : (rotulosVistas[vista] || vista);
      const rota = idBt === 'bt-sino' ? '/por-ti/avisos' : (vistaEl.getAttribute('href') || '');
      abrirMenuAlvoCasca({ kind: 'botao', alvo: { tipo: 'vista', vista, subvista, rotulo, rota }, rotulo: `Opções de ${rotulo}` }, ctx, pt, vistaEl);
    }
  }
}
