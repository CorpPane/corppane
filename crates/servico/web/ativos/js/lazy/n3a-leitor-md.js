// Leitor integrado de Markdown/código em memória (lazy, 0 B na Faixa 1).
// CSP C-8 / Trusted Types: apenas h(), document.createElement e textContent; zero inserção de HTML cru ou estilo inline.

import { h, botao, limpar } from '../dom.js';
import { avisar } from '../dialogos.js';
import { renderizarMarkdown } from './markdown-doc.js';
import { garantirCssCodigo, realcarEmElemento, criarGutterLinhas, baixarTextoComoArquivo } from './realce-codigo.js';

export function garantirCssLeitorMd() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-lazy-leitor-md')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-leitor-md';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/leitor-md.css', import.meta.url).href;
  document.head.append(link);
}

/** Dispara download de conteúdo em memória via Blob e revoga a ObjectURL após o clique. */
export const dispararDownloadTexto = baixarTextoComoArquivo;

/** Renderiza fonte Markdown em `container` usando `renderizarMarkdown` (CSP C-8 / M-73). */
export function renderizarBlocoMarkdown(container, fonte) {
  garantirCssLeitorMd();
  const res = renderizarMarkdown(String(fonte ?? ''), {
    maxBytes: 512 * 1024,
    maxNos: 4000,
    maxProf: 16,
  });
  if (container) limpar(container, res.el);
  return res;
}

let leitorAtivo = null;

export function fecharLeitorMemoria() {
  if (leitorAtivo) {
    const { fundo, aoTecla, focoAnterior } = leitorAtivo;
    leitorAtivo = null;
    if (typeof document !== 'undefined') document.removeEventListener('keydown', aoTecla);
    if (fundo && fundo.parentNode) fundo.remove();
    if (focoAnterior && typeof focoAnterior.focus === 'function') {
      try { focoAnterior.focus(); } catch { /* ignora */ }
    }
  }
}

/**
 * Abre leitor amplo/modal em memória para bloco Markdown ou código do chat.
 * @param {object} opcoes
 */
export function abrirLeitorMemoria(opcoes = {}) {
  if (typeof document === 'undefined' || !document.body) return null;
  fecharLeitorMemoria();
  garantirCssCodigo();
  garantirCssLeitorMd();

  const conteudo = String(opcoes.conteudo ?? '');
  const langId = String(opcoes.langId || 'texto');
  const ehMd = langId === 'markdown';
  const ext = String(opcoes.extensao || (ehMd ? 'md' : 'txt')).replace(/^\.+/, '') || 'txt';
  const titulo = String(opcoes.titulo || (ehMd ? 'Documento Markdown' : `Trecho (${opcoes.rotuloLang || langId})`));
  const nomeArquivo = String(opcoes.nomeArquivo || `trecho.${ext}`);

  let modo = ehMd ? (opcoes.formatadoInicial === false ? 'codigo' : 'formatado') : 'codigo';
  let quebra = false;
  const focoAnterior = document.activeElement || null;

  const fundo = h('div.leitor-md-fundo', {
    on: {
      click: (e) => { if (e.target === fundo) fecharLeitorMemoria(); },
    },
  });

  const modal = h('div.leitor-md-modal', {
    role: 'dialog',
    'aria-modal': 'true',
    'aria-label': titulo,
  });
  fundo.append(modal);

  const renderizarModal = () => {
    const corpo = h('div.leitor-md-corpo', {
      classe: modo === 'codigo' ? 'modo-codigo' : '',
    });
    let ocultos = 0;

    if (ehMd && modo === 'formatado') {
      const res = renderizarMarkdown(conteudo, { maxBytes: 512 * 1024, maxNos: 4000, maxProf: 16 });
      ocultos = res.ocultos || 0;
      corpo.append(res.el);
    } else {
      const code = document.createElement('code');
      const pre = h('pre.cod-pre', code);
      const res = realcarEmElemento(code, conteudo, { dica: opcoes.dica || langId });
      ocultos = res.ocultos || 0;
      const wrap = h('div.cod-bloco-corpo', {
        'data-tab': String(res.lang.tabSize || 2),
        'data-quebra': quebra ? '1' : null,
        classe: res.linhas >= 4 ? 'com-linhas' : '',
      });
      if (res.linhas >= 4) wrap.append(criarGutterLinhas(res.linhas), pre);
      else wrap.append(pre);
      corpo.append(wrap);
    }

    const btCopiar = botao('Copiar', {
      classe: 'fantasma pequeno',
      icone: 'copiar',
      'data-acao': 'leitor-copiar',
    }, () => {
      try {
        const p = navigator.clipboard && typeof navigator.clipboard.writeText === 'function'
          ? navigator.clipboard.writeText(conteudo)
          : null;
        const ok = () => {
          btCopiar.textContent = 'Copiado';
          setTimeout(() => { if (btCopiar.isConnected) btCopiar.textContent = 'Copiar'; }, 1400);
          avisar('Conteúdo copiado.');
        };
        if (p && typeof p.then === 'function') p.then(ok, () => avisar('Não foi possível copiar.', true));
        else ok();
      } catch {
        avisar('Não foi possível copiar.', true);
      }
    });

    const seg = ehMd
      ? h('div.cod-bloco-seg', { role: 'group', 'aria-label': 'Modo de leitura' },
        botao('Formatado', {
          classe: 'fantasma pequeno',
          'aria-pressed': modo === 'formatado' ? 'true' : 'false',
          'data-acao': 'leitor-modo-formatado',
        }, () => { modo = 'formatado'; renderizarModal(); }),
        botao('Código', {
          classe: 'fantasma pequeno',
          'aria-pressed': modo === 'codigo' ? 'true' : 'false',
          'data-acao': 'leitor-modo-codigo',
        }, () => { modo = 'codigo'; renderizarModal(); }),
      )
      : null;

    const btQuebra = modo === 'codigo'
      ? botao('Quebrar', {
        classe: 'fantasma pequeno',
        'aria-pressed': quebra ? 'true' : 'false',
        'data-acao': 'leitor-quebra',
      }, () => { quebra = !quebra; renderizarModal(); })
      : null;

    const btBaixar = botao('Baixar', {
      classe: 'fantasma pequeno',
      icone: 'baixar',
      'data-acao': 'leitor-baixar',
    }, () => dispararDownloadTexto(conteudo, nomeArquivo));

    const btFechar = botao('Fechar', {
      classe: 'fantasma pequeno',
      icone: 'fechar',
      rotuloAria: 'Fechar leitor',
      'data-acao': 'leitor-fechar',
    }, fecharLeitorMemoria);

    const cab = h('header.leitor-md-cab',
      h('div.leitor-md-tit-wrap',
        h('h2.leitor-md-tit', titulo),
        opcoes.rotuloLang ? h('span.selo', opcoes.rotuloLang) : null,
        ocultos > 0 ? h('span.selo.erro', { title: `${ocultos} caractere(s) invisível/bidi revelado(s)` }, 'M-73') : null,
      ),
      h('div.leitor-md-acoes', seg, btQuebra, btCopiar, btBaixar, btFechar),
    );

    limpar(modal, cab, corpo);
    return btFechar;
  };

  const btFecharInicial = renderizarModal();
  const aoTecla = (e) => {
    if (e.key === 'Escape') {
      e.preventDefault();
      fecharLeitorMemoria();
    }
  };
  document.addEventListener('keydown', aoTecla);
  document.body.append(fundo);
  leitorAtivo = { fundo, modal, aoTecla, focoAnterior };
  if (btFecharInicial && typeof btFecharInicial.focus === 'function') {
    try { btFecharInicial.focus(); } catch { /* ignora */ }
  }
  return leitorAtivo;
}
