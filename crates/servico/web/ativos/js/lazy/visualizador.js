// Visualizador de mídia (lazy): foto, vídeo, áudio, Markdown e texto, sem baixar o arquivo todo.
//
// Um módulo só, para todas as origens (área, Drive, servidor remoto, anexo de conversa). Quem
// chama entrega itens já com as URLs e as funções da origem; este módulo não conhece rota.
//
// - Foto: abre pela miniatura do servidor (1024 px) e só busca o original quando a pessoa pede.
// - Vídeo e áudio: player nativo com `preload="metadata"`; o navegador pede as faixas (`Range`).
// - Markdown e texto: primeiro pedaço e "Carregar mais"; nunca o arquivo inteiro de uma vez.
//
// CSP C-8 / Trusted Types: zero HTML cru e zero `element.style`; zoom por `data-zoom` no CSS.

import { h, botao, limpar, icone } from '../dom.js';
import { abrirDialogo } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { txt } from '../util.js';

export const ZOOMS_VIS = Object.freeze(['ajustar', '50', '75', '100', '150', '200', '300']);
/** Texto acumulado na tela: acima disso o resto só baixando (o DOM não aguenta mais com folga). */
export const MAX_TEXTO_NA_TELA = 2 * 1024 * 1024;

const EXT_IMAGEM = new Set(['png', 'jpg', 'jpeg', 'webp', 'gif', 'avif', 'bmp']);
const EXT_VIDEO = new Set(['mp4', 'm4v', 'webm', 'mov', 'ogv']);
const EXT_AUDIO = new Set(['mp3', 'wav', 'ogg', 'oga', 'm4a', 'opus', 'flac', 'aac', 'weba']);
const EXT_MARKDOWN = new Set(['md', 'mdx', 'markdown']);
const EXT_TEXTO = new Set([
  'txt', 'log', 'csv', 'tsv', 'json', 'jsonc', 'json5', 'jsonl', 'webmanifest', 'yaml', 'yml', 'toml',
  'ini', 'cfg', 'conf', 'env', 'xml', 'rs', 'js', 'mjs', 'cjs', 'ts', 'mts', 'cts', 'tsx', 'jsx',
  'vue', 'svelte', 'astro', 'py', 'go', 'rb', 'php', 'java', 'kt', 'swift', 'cs', 'dart', 'scala',
  'zig', 'lua', 'ex', 'exs', 'c', 'h', 'cpp', 'cc', 'cxx', 'hpp', 'sh', 'bash', 'zsh', 'fish', 'ps1',
  'sql', 'css', 'scss', 'sass', 'less', 'graphql', 'gql', 'prisma', 'proto', 'tf', 'hcl', 'nix',
  'diff', 'patch',
]);

/** Extensão em minúsculas, sem o ponto ('' quando não há). */
export function extensaoDe(nome) {
  const base = String(nome ?? '').split(/[\\/]/).pop() || '';
  const i = base.lastIndexOf('.');
  return i > 0 && i < base.length - 1 ? base.slice(i + 1).toLowerCase() : '';
}

/**
 * Tipo que o visualizador sabe abrir: 'imagem' | 'video' | 'audio' | 'markdown' | 'texto' | ''.
 * SVG e HTML ficam de fora de propósito: conteúdo de terceiro nunca abre como documento ativo.
 */
export function tipoDeMidia(nome, mime = '') {
  const ext = extensaoDe(nome);
  if (EXT_IMAGEM.has(ext)) return 'imagem';
  if (EXT_VIDEO.has(ext)) return 'video';
  if (EXT_AUDIO.has(ext)) return 'audio';
  if (EXT_MARKDOWN.has(ext)) return 'markdown';
  if (EXT_TEXTO.has(ext)) return 'texto';
  if (ext === 'svg' || ext === 'html' || ext === 'htm') return '';
  const m = String(mime ?? '').toLowerCase().split(';')[0].trim();
  if (m === 'image/svg+xml' || m === 'text/html') return '';
  if (/^image\/(png|jpeg|webp|gif|avif|bmp)$/.test(m)) return 'imagem';
  if (m.startsWith('video/')) return 'video';
  if (m.startsWith('audio/')) return 'audio';
  if (m === 'text/markdown') return 'markdown';
  if (m.startsWith('text/')) return 'texto';
  return '';
}

/** Próximo degrau de zoom a partir do atual (delta +1 / -1); 'ajustar' parte de 100%. */
export function proximoZoom(atual, delta) {
  const i = ZOOMS_VIS.indexOf(atual);
  const base = i <= 0 ? ZOOMS_VIS.indexOf('100') : i;
  return ZOOMS_VIS[Math.min(ZOOMS_VIS.length - 1, Math.max(1, base + delta))];
}

/** Tamanho legível (B, KB, MB, GB). */
export function tamanhoLegivel(n) {
  const v = Number(n);
  if (!Number.isFinite(v) || v < 0) return '';
  if (v < 1024) return `${v} B`;
  const un = ['KB', 'MB', 'GB', 'TB'];
  let x = v / 1024;
  let i = 0;
  while (x >= 1024 && i < un.length - 1) { x /= 1024; i += 1; }
  return `${x >= 100 ? Math.round(x) : x.toFixed(1).replace('.', ',')} ${un[i]}`;
}

function garantirCss() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-lazy-visualizador')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-visualizador';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/visualizador.css', import.meta.url).href;
  document.head.append(link);
}

function bytesUtf8(s) {
  return typeof TextEncoder === 'function' ? new TextEncoder().encode(s).length : s.length;
}

function mensagemDoErro(e) {
  const m = e && typeof e.message === 'string' ? e.message : '';
  return m ? txt(m) : 'Não foi possível abrir.';
}

/**
 * Abre o visualizador sobre a tela.
 *
 * Cada item: `{ nome, tipo?, mime?, tamanho?, detalhe?, url, urlMini?, lerTexto?, baixar?, acoes? }`
 * - `url`: conteúdo original (o servidor atende `Range`); usado em vídeo, áudio e "Ver original".
 * - `urlMini`: miniatura de 1024 px feita no servidor (só foto); sem ela a foto abre pelo original.
 * - `lerTexto(inicio, etag)`: devolve `{ conteudo, fim, tem_mais, etag }` (Markdown e texto).
 * - `baixar()`: baixa o arquivo pelo caminho da origem.
 * - `acoes`: `[{ rotulo, aoClicar(dlg) }]`, botões da origem (ex.: abrir a conversa do arquivo).
 *
 * Teclado: Esc fecha; ← → trocam de item; espaço toca/pausa; + − 0 mexem no zoom da foto.
 */
export function abrirVisualizador(itens, indice = 0, opcoes = {}) {
  garantirCss();
  const lista = (Array.isArray(itens) ? itens : []).filter(Boolean);
  if (!lista.length) return null;
  let i = Math.min(lista.length - 1, Math.max(0, Number(indice) || 0));
  let zoom = 'ajustar';
  let vez = 0; // muda a cada troca de item: resposta atrasada de outro item é descartada
  let midiaAtual = null;
  let imagemAtual = false;

  // tabindex -1: o foco inicial fica no palco, então espaço e setas valem logo ao abrir
  // (com o foco no botão Fechar, o espaço fecharia o visualizador).
  const palco = h('div.vz-palco', { 'data-zoom': zoom, 'data-tipo': '', tabindex: '-1' });
  const meta = h('div.vz-meta', { 'aria-live': 'polite' });
  const contador = h('span.vz-contador.num');
  const zoomVal = h('span.vz-zoom-val.num', 'Ajustar');
  const btMenos = botao('−', { classe: 'fantasma', rotuloAria: 'Diminuir zoom', 'data-acao': 'vz-zoom-menos' }, () => mudarZoom(-1));
  const btMais = botao('+', { classe: 'fantasma', rotuloAria: 'Aumentar zoom', 'data-acao': 'vz-zoom-mais' }, () => mudarZoom(1));
  const btAjustar = botao('Ajustar', { classe: 'fantasma', 'data-acao': 'vz-zoom-ajustar' }, () => definirZoom('ajustar'));
  const grupoZoom = h('div.vz-zoom', { role: 'group', 'aria-label': 'Zoom da foto' }, btMenos, zoomVal, btMais, btAjustar);
  const btAnterior = botao('Anterior', { classe: 'fantasma', 'data-acao': 'vz-anterior' }, () => ir(-1));
  const btProximo = botao('Próximo', { classe: 'fantasma', 'data-acao': 'vz-proximo' }, () => ir(1));
  const btBaixar = botao('Baixar', { classe: 'fantasma', icone: 'baixar', 'data-acao': 'vz-baixar' }, () => {
    const it = lista[i];
    if (it && typeof it.baixar === 'function') it.baixar();
  });

  function definirZoom(z) {
    zoom = ZOOMS_VIS.includes(z) ? z : 'ajustar';
    palco.setAttribute('data-zoom', zoom);
    zoomVal.textContent = zoom === 'ajustar' ? 'Ajustar' : `${zoom}%`;
  }
  function mudarZoom(delta) { definirZoom(proximoZoom(zoom, delta)); }

  function aviso(titulo, texto, it) {
    return h('div.vz-aviso',
      icone('arquivo'),
      h('p.vz-aviso-tit', titulo),
      texto ? h('p.apoio', texto) : null,
      it && typeof it.baixar === 'function' ? botao('Baixar arquivo', { classe: 'primario', icone: 'baixar' }, () => it.baixar()) : null,
    );
  }

  function montarImagem(it) {
    imagemAtual = true;
    let noOriginal = !it.urlMini;
    const nota = h('span.apoio');
    const img = h('img.vz-img', { alt: txt(it.nome), decoding: 'async' });
    const btOriginal = botao('Ver original', { classe: 'fantasma pequeno', 'data-acao': 'vz-original' }, () => {
      noOriginal = true;
      btOriginal.hidden = true;
      nota.textContent = 'Carregando o original…';
      img.setAttribute('src', it.url);
    });
    btOriginal.hidden = noOriginal;
    img.addEventListener('load', () => {
      const dim = img.naturalWidth && img.naturalHeight ? `${img.naturalWidth}×${img.naturalHeight} px` : '';
      nota.textContent = noOriginal ? [dim, 'original'].filter(Boolean).join(' · ') : 'Prévia leve. O original só é buscado se você pedir.';
    });
    img.addEventListener('error', () => {
      if (!noOriginal) {
        // Sem miniatura para este arquivo (formato fora da lista, grande demais): tenta o original.
        noOriginal = true;
        btOriginal.hidden = true;
        img.setAttribute('src', it.url);
        return;
      }
      limpar(palco, aviso('Não deu para mostrar esta foto', 'O arquivo pode estar corrompido ou num formato que o navegador não abre.', it));
    });
    img.addEventListener('click', () => definirZoom(zoom === 'ajustar' ? '100' : 'ajustar'));
    img.setAttribute('src', noOriginal ? it.url : it.urlMini);
    limpar(palco, img);
    limpar(meta, nota, btOriginal);
  }

  function montarTocador(it, tipo) {
    const el = h(tipo === 'video' ? 'video.vz-video' : 'audio.vz-audio', { controls: '', preload: 'metadata' });
    if (tipo === 'video') el.setAttribute('playsinline', '');
    const nota = h('span.apoio', 'Toca direto do servidor, sem baixar o arquivo todo.');
    el.addEventListener('loadedmetadata', () => {
      const partes = [];
      if (tipo === 'video' && el.videoWidth && el.videoHeight) partes.push(`${el.videoWidth}×${el.videoHeight}`);
      if (Number.isFinite(el.duration) && el.duration > 0) {
        const s = Math.round(el.duration);
        partes.push(`${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`);
      }
      if (partes.length) nota.textContent = partes.join(' · ');
    });
    el.addEventListener('error', () => {
      midiaAtual = null;
      limpar(palco, aviso(
        tipo === 'video' ? 'Este vídeo não toca no navegador' : 'Este áudio não toca no navegador',
        'O formato ou o codec não é aceito aqui. Baixe para abrir no aparelho.',
        it,
      ));
    });
    el.setAttribute('src', it.url);
    midiaAtual = el;
    limpar(palco, tipo === 'audio' ? h('div.vz-audio-cartao', icone('audio'), h('p.vz-aviso-tit', txt(it.nome)), el) : el);
    limpar(meta, nota);
  }

  async function montarTexto(it, tipo) {
    const minhaVez = vez;
    const corpo = h('div.vz-texto', { tabindex: '0' }, h('p.apoio', 'Carregando…'));
    const nota = h('span.apoio');
    const btMais2 = botao('Carregar mais', { classe: 'fantasma pequeno', 'data-acao': 'vz-mais' }, () => carregar());
    btMais2.hidden = true;
    limpar(palco, corpo);
    limpar(meta, nota, btMais2);
    if (typeof it.lerTexto !== 'function') {
      limpar(palco, aviso('Sem prévia deste arquivo', 'Baixe para ler o conteúdo.', it));
      return;
    }
    let acumulado = '';
    let inicio = 0;
    let etag = '';
    let carregando = false;
    let quebraLinha = false;
    let renderMd = null;
    let realceMod = null;
    const pintar = async () => {
      if (tipo === 'markdown') {
        if (!renderMd) renderMd = (await import('./markdown-doc.js')).renderizarMarkdown;
        if (minhaVez !== vez) return;
        const res = renderMd(acumulado, {});
        const btCopiarMd = botao('Copiar Markdown', {
          classe: 'fantasma pequeno',
          icone: 'copiar',
          'data-acao': 'vz-copiar',
        }, async () => {
          try {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
              await navigator.clipboard.writeText(acumulado);
              btCopiarMd.textContent = 'Copiado';
              const t = setTimeout(() => { btCopiarMd.textContent = 'Copiar Markdown'; }, 1500);
              if (t && typeof t.unref === 'function') t.unref();
            }
          } catch { /* sem permissão */ }
        });
        const barraMd = h('div.cod-barra',
          h('span.cod-barra-esq', h('span.cod-lang', { 'data-lang-grupo': 'doc' }, 'Markdown')),
          h('span.cod-bloco-acoes', btCopiarMd),
        );
        limpar(corpo, barraMd, res && res.el ? res.el : null);
      } else {
        if (!realceMod) realceMod = await import('./realce-codigo.js');
        if (minhaVez !== vez) return;
        const pre = h('pre.vz-pre.cod-pre');
        const r = realceMod.realcarEmElemento(pre, acumulado, { dica: it.nome });
        const corpoCod = h('div.cod-bloco-corpo.com-linhas', {
          'data-tab': String(r.lang.tabSize || 2),
          ...(quebraLinha ? { 'data-quebra': '1' } : {}),
        }, realceMod.criarGutterLinhas(r.linhas), pre);
        const btQuebra = botao('Quebrar', {
          classe: 'fantasma pequeno',
          'aria-pressed': quebraLinha ? 'true' : 'false',
          'data-acao': 'vz-quebra',
        }, () => {
          quebraLinha = !quebraLinha;
          if (quebraLinha) corpoCod.setAttribute('data-quebra', '1');
          else corpoCod.removeAttribute('data-quebra');
          btQuebra.setAttribute('aria-pressed', quebraLinha ? 'true' : 'false');
        });
        const btCopiar = botao('Copiar', {
          classe: 'fantasma pequeno',
          icone: 'copiar',
          'data-acao': 'vz-copiar',
        }, async () => {
          try {
            if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
              await navigator.clipboard.writeText(acumulado);
              btCopiar.textContent = 'Copiado';
              setTimeout(() => { btCopiar.textContent = 'Copiar'; }, 1500);
            }
          } catch { /* sem permissão */ }
        });
        const barra = h('div.cod-barra',
          h('span.cod-barra-esq',
            h('span.cod-lang', { 'data-lang-grupo': r.lang.grupo }, r.lang.rotulo),
            h('span.cod-meta-txt', `${r.linhas} ${r.linhas === 1 ? 'linha' : 'linhas'}`),
          ),
          h('span.cod-bloco-acoes', btQuebra, btCopiar),
        );
        limpar(corpo, h('div.vz-cod-shell', barra, corpoCod));
      }
    };
    async function carregar() {
      if (carregando) return;
      carregando = true;
      btMais2.disabled = true;
      try {
        const r = await it.lerTexto(inicio, etag);
        if (minhaVez !== vez) return;
        const pedaco = typeof (r && r.conteudo) === 'string' ? r.conteudo : '';
        acumulado += pedaco;
        etag = txt(r && r.etag) || etag;
        const fim = Number(r && r.fim);
        inicio = Number.isFinite(fim) && fim > inicio ? fim : inicio + bytesUtf8(pedaco);
        await pintar();
        if (minhaVez !== vez) return;
        const total = Number(r && r.total);
        const cheio = bytesUtf8(acumulado) >= MAX_TEXTO_NA_TELA;
        const temMais = !!(r && r.tem_mais) && pedaco.length > 0;
        btMais2.hidden = !temMais || cheio;
        const partes = [];
        if (Number.isFinite(total) && total > 0) partes.push(`${tamanhoLegivel(inicio)} de ${tamanhoLegivel(total)}`);
        if (temMais && cheio) partes.push('O resto só baixando o arquivo.');
        else if (!temMais) partes.push('Fim do arquivo.');
        nota.textContent = partes.join(' · ');
      } catch (e) {
        if (minhaVez !== vez) return;
        if (!acumulado) limpar(palco, aviso('Sem prévia deste arquivo', mensagemDoErro(e), it));
        else nota.textContent = `Não deu para carregar mais: ${mensagemDoErro(e)}`;
      } finally {
        carregando = false;
        btMais2.disabled = false;
      }
    }
    await carregar();
  }

  function montar() {
    vez += 1;
    if (midiaAtual && typeof midiaAtual.pause === 'function') {
      // Sai do item: para de tocar e solta a conexão das faixas.
      try { midiaAtual.pause(); midiaAtual.removeAttribute('src'); midiaAtual.load(); } catch { /* sem player */ }
    }
    midiaAtual = null;
    imagemAtual = false;
    const it = lista[i];
    const tipo = it.tipo || tipoDeMidia(it.nome, it.mime);
    definirZoom('ajustar');
    palco.setAttribute('data-tipo', tipo || 'outro');
    limpar(meta);
    if (titulo) titulo.textContent = txt(it.nome, 'Arquivo');
    contador.textContent = lista.length > 1 ? `${i + 1} de ${lista.length}` : '';
    detalhe.textContent = [txt(it.detalhe), Number(it.tamanho) > 0 ? tamanhoLegivel(it.tamanho) : ''].filter(Boolean).join(' · ');
    if (tipo === 'imagem') montarImagem(it);
    else if (tipo === 'video' || tipo === 'audio') montarTocador(it, tipo);
    else if (tipo === 'markdown' || tipo === 'texto') montarTexto(it, tipo);
    else limpar(palco, aviso('Sem prévia para este tipo', 'Baixe para abrir no aparelho.', it));
    limpar(extras, (Array.isArray(it.acoes) ? it.acoes : []).filter((a) => a && typeof a.aoClicar === 'function').map((a) => botao(txt(a.rotulo), { classe: 'fantasma pequeno' }, () => a.aoClicar(dlg))));
    grupoZoom.hidden = !imagemAtual;
    btAnterior.hidden = lista.length < 2;
    btProximo.hidden = lista.length < 2;
    btBaixar.hidden = typeof it.baixar !== 'function';
  }

  function ir(delta) {
    if (lista.length < 2) return;
    i = (i + delta + lista.length) % lista.length;
    montar();
  }

  const detalhe = h('span.apoio.vz-detalhe');
  const extras = h('span.vz-extras');
  const dlg = abrirDialogo({
    titulo: txt(lista[i].nome, 'Arquivo'),
    rotulo: 'Visualizador de mídia',
    classe: 'vz-dlg',
    corpo: [h('div.vz-corpo', h('div.vz-cab', detalhe, extras, contador), palco, meta)],
    rodape: [btAnterior, btProximo, grupoZoom, btBaixar],
    aoFechar: () => {
      vez += 1;
      if (midiaAtual && typeof midiaAtual.pause === 'function') {
        try { midiaAtual.pause(); midiaAtual.removeAttribute('src'); midiaAtual.load(); } catch { /* sem player */ }
      }
      midiaAtual = null;
      if (typeof opcoes.aoFechar === 'function') opcoes.aoFechar();
    },
  });
  const titulo = typeof dlg.querySelector === 'function' ? dlg.querySelector('h2') : null;

  dlg.addEventListener('keydown', (e) => {
    if (e.defaultPrevented || e.isComposing || e.ctrlKey || e.metaKey || e.altKey) return;
    const alvo = e.target;
    const tag = alvo && alvo.tagName ? String(alvo.tagName).toLowerCase() : '';
    if (tag === 'input' || tag === 'textarea' || tag === 'select') return;
    const noPlayer = tag === 'video' || tag === 'audio';
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
      // Com o foco no player as setas são dele (avançar e voltar o vídeo).
      if (noPlayer) return;
      e.preventDefault();
      ir(e.key === 'ArrowLeft' ? -1 : 1);
    } else if (e.key === ' ' || e.key === 'Spacebar') {
      if (!midiaAtual || noPlayer || tag === 'button' || tag === 'a') return;
      e.preventDefault();
      if (midiaAtual.paused) {
        const p = midiaAtual.play();
        if (p && typeof p.catch === 'function') p.catch(() => {});
      } else midiaAtual.pause();
    } else if (imagemAtual && (e.key === '+' || e.key === '=')) {
      e.preventDefault();
      mudarZoom(1);
    } else if (imagemAtual && (e.key === '-' || e.key === '_')) {
      e.preventDefault();
      mudarZoom(-1);
    } else if (imagemAtual && e.key === '0') {
      e.preventDefault();
      definirZoom('ajustar');
    }
  });

  // Swipe horizontal touch (limiar >= 56 px) para trocar itens em galeria
  let swipeInicio = null;
  palco.addEventListener('pointerdown', (e) => {
    if (lista.length < 2 || zoom !== 'ajustar' || (e && e.pointerType && e.pointerType !== 'touch')) return;
    swipeInicio = { x: Number(e.clientX) || 0, y: Number(e.clientY) || 0 };
  });
  palco.addEventListener('pointerup', (e) => {
    if (!swipeInicio || lista.length < 2 || zoom !== 'ajustar') { swipeInicio = null; return; }
    const dx = (Number(e.clientX) || 0) - swipeInicio.x;
    const dy = (Number(e.clientY) || 0) - swipeInicio.y;
    swipeInicio = null;
    if (Math.abs(dx) >= 56 && Math.abs(dx) > Math.abs(dy) * 1.4) {
      ir(dx < 0 ? 1 : -1);
    }
  });
  palco.addEventListener('pointercancel', () => { swipeInicio = null; });

  montar();
  if (typeof palco.focus === 'function') palco.focus();
  return dlg;
}
