// Cartão visual minimalista de Browser ao vivo na linha do tempo da conversa.
// Carregado sob demanda por n3a-conversa.js / conversa-simples.js (0 B na Faixa 1).
// 100% CSP C-8 / Trusted Types: sem estilo inline e sem HTML injetado.

import { h, botao, icone, limpar } from '../dom.js';
import { estado, emitir } from '../estado.js';
import { revelarEm } from '../revelar.js';
import { txt } from '../util.js';

const RE_FER_NAVEGADOR = /^(mcp__)?(obscura|browser|navegador|playwright|puppeteer|chrome_devtools|chrome)[_.:/-]|\b(browser_[a-z0-9_]+|navegador_[a-z0-9_]+|mcp__obscura__\w+|mcp__playwright__\w+|obscura)\b/i;
const RE_URL_HTTP = /https?:\/\/[^\s"'<>)\]]+/i;
const RE_DATA_IMG = /^data:image\/(png|jpeg|jpg|webp|gif);base64,[A-Za-z0-9+/=]+$/i;
const RE_BASE64 = /^[A-Za-z0-9+/=\r\n]+$/;

/** Carrega o CSS estático lazy do cartão de Browser (style-src 'self', zero inline). */
export function garantirCssBrowserCartao() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-lazy-browser-cartao')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = h('link', {
    id: 'css-lazy-browser-cartao',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/browser-cartao.css', import.meta.url).href,
  });
  document.head.append(link);
}

/** Valida fonte segura de imagem (data:image/* base64 não-SVG, http(s): ou /api/). */
export function validarSrcImagemBrowser(valor, mime = 'image/png') {
  if (!valor) return null;
  if (typeof valor === 'object') {
    const b64 = typeof valor.dados_b64 === 'string'
      ? valor.dados_b64
      : typeof valor.data === 'string'
        ? valor.data
        : '';
    const m = String(valor.mime || valor.mimeType || mime || 'image/png').toLowerCase();
    if (b64 && /^image\/(png|jpeg|jpg|webp|gif)$/.test(m) && RE_BASE64.test(b64.trim())) {
      return `data:${m};base64,${b64.replace(/\s+/g, '')}`;
    }
    return validarSrcImagemBrowser(valor.url || valor.src || valor.href || '');
  }
  const s = String(valor).trim();
  if (!s) return null;
  if (RE_DATA_IMG.test(s)) return s;
  if (/^\/api\/[^\s"'<>]+$/.test(s)) return s;
  if (/^https?:\/\/[^\s"'<>]+$/i.test(s)) return s;
  return null;
}

/** Detecta se uma chamada de ferramenta representa ação de Browser / Chrome / Obscura. */
export function ehFerramentaNavegador(d) {
  if (!d || typeof d !== 'object') return false;
  if (d.navegador === true || d.tipo === 'navegador') return true;
  if (d.tipo === 'editar') return false;
  const blocos = Array.isArray(d.conteudo) ? d.conteudo : [];
  if (blocos.some((b) => b && b.tipo === 'mudanca')) return false;
  const ident = [d.ferramenta, d.nome, d.titulo, d.acao]
    .filter((v) => typeof v === 'string' && v.trim())
    .join(' ');
  if (RE_FER_NAVEGADOR.test(ident)) return true;
  if (d.tipo === 'outro' && /\b(browser|navegador|chrome|obscura)\b/i.test(ident)) return true;
  if (typeof d.url === 'string' && /^https?:\/\//i.test(d.url.trim())) return true;
  if (d.captura || d.screenshot || d.frame) return true;
  return false;
}

function extrairUrl(d, blocos) {
  if (typeof d.url === 'string' && /^https?:\/\//i.test(d.url.trim())) return d.url.trim();
  if (typeof d.href === 'string' && /^https?:\/\//i.test(d.href.trim())) return d.href.trim();
  const mTit = typeof d.titulo === 'string' ? RE_URL_HTTP.exec(d.titulo) : null;
  if (mTit) return mTit[0];
  for (const b of blocos) {
    if (b && b.tipo === 'texto' && typeof b.texto === 'string') {
      const m = RE_URL_HTTP.exec(b.texto);
      if (m) return m[0];
    }
  }
  return '';
}

function extrairImagem(d, blocos) {
  for (const cand of [d.frame, d.captura, d.screenshot, d.imagem]) {
    const src = validarSrcImagemBrowser(cand);
    if (src) return src;
  }
  for (const b of blocos) {
    if (!b || typeof b !== 'object') continue;
    if (b.tipo === 'imagem' || b.tipo === 'frame' || b.tipo === 'captura') {
      const src = validarSrcImagemBrowser(b, b.mime || b.mimeType);
      if (src) return src;
    }
  }
  return null;
}

function limparNomeFerramenta(titulo) {
  return txt(titulo)
    .replace(/^(mcp__)?(obscura|playwright|browser|navegador)__/i, '')
    .replace(/_/g, ' ')
    .trim();
}

/** Extrai título/subtítulo, URL e última captura de uma ferramenta de navegador. */
export function extrairDadosBrowser(d) {
  const dados = d && typeof d === 'object' ? d : {};
  const blocos = Array.isArray(dados.conteudo) ? dados.conteudo : [];
  const url = extrairUrl(dados, blocos);
  const imagem = extrairImagem(dados, blocos);
  const acao = txt(dados.acao).trim() || limparNomeFerramenta(dados.titulo);
  const estadoFer = txt(dados.estado, 'pendente');
  let subtitulo = url || acao;
  if (acao && url && !acao.includes(url)) subtitulo = `${acao} · ${url}`;
  if (!subtitulo) {
    subtitulo = estadoFer === 'rodando' ? 'Navegando…' : estadoFer === 'falhou' ? 'Falha na navegação' : 'Sessão do navegador';
  }
  const erroTexto = estadoFer === 'falhou'
    ? (blocos.find((b) => b && b.tipo === 'texto' && b.texto)?.texto || txt(dados.erro) || 'Não foi possível concluir a ação no navegador.')
    : '';
  return { url, imagem, acao, subtitulo, estado: estadoFer, erroTexto };
}

function montarConteudoBrowser(el, item, ctx) {
  const d = (item && item.dados) || {};
  const env = (item && item.env) || {};
  const info = extrairDadosBrowser(d);
  const area = (ctx && ctx.area) || estado.areaAtiva || 'trabalho';
  const sessao = (ctx && ctx.sessao) || '';

  const subEl = h('div.browser-cartao-sub');
  revelarEm(subEl, info.subtitulo);

  const cab = h('div.browser-cartao-cab',
    h('span.browser-cartao-selo', { 'aria-hidden': 'true' }, icone('globo')),
    h('div.browser-cartao-titulos',
      h('div.browser-cartao-topo',
        h('span.browser-cartao-titulo', 'Browser'),
        info.estado === 'falhou' ? h('span.selo.erro', 'Falhou') : null,
      ),
      subEl,
    ),
  );

  const previa = info.imagem
    ? h('div.browser-cartao-previa',
      h('img.browser-cartao-img', {
        src: info.imagem,
        alt: info.url ? `Prévia de ${info.url}` : 'Prévia do navegador',
        loading: 'lazy',
      }))
    : null;

  let erroEl = null;
  if (info.erroTexto) {
    erroEl = h('div.browser-cartao-erro');
    revelarEm(erroEl, info.erroTexto);
  }

  let alertaEl = null;
  if (Array.isArray(env.sinais_texto) && env.sinais_texto.length) {
    alertaEl = h('div.perm-nota.alerta', 'Sinal de texto detectado na saída do navegador.');
  }

  const btAbrir = botao('Abrir navegador', {
    classe: 'browser-cartao-bt',
    'data-acao': 'abrir-navegador',
  }, () => {
    emitir('abrir-navegador', { sessao, area, url: info.url, chamada: d.chamada || '' });
    emitir('navegar', { vista: 'navegador', area });
  });

  el.setAttribute('data-chamada', txt(d.chamada));
  el.setAttribute('data-browser-estado', info.estado);
  limpar(el, cab, previa, erroEl, alertaEl, btAbrir);
}

/** Cria ou atualiza no lugar o cartão visual de Browser ao vivo. */
export function renderCartaoBrowser(el, item, ctx = {}) {
  garantirCssBrowserCartao();
  const alvo = el && el.classList && el.classList.contains('browser-cartao')
    ? el
    : h('article.cartao.browser-cartao', { 'data-browser-cartao': '1' });
  montarConteudoBrowser(alvo, item, ctx);
  return alvo;
}
