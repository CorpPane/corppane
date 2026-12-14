// Visualizador de mídia (lazy/visualizador.js): foto por miniatura, player por faixa, texto aos pedaços.
// Rodar: node --test portal-testes/visualizador.test.mjs
// DOM falso (sem innerHTML nem element.style: qualquer uso quebra o teste).

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { gzipSync } from 'node:zlib';

import { instalarDomFalso } from './dom-falso.mjs';

const RAIZ = new URL('../crates/servico/web/ativos/', import.meta.url);
const js = (rel) => new URL(`js/${rel}`, RAIZ);
const assentar = async (n = 8) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0)); };

let V;
let desinstalar;
before(async () => {
  desinstalar = instalarDomFalso();
  V = await import(js('lazy/visualizador.js'));
});
after(() => desinstalar());
beforeEach(() => { for (const d of document.querySelectorAll('dialog')) d.remove(); });

const tecla = (dlg, key, alvo) => dlg.dispatch('keydown', { key, target: alvo || dlg });
const foto = (n, extra = {}) => ({ nome: `${n}.jpg`, url: `/o/${n}`, urlMini: `/m/${n}`, tamanho: 3 * 1024 * 1024, ...extra });

describe('tipo por lista fechada', () => {
  test('extensão manda; SVG e HTML nunca abrem', () => {
    assert.equal(V.tipoDeMidia('Foto.JPG'), 'imagem');
    assert.equal(V.tipoDeMidia('a/b/aula.mp4'), 'video');
    assert.equal(V.tipoDeMidia('voz.opus'), 'audio');
    assert.equal(V.tipoDeMidia('LEIAME.md'), 'markdown');
    assert.equal(V.tipoDeMidia('saida.log'), 'texto');
    for (const n of ['desenho.svg', 'pagina.html', 'pagina.htm']) assert.equal(V.tipoDeMidia(n, 'image/png'), '', n);
    assert.equal(V.tipoDeMidia('sem-extensao', 'image/svg+xml'), '');
    assert.equal(V.tipoDeMidia('sem-extensao', 'text/html; charset=utf-8'), '');
    assert.equal(V.tipoDeMidia('sem-extensao', 'video/webm'), 'video');
    assert.equal(V.tipoDeMidia('pacote.zip'), '');
    assert.equal(V.tipoDeMidia('.env'), '');
  });

  test('degraus de zoom e tamanho legível', () => {
    assert.equal(V.proximoZoom('ajustar', 1), '150');
    assert.equal(V.proximoZoom('ajustar', -1), '75');
    assert.equal(V.proximoZoom('300', 1), '300');
    assert.equal(V.proximoZoom('50', -1), '50');
    assert.equal(V.tamanhoLegivel(512), '512 B');
    assert.equal(V.tamanhoLegivel(1536), '1,5 KB');
    assert.equal(V.tamanhoLegivel(-1), '');
  });
});

describe('foto', () => {
  test('abre pela miniatura; o original só sai quando a pessoa pede', () => {
    const dlg = V.abrirVisualizador([foto('a')], 0);
    const img = dlg.querySelector('img.vz-img');
    assert.equal(img.getAttribute('src'), '/m/a', 'primeiro pedido é a miniatura');
    const bt = dlg.querySelector('button[data-acao="vz-original"]');
    assert.notEqual(bt.hidden, true);
    bt.dispatch('click');
    assert.equal(img.getAttribute('src'), '/o/a');
    assert.equal(bt.hidden, true);
  });

  test('sem miniatura (erro) cai no original uma vez; original quebrado vira aviso com Baixar', () => {
    let baixou = 0;
    const dlg = V.abrirVisualizador([foto('a', { baixar: () => { baixou += 1; } })], 0);
    const img = dlg.querySelector('img.vz-img');
    img.dispatch('error');
    assert.equal(img.getAttribute('src'), '/o/a');
    img.dispatch('error');
    assert.equal(dlg.querySelector('img.vz-img'), null);
    assert.match(dlg.querySelector('div.vz-aviso').textContent, /Não deu para mostrar/);
    dlg.querySelector('div.vz-aviso').querySelector('button').dispatch('click');
    assert.equal(baixou, 1);
  });

  test('teclado: + − 0 no zoom, setas trocam de item, Esc fecha', () => {
    let fechou = 0;
    const dlg = V.abrirVisualizador([foto('a'), foto('b'), foto('c')], 0, { aoFechar: () => { fechou += 1; } });
    const palco = dlg.querySelector('div.vz-palco');
    assert.equal(palco.getAttribute('data-zoom'), 'ajustar');
    tecla(dlg, '+');
    assert.equal(palco.getAttribute('data-zoom'), '150');
    tecla(dlg, '-');
    assert.equal(palco.getAttribute('data-zoom'), '100');
    tecla(dlg, '0');
    assert.equal(palco.getAttribute('data-zoom'), 'ajustar');
    assert.match(dlg.querySelector('span.vz-contador').textContent, /1 de 3/);
    assert.equal(tecla(dlg, 'ArrowRight').defaultPrevented, true);
    assert.equal(dlg.querySelector('img.vz-img').getAttribute('src'), '/m/b');
    assert.equal(dlg.querySelector('h2').textContent, 'b.jpg');
    tecla(dlg, 'ArrowLeft');
    tecla(dlg, 'ArrowLeft');
    assert.equal(dlg.querySelector('img.vz-img').getAttribute('src'), '/m/c', 'dá a volta');
    tecla(dlg, '+');
    tecla(dlg, 'ArrowRight');
    assert.equal(palco.getAttribute('data-zoom'), 'ajustar', 'zoom volta ao trocar de item');
    tecla(dlg, 'Escape');
    assert.equal(fechou, 1);
    assert.equal(document.querySelectorAll('dialog').length, 0);
  });

  test('item único não mostra Anterior/Próximo; sem baixar não mostra Baixar', () => {
    const dlg = V.abrirVisualizador([foto('a')], 0);
    assert.equal(dlg.querySelector('button[data-acao="vz-anterior"]').hidden, true);
    assert.equal(dlg.querySelector('button[data-acao="vz-proximo"]').hidden, true);
    assert.equal(dlg.querySelector('button[data-acao="vz-baixar"]').hidden, true);
    assert.equal(tecla(dlg, 'ArrowRight').defaultPrevented, true);
    assert.equal(dlg.querySelector('img.vz-img').getAttribute('src'), '/m/a');
  });
});

describe('vídeo e áudio', () => {
  test('player nativo só com metadados; espaço toca e pausa; setas no player são dele', () => {
    const dlg = V.abrirVisualizador([{ nome: 'aula.mp4', url: '/o/aula' }, foto('b')], 0);
    const video = dlg.querySelector('video.vz-video');
    assert.equal(video.getAttribute('src'), '/o/aula');
    assert.equal(video.getAttribute('preload'), 'metadata', 'nunca baixa o arquivo todo ao abrir');
    assert.ok(video.hasAttribute('controls'));
    assert.equal(dlg.querySelector('div.vz-zoom').hidden, true, 'zoom é só da foto');
    let tocando = false;
    video.paused = true;
    video.play = () => { tocando = true; video.paused = false; return Promise.resolve(); };
    video.pause = () => { tocando = false; video.paused = true; };
    video.load = () => {};
    assert.equal(tecla(dlg, ' ').defaultPrevented, true);
    assert.equal(tocando, true);
    tecla(dlg, ' ');
    assert.equal(tocando, false);
    // Foco no player: seta e espaço ficam com o controle nativo.
    assert.equal(tecla(dlg, 'ArrowRight', video).defaultPrevented, false);
    assert.equal(tecla(dlg, ' ', video).defaultPrevented, false);
    assert.ok(dlg.querySelector('video.vz-video'), 'continua no vídeo');
    // Trocar de item para o player e solta a conexão.
    video.play();
    tecla(dlg, 'ArrowRight');
    assert.equal(tocando, false);
    assert.equal(video.hasAttribute('src'), false);
  });

  test('formato que o navegador não toca vira aviso com Baixar', () => {
    const dlg = V.abrirVisualizador([{ nome: 'voz.flac', url: '/o/voz', baixar() {} }], 0);
    const audio = dlg.querySelector('audio.vz-audio');
    assert.equal(audio.getAttribute('preload'), 'metadata');
    audio.dispatch('error');
    assert.match(dlg.querySelector('div.vz-aviso').textContent, /não toca no navegador/);
  });
});

describe('texto e Markdown', () => {
  test('carrega um pedaço por vez, repassa o etag e para no fim', async () => {
    const pedidos = [];
    const pedacos = [
      { conteudo: 'linha 1\n', fim: 8, total: 20, tem_mais: true, etag: '"v1"' },
      { conteudo: 'linha 2\n', fim: 16, total: 20, tem_mais: true, etag: '"v1"' },
      { conteudo: 'fim\n', fim: 20, total: 20, tem_mais: false, etag: '"v1"' },
    ];
    const lerTexto = async (inicio, etag) => { pedidos.push([inicio, etag]); return pedacos[pedidos.length - 1]; };
    const dlg = V.abrirVisualizador([{ nome: 'saida.log', url: '/o/log', lerTexto }], 0);
    await assentar();
    assert.deepEqual(pedidos, [[0, '']], 'abre só com o primeiro pedaço');
    assert.equal(dlg.querySelector('pre.vz-pre').textContent, 'linha 1\n');
    const mais = dlg.querySelector('button[data-acao="vz-mais"]');
    assert.notEqual(mais.hidden, true);
    mais.dispatch('click');
    await assentar();
    mais.dispatch('click');
    await assentar();
    assert.deepEqual(pedidos, [[0, ''], [8, '"v1"'], [16, '"v1"']]);
    assert.equal(dlg.querySelector('pre.vz-pre').textContent, 'linha 1\nlinha 2\nfim\n');
    assert.equal(mais.hidden, true);
    assert.match(dlg.querySelector('div.vz-meta').textContent, /Fim do arquivo/);
  });

  test('Markdown passa pelo renderizador saneado: HTML cru fica como texto', async () => {
    const lerTexto = async () => ({ conteudo: '# Título\n\n<script>alert(1)</script>\n', fim: 40, total: 40, tem_mais: false });
    const dlg = V.abrirVisualizador([{ nome: 'LEIAME.md', url: '/o/md', lerTexto }], 0);
    await assentar(20);
    const doc = dlg.querySelector('article.md-doc');
    assert.ok(doc, 'renderizado como documento');
    assert.equal(dlg.querySelectorAll('script').length, 0);
    assert.ok(doc.textContent.includes('<script>alert(1)</script>'));
  });

  test('erro na leitura vira aviso; resposta atrasada de outro item é descartada', async () => {
    const falha = async () => { throw new Error('arquivo.mudou'); };
    const dlg = V.abrirVisualizador([{ nome: 'a.txt', url: '/o/a', lerTexto: falha }], 0);
    await assentar();
    assert.match(dlg.querySelector('div.vz-aviso').textContent, /Sem prévia/);
    dlg.close();

    let soltar;
    const lenta = () => new Promise((r) => { soltar = r; });
    const d2 = V.abrirVisualizador([{ nome: 'lento.txt', url: '/o/l', lerTexto: lenta }, foto('b')], 0);
    await assentar(2);
    tecla(d2, 'ArrowRight');
    soltar({ conteudo: 'atrasado', fim: 8, total: 8, tem_mais: false });
    await assentar();
    assert.ok(d2.querySelector('img.vz-img'), 'a foto continua na tela');
    assert.equal(d2.querySelector('pre.vz-pre'), null);
  });

  test('tipo fora da lista: sem prévia, só Baixar', () => {
    const dlg = V.abrirVisualizador([{ nome: 'pagina.html', url: '/o/h', baixar() {} }], 0);
    assert.match(dlg.querySelector('div.vz-aviso').textContent, /Sem prévia para este tipo/);
    assert.equal(dlg.querySelectorAll('iframe').length, 0);
  });
});

describe('orçamento e CSP', () => {
  test('módulo lazy pequeno, fora do pacote inicial, sem estilo inline nem HTML cru', () => {
    const fonte = readFileSync(js('lazy/visualizador.js'), 'utf8');
    assert.ok(gzipSync(fonte).length < 12 * 1024, 'visualizador.js abaixo de 12 KiB gzip');
    const codigo = fonte.split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
    assert.doesNotMatch(codigo, /innerHTML|outerHTML|insertAdjacentHTML|\.style\b|createObjectURL|<iframe/);
    for (const inicial of ['main.js', 'conversa.js', 'api.js', 'vistas.js', 'abas.js']) {
      assert.doesNotMatch(readFileSync(js(inicial), 'utf8'), /visualizador\.js/, `${inicial} não puxa o visualizador`);
    }
    const css = readFileSync(new URL('css/lazy/visualizador.css', RAIZ), 'utf8');
    for (const m of css.matchAll(/font-size:\s*(\d+)px/g)) assert.ok(Number(m[1]) >= 13, `fonte mínima 13 px (${m[0]})`);
    assert.doesNotMatch(css, /url\(|@import/);
  });
});
