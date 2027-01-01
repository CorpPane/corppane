// Suíte do leitor de código e realce léxico (lazy/realce-codigo.js + integrações).
// Rodar: node /srv/exemplo/areas/trabalho/scripts/a fila de testes.mjs -- node --test portal-testes/realce-codigo.test.mjs
// DOM falso (zero innerHTML / element.style) + verificação WCAG AA/AAA em todas as 10 paletas.

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { instalarDomFalso } from './dom-falso.mjs';
import { lerCor, contraste, extrairTokens } from './cor.mjs';
import { WEB } from './medir.mjs';
import * as G from '../scripts/gerar-paletas.mjs';

const js = (rel) => new URL(`../crates/servico/web/ativos/js/${rel}`, import.meta.url);

let R;
let desinstalar;
before(async () => {
  desinstalar = instalarDomFalso();
  R = await import(js('lazy/realce-codigo.js'));
});
after(() => desinstalar());

describe('detecção de linguagem (extensão, nome especial e conteúdo)', () => {
  test('reconhece extensões, dotfiles e nomes sem extensão', () => {
    assert.equal(R.detectarLinguagem('index.html').id, 'html');
    assert.equal(R.detectarLinguagem('components/Card.tsx').rotulo, 'TSX');
    assert.equal(R.detectarLinguagem('src/main.rs').rotulo, 'Rust');
    assert.equal(R.detectarLinguagem('Dockerfile').id, 'dockerfile');
    assert.equal(R.detectarLinguagem('Makefile').id, 'makefile');
    assert.equal(R.detectarLinguagem('.gitignore').id, 'ini');
    assert.equal(R.detectarLinguagem('Cargo.lock').id, 'toml');
    assert.equal(R.detectarLinguagem('App.vue').rotulo, 'Vue');
    assert.equal(R.detectarLinguagem('Page.svelte').rotulo, 'Svelte');
    assert.equal(R.detectarLinguagem('Layout.astro').rotulo, 'Astro');
    assert.equal(R.detectarLinguagem('query.sql').id, 'sql');
    assert.equal(R.detectarLinguagem('schema.prisma').rotulo, 'Prisma');
    assert.equal(R.detectarLinguagem('mudanca.diff').id, 'diff');
    assert.equal(R.detectarLinguagem('server.log').id, 'log');
  });

  test('infere linguagem pelo conteúdo quando a dica está vazia ou é genérica', () => {
    assert.equal(R.detectarLinguagem('', '<!DOCTYPE html>\n<html lang="pt-BR"><body><h1>Oi</h1></body></html>').id, 'html');
    assert.equal(R.detectarLinguagem('código', '<svg viewBox="0 0 24 24"><path d="M0 0"/></svg>').id, 'xml');
    assert.equal(R.detectarLinguagem('', '{"nome": "CorpPane", "versao": 2}').id, 'json');
    assert.equal(R.detectarLinguagem('', 'SELECT id, nome FROM usuarios WHERE ativo = 1;').id, 'sql');
    assert.equal(R.detectarLinguagem('', 'pub async fn rodar() -> Result<(), Erro> {\n  Ok(())\n}').id, 'rust');
    assert.equal(R.detectarLinguagem('', '#!/usr/bin/env python3\ndef soma(a, b):\n    return a + b').id, 'python');
    assert.equal(R.detectarLinguagem('', 'diff --git a/a.js b/a.js\n@@ -1,2 +1,2 @@\n-old\n+new').id, 'diff');
    assert.equal(R.detectarLinguagem('', ':root {\n  --cor: #1d71b8;\n}\n.btn { display: flex; }').id, 'css');
    assert.equal(R.detectarLinguagem('', '2026-12-09T17:00:00Z ERROR falha ao conectar timeout=3000').id, 'log');
  });
});

describe('tokenização de tags e linguagens reais', () => {
  test('HTML: identifica DOCTYPE, tags, atributos, valores, comentários multi-linha e <script>/<style> embutidos', () => {
    const html = [
      '<!DOCTYPE html>',
      '<!-- comentário',
      '     em duas linhas -->',
      '<section id="hero" data-acao="abrir" disabled>',
      '  <CardTitle class="tit">Olá &amp; bem-vindo</CardTitle>',
      '  <style>.tit { color: #1d71b8; }</style>',
      '  <script>const n = 42; console.log(n);</script>',
      '</section>',
    ].join('\n');
    const linhas = R.tokenizarLinhas(html, 'html');
    assert.equal(linhas.length, 8);
    // Reconstrução byte-a-byte exata
    assert.equal(linhas.map((l) => l.map((t) => t[1]).join('')).join('\n'), html);

    assert.equal(linhas[0][0][0], 'meta');
    assert.equal(linhas[1][0][0], 'com');
    assert.equal(linhas[2][0][0], 'com');

    // <section id="hero" data-acao="abrir" disabled>
    assert.ok(linhas[3].some(([k, v]) => k === 'tag' && v === 'section'));
    assert.ok(linhas[3].some(([k, v]) => k === 'attr' && v === 'id'));
    assert.ok(linhas[3].some(([k, v]) => k === 'attr' && v === 'data-acao'));
    assert.ok(linhas[3].some(([k, v]) => k === 'attr' && v === 'disabled'));
    assert.ok(linhas[3].some(([k, v]) => k === 'str' && v === '"hero"'));
    assert.ok(linhas[3].some(([k, v]) => k === 'punc' && v === '<'));

    // Componente PascalCase + entidade HTML
    assert.ok(linhas[4].some(([k, v]) => k === 'type' && v === 'CardTitle'));
    assert.ok(linhas[4].some(([k, v]) => k === 'num' && v === '&amp;'));

    // CSS embutido em <style>
    assert.ok(linhas[5].some(([k, v]) => k === 'tag' && v === 'style'));
    assert.ok(linhas[5].some(([k, v]) => k === 'prop' && v === 'color'));
    assert.ok(linhas[5].some(([k, v]) => k === 'num' && v === '#1d71b8'));

    // JS embutido em <script>
    assert.ok(linhas[6].some(([k, v]) => k === 'tag' && v === 'script'));
    assert.ok(linhas[6].some(([k, v]) => k === 'kw' && v === 'const'));
    assert.ok(linhas[6].some(([k, v]) => k === 'num' && v === '42'));
  });

  test('TSX/JSX: diferencia tags JSX/componentes de operador < e realça atributos e expressões {}', () => {
    const tsx = [
      'export function Painel({ ok, n }: Props) {',
      '  const menor = n < 10;',
      '  return (',
      '    <Card className="box" active={ok}>',
      '      <span data-id="1">{`Total: ${n}`}</span>',
      '    </Card>',
      '  );',
      '}',
    ].join('\n');
    const linhas = R.tokenizarLinhas(tsx, 'tsx');
    assert.equal(linhas.map((l) => l.map((t) => t[1]).join('')).join('\n'), tsx);
    assert.ok(linhas[0].some(([k, v]) => k === 'kw' && v === 'export'));
    assert.ok(linhas[0].some(([k, v]) => k === 'fn' && v === 'Painel'));
    assert.ok(linhas[0].some(([k, v]) => k === 'type' && v === 'Props'));
    // n < 10 NÃO pode virar tag
    assert.ok(linhas[1].every(([k]) => k !== 'tag'));
    // <Card className="box" active={ok}>
    assert.ok(linhas[3].some(([k, v]) => k === 'type' && v === 'Card'));
    assert.ok(linhas[3].some(([k, v]) => k === 'attr' && v === 'className'));
    assert.ok(linhas[3].some(([k, v]) => k === 'str' && v === '"box"'));
    assert.ok(linhas[3].some(([k, v]) => k === 'attr' && v === 'active'));
    // <span data-id="1">
    assert.ok(linhas[4].some(([k, v]) => k === 'tag' && v === 'span'));
    assert.ok(linhas[4].some(([k, v]) => k === 'attr' && v === 'data-id'));
  });

  test('Rust, SQL, JSON, YAML, Shell e Diff preservam texto exato e produzem tokens corretos', () => {
    const casos = [
      ['rust', '#[derive(Debug)]\npub fn f<\'a>(s: &\'a str) -> Vec<u8> {\n  println!("{s}");\n  vec![1u8]\n}', ['meta', 'kw', 'attr', 'type', 'fn']],
      ['sql', 'SELECT id, COUNT(*) FROM pedidos WHERE status = \'ok\' AND valor > $1; -- filtro', ['kw', 'fn', 'str', 'var', 'com']],
      ['json', '{\n  "porta": 8443,\n  "ativo": true,\n  "nome": "CorpPane"\n}', ['prop', 'num', 'str', 'punc']],
      ['yaml', '---\nnome: corppane\nporta: 8443\nativo: true # prod', ['meta', 'prop', 'str', 'num', 'com']],
      ['shell', 'export PORT=8080\ncurl --silent "https://exemplo.local/$PORT" # ok', ['kw', 'var', 'attr', 'str', 'com']],
      ['diff', 'diff --git a/x.js b/x.js\n@@ -1,2 +1,2 @@\n-const a = 1;\n+const a = 2;', ['meta', 'attr', 'del', 'add']],
    ];
    for (const [lang, src, esperados] of casos) {
      const linhas = R.tokenizarLinhas(src, lang);
      assert.equal(linhas.map((l) => l.map((t) => t[1]).join('')).join('\n'), src, `roundtrip ${lang}`);
      const tipos = new Set(linhas.flat().map((t) => t[0]));
      for (const esp of esperados) assert.ok(tipos.has(esp), `${lang} deveria emitir token ${esp} (veio: ${[...tipos].join(', ')})`);
    }
  });
});

describe('segurança M-73, busca, DOM seguro e integrações', () => {
  test('M-73: caractere bidi/oculto é revelado como .u-oculto mesmo dentro de tokens coloridos', () => {
    const pre = document.createElement('pre');
    const src = '<div title="ok\u202Eevil">const x = 1;</div>';
    const r = R.realcarEmElemento(pre, src, { dica: 'html' });
    assert.equal(r.ocultos, 1);
    assert.ok(pre.querySelector('.u-oculto'), 'marcador M-73 presente');
    assert.equal(pre.querySelector('.u-oculto').textContent, 'U+202E');
    assert.ok(!pre.textContent.includes('\u202E'), 'caractere bidi não vaza no DOM');
    assert.ok(pre.querySelector('.syn-tag'), 'tags HTML destacadas');
    assert.ok(pre.querySelector('.syn-attr'), 'atributos destacados');
  });

  test('realcarBlocosNaConversa: realça .codigo-bloco (0 B Faixa 1) e .bloco-fer .dif-tabela', async () => {
    const { renderizar } = await import(js('lazy/formatar.js'));
    const { blocoMudanca } = await import(js('lazy/ferramenta.js'));
    const host = document.createElement('div');
    const prosa = document.createElement('div');
    prosa.className = 'prosa';
    renderizar(prosa, 'Veja o HTML:\n\n```html\n<div class="card">\n  <h1>Oi</h1>\n  <p>Teste</p>\n  <span>Fim</span>\n</div>\n```');
    const diff = blocoMudanca({
      caminho: 'src/app.ts',
      trechos: [{
        antigo_inicio: 1, antigo_linhas: 1, novo_inicio: 1, novo_linhas: 1,
        linhas: [
          { op: 'tirada', antiga: 1, nova: null, texto: 'const x: number = 1;' },
          { op: 'posta', antiga: null, nova: 1, texto: 'const x: number = 2;' },
        ],
      }],
    }, { n: 0 });
    host.append(prosa, diff);

    const n = R.realcarBlocosNaConversa(host);
    assert.equal(n, 2, 'realçou 1 bloco de código + 1 tabela de diff');
    const bloco = host.querySelector('.codigo-bloco');
    assert.equal(bloco.getAttribute('data-realcado'), '1');
    assert.equal(bloco.getAttribute('data-lang'), 'html');
    assert.ok(bloco.querySelector('.cod-gutter'), 'gutter criado para >= 4 linhas');
    assert.ok(bloco.querySelector('.syn-tag'), 'tags HTML realçadas no chat');
    assert.ok(bloco.querySelector('button[data-acao="cod-quebra"]'), 'botão Quebrar adicionado');
    assert.ok(bloco.querySelector('.codigo-cab').textContent.includes('HTML'));
    assert.ok(bloco.querySelector('.codigo-cab').textContent.includes('Copiar'));
    assert.ok(diff.querySelector('.syn-kw'), 'diff de ferramenta recebeu realce TypeScript');
  });

  test('Wiki corpoDaPagina renderiza cercas de código realçadas e código inline preservando [[links]]', async () => {
    const { corpoDaPagina } = await import(js('lazy/n3b-arquivos.js'));
    const md = '## Guia\nUse `npm test` e veja [[Arquitetura]].\n```html\n<button class="ok">Ir</button>\n```\n';
    const el = corpoDaPagina(md, (x) => x === 'Arquitetura', () => {});
    assert.ok(el.querySelector('code'), 'código inline renderizado');
    const blocoWiki = el.querySelector('div.cod-bloco');
    assert.ok(blocoWiki && blocoWiki.getAttribute('data-lang') === 'html' && blocoWiki.querySelector('.syn-tag'), 'bloco HTML realçado na Wiki');
    assert.ok(el.querySelector('button.n3b-wiki-link[data-wiki-link="Arquitetura"]'), 'link wiki preservado');
  });

  test('contraste WCAG AA (>= 4,5:1) em todas as 10 paletas e AAA (>= 7,0:1) em Alto contraste', () => {
    const css = readFileSync(join(WEB, 'ativos', 'css', 'lazy', 'codigo.css'), 'utf8');
    const extrair = (sel) => {
      const i = css.indexOf(sel);
      assert.ok(i >= 0, `seletor ${sel} ausente em codigo.css`);
      const a = css.indexOf('{', i);
      const f = css.indexOf('}', a);
      return Object.fromEntries(
        css.slice(a + 1, f).split(';').map((l) => l.trim()).filter((l) => l.startsWith('--syn-'))
          .map((l) => [l.slice(0, l.indexOf(':')), l.slice(l.indexOf(':') + 1).trim()]),
      );
    };
    const claro = extrair(':root {');
    const escuro = extrair(':root[data-tema="escuro"] {');
    const hcClaro = extrair(':root[data-paleta="contraste"] {');
    const hcEscuro = extrair(':root[data-paleta="contraste"][data-tema="escuro"] {');
    assert.equal(Object.keys(claro).length, 11);
    assert.deepEqual(Object.keys(escuro).sort(), Object.keys(claro).sort());
    assert.deepEqual(Object.keys(hcClaro).sort(), Object.keys(claro).sort());
    assert.deepEqual(Object.keys(hcEscuro).sort(), Object.keys(claro).sort());

    const app = extrairTokens(readFileSync(join(WEB, 'ativos', 'app.css'), 'utf8'));
    const bgsClaro = [['oldschool:painel', app.claro.tokens['--painel']], ['oldschool:campo', app.claro.tokens['--campo']]];
    const bgsEscuro = [['oldschool:painel', app.escuro.tokens['--painel']], ['oldschool:campo', app.escuro.tokens['--campo']]];
    for (const p of G.PALETAS) {
      const t = G.tokensDe(p);
      if (!p.soEscura) bgsClaro.push([`${p.id}:painel`, t.claro['--painel']], [`${p.id}:campo`, t.claro['--campo']]);
      bgsEscuro.push([`${p.id}:painel`, t.escuro['--painel']], [`${p.id}:campo`, t.escuro['--campo']]);
    }
    for (const [tk, cor] of Object.entries(claro)) {
      for (const [nome, bg] of bgsClaro) {
        const r = contraste(lerCor(cor), lerCor(bg));
        assert.ok(r >= 4.5, `${tk} (${cor}) sobre ${nome} (${bg}): ${r.toFixed(2)} < 4.5`);
      }
    }
    for (const [tk, cor] of Object.entries(escuro)) {
      for (const [nome, bg] of bgsEscuro) {
        const r = contraste(lerCor(cor), lerCor(bg));
        assert.ok(r >= 4.5, `${tk} (${cor}) sobre ${nome} (${bg}): ${r.toFixed(2)} < 4.5`);
      }
    }
    const hc = G.tokensDe(G.PALETAS.find((p) => p.id === 'contraste'));
    for (const [tk, cor] of Object.entries(hcClaro)) {
      for (const s of ['--painel', '--campo']) {
        const r = contraste(lerCor(cor), lerCor(hc.claro[s]));
        assert.ok(r >= 7.0, `contraste claro ${tk} sobre ${s}: ${r.toFixed(2)} < 7.0`);
      }
    }
    for (const [tk, cor] of Object.entries(hcEscuro)) {
      for (const s of ['--painel', '--campo']) {
        const r = contraste(lerCor(cor), lerCor(hc.escuro[s]));
        assert.ok(r >= 7.0, `contraste escuro ${tk} sobre ${s}: ${r.toFixed(2)} < 7.0`);
      }
    }
  });

  test('montarDiffUnificado ignora quebra final extra, classifica metadados e conta +/−', () => {
    const { el, adicionadas, removidas } = R.montarDiffUnificado([
      'diff --git a/src/app.js b/src/app.js',
      'rename from src/velho.js',
      'rename to src/app.js',
      '@@ -1,2 +1,3 @@',
      ' const a = 1;',
      '-const b = 2;',
      '+const b = 3;',
      '+export const c = 4;',
      '\\ No newline at end of file',
      '',
    ].join('\n'), { caminho: 'src/app.js' });
    assert.equal(adicionadas, 2);
    assert.equal(removidas, 1);
    const trechos = el.querySelectorAll('.dif-trecho').map((x) => x.textContent);
    assert.ok(trechos.some((t) => t.startsWith('rename from ')));
    assert.ok(trechos.some((t) => t.includes('No newline')));
    assert.equal(el.querySelectorAll('.dif-l.posta').length, 2);
    assert.equal(el.querySelectorAll('.dif-l.tirada').length, 1);
    assert.equal(el.querySelectorAll('.dif-l.contexto').length, 1);
  });

  test('VisualizadorArquivo Versões usa GET /versoes/{sha}/diff, exibe detalhe acima da lista, trata estados e evita corrida', async () => {
    const { estado } = await import('../crates/servico/web/ativos/js/estado.js');
    const { VisualizadorArquivo } = await import('../crates/servico/web/ativos/js/lazy/arquivos-vis.js');
    const euAnt = estado.eu;
    const areaAnt = estado.areaAtiva;
    const fetchAnt = globalThis.fetch;

    const chamadas = [];
    const commits20 = Array.from({ length: 20 }, (_, i) => {
      const hex = (0x1000000 + i).toString(16).padStart(7, '0');
      const sha = `${hex}${'a'.repeat(33)}`;
      return { sha, sha_curto: hex, autor: 'Ana', data: '2026-12-09T12:00:00Z', mensagem: `Commit #${i + 1}` };
    });

    let resolverLento = null;
    const respostaJson = (obj, status = 200) => ({
      ok: status >= 200 && status < 300,
      status,
      headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
      json: async () => obj,
    });

    estado.eu = { pessoa: 'ana', papel: 'administrador', papel_area: 'administrador' };
    estado.areaAtiva = 'trabalho';

    globalThis.fetch = async (url) => {
      const u = String(url);
      chamadas.push(u);
      if (u.includes('/arquivos/texto?')) {
        return respostaJson({ ok: true, conteudo: 'const x = 1;\n', etag: 'e1', tamanho: 13 });
      }
      if (u.includes(`/arquivos/versoes/${commits20[0].sha}/diff`)) {
        return respostaJson({
          ok: true,
          sha: commits20[0].sha,
          caminho: 'src/app.js',
          estado: 'alterado',
          diff: '@@ -1,1 +1,1 @@\n-const x = 1;\n+const x = 2;\n',
          truncado: true,
          sinais_texto: [],
        });
      }
      if (u.includes(`/arquivos/versoes/${commits20[1].sha}/diff`)) {
        return respostaJson({ ok: true, sha: commits20[1].sha, caminho: 'src/app.js', estado: 'binario', diff: '', truncado: false, sinais_texto: [] });
      }
      if (u.includes(`/arquivos/versoes/${commits20[2].sha}/diff`)) {
        return respostaJson({ ok: false, erro: { codigo: 'versoes.sem_alteracao', mensagem: 'Esta versão não altera o arquivo pedido.' } }, 404);
      }
      if (u.includes(`/arquivos/versoes/${commits20[3].sha}/diff`)) {
        // Simula servidor sem C5-20.6 -> deve cair no fallback ?sha=
        return respostaJson({ ok: false, erro: { codigo: 'servidor.nao_ligado', mensagem: 'Não ligado.' } }, 501);
      }
      if (u.includes(`/arquivos/versoes/${commits20[4].sha}/diff`)) {
        // Resposta lenta para testar proteção contra corrida
        return await new Promise((resolve) => { resolverLento = () => resolve(respostaJson({ ok: true, sha: commits20[4].sha, estado: 'alterado', diff: '@@ -1 +1 @@\n+lento\n' })); });
      }
      if (u.includes(`/arquivos/versoes/${commits20[5].sha}/diff`)) {
        return respostaJson({ ok: true, sha: commits20[5].sha, estado: 'criado', diff: '@@ -0,0 +1 @@\n+rapido\n' });
      }
      if (u.includes('/arquivos/versoes?') && u.includes(`sha=${commits20[3].sha}`)) {
        return respostaJson({ ok: true, disponivel: true, versoes: commits20, diff: '@@ -1 +1 @@\n-velho\n+fallback\n' });
      }
      if (u.includes('/arquivos/versoes?')) {
        return respostaJson({ ok: true, disponivel: true, versoes: commits20 });
      }
      return respostaJson({ ok: true });
    };

    const raiz = document.createElement('div');
    document.body.append(raiz);
    const vis = new VisualizadorArquivo(raiz, { area: 'trabalho', caminho: 'src/app.js', abrirVersoes: true });
    try {
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(vis.versoesEstado, 'ok');
      assert.equal(vis.versoesLista.length, 20);

      // 1) Clique no commit #1 usa /versoes/{sha}/diff e coloca .arq-ver-detalhe ANTES de ul.arq-versoes-lista
      await vis.carregarDiffVersao(commits20[0].sha);
      assert.ok(chamadas.some((u) => u.includes(`/arquivos/versoes/${commits20[0].sha}/diff?caminho=src%2Fapp.js`)));
      const aside = raiz.querySelector('.arq-versoes');
      const filhos = aside.children;
      const idxDet = filhos.findIndex((c) => c.classList.contains('arq-ver-detalhe'));
      const idxLista = filhos.findIndex((c) => c.classList.contains('arq-versoes-lista'));
      assert.ok(idxDet > 0 && idxLista > idxDet, `detalhe (${idxDet}) deve aparecer antes da lista (${idxLista})`);
      assert.ok(aside.textContent.includes('truncado'));
      assert.ok(aside.querySelector('.dif-tabela')?.querySelector('.syn-kw'));
      assert.ok(raiz.querySelector('.arq-corpo').classList.contains('com-diff'));

      // 2) Expandir leva o detalhe para .arq-principal e Voltar restaura
      vis.versaoDiffExpandido = true;
      vis.render();
      assert.ok(raiz.querySelector('.arq-principal')?.querySelector('.arq-ver-detalhe.expandido'));
      assert.equal(raiz.querySelector('.arq-versoes')?.querySelector('.arq-ver-detalhe'), null);
      vis.versaoDiffExpandido = false;
      vis.render();
      assert.ok(raiz.querySelector('.arq-versoes')?.querySelector('.arq-ver-detalhe'));

      // 3) Binário e sem_alteracao mostram aviso explícito (nunca vazio)
      await vis.carregarDiffVersao(commits20[1].sha);
      assert.ok(raiz.querySelector('.arq-ver-detalhe').textContent.includes('binário'));
      await vis.carregarDiffVersao(commits20[2].sha);
      assert.ok(raiz.querySelector('.arq-ver-detalhe').textContent.includes('não altera o arquivo'));

      // 4) Fallback 501 para /versoes?limite=20&sha=
      await vis.carregarDiffVersao(commits20[3].sha);
      assert.ok(raiz.querySelector('.arq-ver-detalhe').textContent.includes('fallback'));

      // 5) Corrida: commit lento #5 não sobrescreve commit rápido #6
      const pLento = vis.carregarDiffVersao(commits20[4].sha);
      await vis.carregarDiffVersao(commits20[5].sha);
      if (resolverLento) resolverLento();
      await pLento;
      assert.equal(vis.versaoSel, commits20[5].sha);
      assert.ok(raiz.querySelector('.arq-ver-detalhe').textContent.includes('rapido'));
      assert.ok(!raiz.querySelector('.arq-ver-detalhe').textContent.includes('lento'));
    } finally {
      vis.destruir();
      raiz.remove();
      globalThis.fetch = fetchAnt;
      estado.eu = euAnt;
      estado.areaAtiva = areaAnt;
    }
  });

  test('normalizarProveniencia extrai trailers git, entrega e proveniência estruturada sem inventar dados', async () => {
    const { normalizarProveniencia } = await import('../crates/servico/web/ativos/js/lazy/arquivos-vis.js');

    const pEstrut = normalizarProveniencia({
      mensagem: 'Merge branch feat/x (entrega #1646)',
      proveniencia: {
        origem: 'turno',
        agente: 'claude',
        modelo: 'claude-opus-4-6',
        funcionario: '@front-ui',
        sessao_id: 's-login',
        conversa_id: 3437,
        conversa_titulo: 'Leitores de código',
        conversa_estado: 'ativa',
        contexto: 'Ajustar destaque de tags HTML',
      },
    });
    assert.equal(pEstrut.conhecida, true);
    assert.equal(pEstrut.rotuloAgente, 'Claude');
    assert.equal(pEstrut.modelo, 'claude-opus-4-6');
    assert.equal(pEstrut.funcionario, 'front-ui');
    assert.equal(pEstrut.chatId, 's-login');
    assert.equal(pEstrut.entregaId, '1646');
    assert.equal(pEstrut.chatEncerrado, false);

    const pTrailer = normalizarProveniencia({
      mensagem: 'fix: ajusta busca (#4195)',
      corpo: 'Detalhe\n\nNucleo-Origem: turno\nNucleo-Sessao: ses-99\nCo-Authored-By: Claude <noreply@anthropic.com> (claude-sonnet-4-5)\n',
    });
    assert.equal(pTrailer.conhecida, true);
    assert.equal(pTrailer.origem, 'turno');
    assert.equal(pTrailer.sessaoId, 'ses-99');
    assert.equal(pTrailer.rotuloAgente, 'Claude');
    assert.equal(pTrailer.modelo, 'claude-sonnet-4-5');
    assert.equal(pTrailer.itemId, '4195');

    const pVazio = normalizarProveniencia({ mensagem: 'Trabalho do agente', autor: 'Leonardo' });
    assert.equal(pVazio.conhecida, false);
    assert.equal(pVazio.chatId, '');
    assert.equal(pVazio.rotuloAgente, '');
  });

  test('pedidoCorrigirCommit sanitiza M-73 e pedirNaSessao abre chat ativo ou cai na Caixa se encerrado', async () => {
    const { estado, ouvir } = await import('../crates/servico/web/ativos/js/estado.js');
    const { contarOcultos } = await import('../crates/servico/web/ativos/js/revelar.js');
    const { pedirNaSessao, pedidoCorrigirCommit, pedidoCorrigirVersaoDrive } = await import('../crates/servico/web/ativos/js/lazy/pedir-ia.js');

    const euAnt = estado.eu;
    const areaAnt = estado.areaAtiva;
    estado.eu = { pessoa: 'ana', papel: 'administrador', papel_area: 'administrador' };
    estado.areaAtiva = 'trabalho';

    const prompt = pedidoCorrigirCommit({
      caminho: 'src/app\u202E.js',
      sha: 'f001ba234567890',
      mensagem: 'Ajusta\u200B exportação',
      proveniencia: { agente: 'Claude', modelo: 'claude-opus-4-6', funcionario: 'front-ui', conversa_id: 3437, contexto: 'Pedido\u202E original' },
      diff: '@@ -1 +1 @@\n-const a = 1;\n+const a = 2;\n',
    });
    assert.equal(contarOcultos(prompt), 0);
    assert.ok(prompt.includes('[U+202E]'));
    assert.ok(prompt.includes('f001ba2'));
    assert.ok(prompt.includes('@front-ui'));
    assert.ok(prompt.includes('+const a = 2;'));

    const promptDrive = pedidoCorrigirVersaoDrive({
      nome: 'spec.md',
      versao: '3',
      funcionario: 'front-ui',
      conversaId: '31',
      nota: 'ajuste\u200B',
    });
    assert.equal(contarOcultos(promptDrive), 0);
    assert.ok(promptDrive.includes('v3'));
    assert.ok(promptDrive.includes('@front-ui'));

    // Sessão ativa no DOM: preenche #conversa .comp-texto preservando rascunho anterior
    const convEl = document.createElement('section');
    convEl.id = 'conversa';
    const ta = document.createElement('textarea');
    ta.className = 'comp-texto';
    ta.value = 'Nota prévia';
    convEl.append(ta);
    document.body.append(convEl);

    const caixaEl = document.createElement('section');
    caixaEl.id = 'vista-caixa';
    const taCaixa = document.createElement('textarea');
    taCaixa.id = 'compor-texto';
    taCaixa.className = 'compor-texto';
    taCaixa.value = '';
    caixaEl.append(taCaixa);
    document.body.append(caixaEl);

    const abertos = [];
    const navs = [];
    const d1 = ouvir('abrir-sessao', (e) => abertos.push(e));
    const d2 = ouvir('navegar', (e) => navs.push(e));
    try {
      assert.equal(pedirNaSessao('s-login', prompt), true);
      assert.equal(abertos.length, 1);
      assert.equal(abertos[0].sessao, 's-login');
      assert.ok(ta.value.startsWith('Nota prévia\n\n'));
      assert.ok(ta.value.includes('f001ba2'));
      assert.equal(navs.length, 0);

      // Sessão em modo leitura cai na Caixa automaticamente
      const leitura = document.createElement('div');
      leitura.className = 'leitura';
      leitura.hidden = false;
      convEl.append(leitura);
      assert.equal(pedirNaSessao('s-antiga', prompt), true);
      assert.equal(navs.length, 1);
      assert.equal(navs[0].vista, 'caixa');
      assert.ok(taCaixa.value.includes('f001ba2'));
    } finally {
      d1();
      d2();
      convEl.remove();
      caixaEl.remove();
      estado.eu = euAnt;
      estado.areaAtiva = areaAnt;
    }
  });

  test('renderizarMarkdown une quebras suaves em parágrafos, limpa backticks do TOC e classifica tabelas', async () => {
    const { renderizarMarkdown } = await import('../crates/servico/web/ativos/js/lazy/markdown-doc.js');
    const md = [
      '# Relatório `alpha`',
      '',
      '| Item | Valor |',
      '|---|---|',
      '| Resultado | **OK** |',
      '',
      'Linha um que continua',
      'na linha dois suavemente.',
      '',
      'Linha com quebra dura  ',
      'segunda linha explícita.',
      '',
      '## Achados',
      '',
      '| ID | Sev. | Cat | Título | Onde | Status |',
      '|---|---|---|---|---|---|',
      '| ALT-001 | media | Auth | Falha com `token` | `/api/x` | aberto |',
      '',
      '### ALT-006 — OPTIONS no `/api/painel/*` responde 401',
    ].join('\n');

    const r = renderizarMarkdown(md, { area: 'trabalho', caminho: 'docs/auditoria.md' });
    assert.equal(r.titulos.length, 3);
    assert.equal(r.titulos[0].texto, 'Relatório alpha');
    assert.equal(r.titulos[2].texto, 'ALT-006 — OPTIONS no /api/painel/* responde 401');
    assert.ok(!r.titulos[2].texto.includes('`'), 'TOC não deve exibir crases literais');

    const ps = r.el.querySelectorAll('p');
    assert.equal(ps.length, 2);
    assert.equal(ps[0].querySelectorAll('br').length, 0, 'quebra suave vira espaço, não <br>');
    assert.ok(ps[0].textContent.includes('continua na linha dois suavemente.'));
    assert.equal(ps[1].querySelectorAll('br').length, 1, 'dois espaços no fim da linha geram <br>');

    const tabs = r.el.querySelectorAll('table.md-tabela');
    assert.equal(tabs.length, 2);
    assert.equal(tabs[0].getAttribute('data-cols-faixa'), 'par');
    assert.equal(tabs[1].getAttribute('data-cols-faixa'), 'ampla');
    const tds = tabs[1].querySelector('tbody').querySelectorAll('td');
    assert.equal(tds[0].getAttribute('data-curta'), '1');
    assert.equal(tds[1].getAttribute('data-curta'), '1');
    assert.equal(tds[5].getAttribute('data-curta'), '1');
    assert.equal(tds[3].getAttribute('data-curta'), null);
  });
});
describe('regressão visual do gutter e blocos <pre><code> em .prosa', () => {
  test('codigo.css preserva quebras de linha no .cod-gutter e app.css não vaza pílula inline para pre code', () => {
    const codCss = readFileSync(new URL('../crates/servico/web/ativos/css/lazy/codigo.css', import.meta.url), 'utf8');
    const appCss = readFileSync(new URL('../crates/servico/web/ativos/app.css', import.meta.url), 'utf8');
        const mGutter = codCss.match(/\.cod-gutter\s*\{[^}]*\}/);
    assert.ok(mGutter, '.cod-gutter deve existir em codigo.css');
    assert.match(mGutter[0], /white-space:\s*pre;/, '.cod-gutter precisa de white-space: pre para empilhar os números verticalmente');
    assert.match(codCss, /\.codigo-bloco pre code[\s\S]*?background:\s*transparent;/, 'codigo.css deve zerar fundo inline em pre code');
    assert.ok(!/\.prosa code\s*\{/.test(appCss), 'app.css não deve aplicar estilo inline em .prosa code (deve usar .prosa :not(pre) > code)');
    assert.match(appCss, /\.prosa :not\(pre\) > code\s*\{/, 'app.css deve limitar pílula inline a :not(pre) > code');
    assert.match(codCss, /:root\[data-texto-chat\] \.codigo-bloco \.cod-gutter/, 'codigo.css deve alinhar font-size do gutter com .codigo-bloco pre');
  });
});
