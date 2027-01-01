// #105381 · Tabela GFM na resposta do chat (n3a-tabela-chat.js) e cópia que cola certo:
// o <p> que o formatar.js monta com as linhas `| a | b |` vira <table> com barra "tabela · Copiar";
// a cópia leva texto em colunas por tabulação e HTML limpo com a <table>.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { instalarDomFalso } from './dom-falso.mjs';

const js = (rel) => new URL(`../crates/servico/web/ativos/js/${rel}`, import.meta.url);

let desinstalar;
let F;
let T;

before(async () => {
  desinstalar = instalarDomFalso();
  F = await import(js('lazy/formatar.js'));
  T = await import(js('lazy/n3a-tabela-chat.js'));
});

after(() => {
  if (typeof desinstalar === 'function') desinstalar();
});

function prosaDe(texto) {
  const el = document.createElement('div');
  el.className = 'prosa';
  F.renderizar(el, texto);
  return el;
}
const blocos = (el) => el.children.map((c) => (c.classList.contains('md-tabela-chat') ? 'TABELA' : c.tagName));
const grade = (caixa) => caixa.querySelectorAll('tr').map((tr) => tr.children.map((c) => c.textContent));
const tabelaDe = (caixa) => caixa.querySelector('table');
// o DOM falso só entende seletor simples: o descendente vai em duas buscas
const dentro = (el, ...sels) => sels.reduce((x, sel) => (x ? x.querySelector(sel) : null), el);

describe('#105381 · tabela GFM na prosa do chat', () => {
  test('tabela depois de linha em branco: cabeçalho, linhas, alinhamento e barra', () => {
    const prosa = prosaDe('Segue:\n\n| Loja | Preço | Situação |\n|:---|---:|:---:|\n| Amazon | R$ 1.299,90 | **ok** |\n| KaBuM | R$ 1.349,00 | `fora` |');
    assert.equal(T.tabelasNaProsa(prosa), 1);
    assert.deepEqual(blocos(prosa), ['P', 'TABELA']);
    const caixa = prosa.children[1];
    assert.deepEqual(grade(caixa), [['Loja', 'Preço', 'Situação'], ['Amazon', 'R$ 1.299,90', 'ok'], ['KaBuM', 'R$ 1.349,00', 'fora']]);
    const ths = caixa.querySelectorAll('th');
    assert.deepEqual(ths.map((x) => x.getAttribute('data-alin')), [null, 'dir', 'centro']);
    assert.ok(dentro(caixa, 'tbody', 'strong') && dentro(caixa, 'tbody', 'code'), 'negrito e código do formatar.js vão para a célula');
    assert.equal(dentro(caixa, '.md-tabela-cab', 'span').textContent, 'tabela · 2 linhas');
    assert.equal(caixa.querySelector('button[data-acao="tabela-copiar"]').textContent, 'Copiar');
    assert.ok(tabelaDe(caixa).classList.contains('md-tabela'));
  });

  test('tabela colada no texto (sem linha em branco) separa o parágrafo de antes e o de depois', () => {
    const prosa = prosaDe('Antes:\n| a | b |\n|---|---|\n| 1 | 2 |\nDepois do fim.');
    assert.equal(T.tabelasNaProsa(prosa), 1);
    assert.deepEqual(blocos(prosa), ['P', 'TABELA', 'P']);
    assert.equal(prosa.children[0].textContent, 'Antes:');
    assert.equal(prosa.children[2].textContent, 'Depois do fim.');
    assert.equal(tabelaDe(prosa.children[1]).querySelector('th').getAttribute('data-alin'), null);
  });

  test('duas tabelas no mesmo parágrafo e tabela sem linha de dados', () => {
    const prosa = prosaDe('| x |\n| --- |\n| 1 |\nmeio\n| y | z |\n|-|-|');
    assert.equal(T.tabelasNaProsa(prosa), 2);
    assert.deepEqual(blocos(prosa), ['TABELA', 'P', 'TABELA']);
    assert.deepEqual(grade(prosa.children[0]), [['x'], ['1']]);
    assert.deepEqual(grade(prosa.children[2]), [['y', 'z']]);
    assert.equal(dentro(prosa.children[2], '.md-tabela-cab', 'span').textContent, 'tabela');
  });

  test('barra escapada, barra dentro de código, célula faltando e célula sobrando', () => {
    const prosa = prosaDe('| a | b |\n|---|---|\n| ok \\| revisar | `x\\|y` |\n| só uma |\n| 1 | 2 | 3 |');
    assert.equal(T.tabelasNaProsa(prosa), 1);
    assert.deepEqual(grade(prosa.children[0]), [['a', 'b'], ['ok | revisar', 'x|y'], ['só uma', ''], ['1', '2']]);
    assert.equal(dentro(prosa.children[0], 'tbody', 'code').textContent, 'x|y');
  });

  test('não é tabela: separador sem barra, contagem diferente ou sem separador', () => {
    for (const texto of [
      'Resultado | ok\n---',
      'a | b\n|---|---|---|\n| 1 | 2 | 3 |',
      'x | y\nz | w',
      '`a|b`\n---',
      '| a | b |\n| -- | x |',
    ]) {
      const prosa = prosaDe(texto);
      const antes = prosa.textContent;
      assert.equal(T.tabelasNaProsa(prosa), 0, JSON.stringify(texto));
      assert.equal(prosa.textContent, antes, 'texto intacto');
      assert.equal(prosa.querySelector('table'), null);
    }
  });

  test('idempotente e no ao vivo: o cabeçalho sozinho fica texto; com o separador vira tabela', () => {
    const prosa = document.createElement('div');
    prosa.className = 'prosa';
    F.renderizar(prosa, 'Tabela:\n\n| a | b |');
    assert.equal(T.tabelasNaProsa(prosa), 0);
    assert.equal(T.tabelasNaProsa(prosa), 0, 'o <p> lido não é relido');
    F.renderizar(prosa, 'Tabela:\n\n| a | b |\n|---|---|\n| 1 | 2 |');
    assert.equal(T.tabelasNaProsa(prosa), 1);
    const caixa = prosa.children[1];
    assert.equal(T.tabelasNaProsa(prosa), 0, 'segunda passada não mexe');
    assert.equal(prosa.children[1], caixa);
  });

  test('só mexe em <p> direto da .prosa, nunca em bloco de código', () => {
    const prosa = prosaDe('```\n| a | b |\n|---|---|\n```');
    assert.equal(T.tabelasNaProsa(prosa), 0);
    assert.equal(prosa.querySelector('table'), null);
    const raiz = document.createElement('div');
    const fora = document.createElement('div');
    F.renderizar(fora, '| a | b |\n|---|---|');
    raiz.append(fora);
    assert.equal(T.tabelasNaProsa(raiz), 0, 'fora de .prosa fica como está');
    const dentro = prosaDe('| a | b |\n|---|---|');
    raiz.append(dentro);
    assert.equal(T.tabelasNaProsa(raiz), 1, 'acha a .prosa dentro da raiz');
  });
});

describe('#105381 · cópia: texto por tabulação e HTML limpo', () => {
  test('textoPlano: parágrafo com linha em branco, tabela por tabulação, caminho inteiro e sem botão', () => {
    const prosa = prosaDe('Antes\n\n| a | b |\n|---|---|\n| 1 | `x/y.js` |\n\nDepois\nlinha 2');
    T.tabelasNaProsa(prosa);
    const code = dentro(prosa, 'tbody', 'code');
    code.setAttribute('data-caminho-completo', 'projetos/longo/x/y.js');
    code.textContent = 'y.js';
    const acoes = document.createElement('span');
    acoes.className = 'n3a-arq-acoes';
    acoes.append(document.createTextNode('Baixar'));
    code.after(acoes);
    assert.equal(T.textoPlano(prosa), 'Antes\n\na\tb\n1\tprojetos/longo/x/y.js\n\nDepois\nlinha 2');
  });

  test('textoPlano: pula escondido, decorativo, ícone e o conteúdo de <details> fechado', () => {
    const raiz = document.createElement('div');
    const esc = document.createElement('div');
    esc.hidden = true;
    esc.append(document.createTextNode('escondido'));
    const gutter = document.createElement('div');
    gutter.setAttribute('aria-hidden', 'true');
    gutter.append(document.createTextNode('1\n2'));
    const det = document.createElement('details');
    const sum = document.createElement('summary');
    sum.append(document.createTextNode('Raciocínio'));
    const corpo = document.createElement('div');
    corpo.append(document.createTextNode('interno'));
    det.append(sum, corpo);
    const p = document.createElement('p');
    p.append(document.createTextNode('visível'));
    const svg = document.createElement('svg');
    svg.append(document.createTextNode('ícone'));
    raiz.append(esc, gutter, det, p, svg);
    assert.equal(T.textoPlano(raiz), 'Raciocínio\n\nvisível');
  });

  test('elementos de linha vizinhos ganham espaço (cartão de ferramenta); célula e parágrafo não', () => {
    const raiz = document.createElement('div');
    const cab = document.createElement('div');
    const estado = document.createElement('span');
    estado.append(document.createTextNode('Concluída'));
    const cmd = document.createElement('span');
    cmd.append(document.createTextNode('ls -la'));
    cab.append(estado, cmd);
    const p = document.createElement('p');
    const forte = document.createElement('strong');
    forte.append(document.createTextNode('Nota:'));
    const code = document.createElement('code');
    code.append(document.createTextNode('x'));
    p.append(forte, document.createTextNode(' fim '), code);
    raiz.append(cab, p);
    assert.equal(T.textoPlano(raiz), 'Concluída ls -la\n\nNota: fim x');
    assert.equal(T.htmlLimpo(raiz), '<div><div>Concluída ls -la</div><p><strong>Nota:</strong> fim <code>x</code></p></div>');
  });

  test('htmlLimpo: escapa texto, só link http(s), alinhamento vira align e nada de classe', () => {
    const prosa = prosaDe('| a <b> & "c" | [ok](https://x.example/?a=1&b=2) |\n|---|---:|\n| [mal](javascript:alert(1)) | 2 |');
    T.tabelasNaProsa(prosa);
    const html = T.htmlLimpo(tabelaDe(prosa.children[0]));
    assert.equal(html, '<table><thead><tr><th>a &lt;b&gt; &amp; &quot;c&quot;</th><th align="right"><a href="https://x.example/?a=1&amp;b=2">ok</a></th></tr></thead>'
      + '<tbody><tr><td>[mal](javascript:alert(1))</td><td align="right">2</td></tr></tbody></table>');
    const a = document.createElement('a');
    a.setAttribute('href', 'javascript:alert(1)');
    a.append(document.createTextNode('x'));
    assert.equal(T.htmlLimpo(a), '<a>x</a>', 'link que não é http(s) perde o href');
  });

  test('copiaDoFragmento: células soltas voltam para dentro de uma <table>', () => {
    const frag = document.createDocumentFragment();
    const td1 = document.createElement('td');
    td1.append(document.createTextNode('A'));
    const td2 = document.createElement('td');
    td2.append(document.createTextNode('B'));
    const tr = document.createElement('tr');
    tr.append(td1, td2);
    frag.append(td1, td2);
    const c1 = T.copiaDoFragmento(frag);
    assert.equal(c1.texto, 'A\tB');
    assert.equal(c1.html, '<meta charset="utf-8"><table><tr><td>A</td><td>B</td></tr></table>');
    const frag2 = document.createDocumentFragment();
    frag2.append(tr);
    tr.append(td1, td2);
    assert.equal(T.copiaDoFragmento(frag2).html, '<meta charset="utf-8"><table><tr><td>A</td><td>B</td></tr></table>');
  });

  test('botão Copiar: escreve text/plain e text/html; sem ClipboardItem, cai no writeText', async () => {
    const prosa = prosaDe('| a | b |\n|---|---|\n| 1 | 2 |');
    T.tabelasNaProsa(prosa);
    const nav = globalThis.navigator;
    const escritos = [];
    const clip = {
      async write(itens) {
        for (const it of itens) {
          for (const [tipo, blob] of Object.entries(it.dados)) escritos.push([tipo, await blob.text()]);
        }
      },
      async writeText(t) {
        escritos.push(['writeText', t]);
      },
    };
    Object.defineProperty(nav, 'clipboard', { value: clip, configurable: true });
    const antesCI = globalThis.ClipboardItem;
    globalThis.ClipboardItem = class { constructor(dados) { this.dados = dados; } };
    try {
      const bt = prosa.querySelector('button[data-acao="tabela-copiar"]');
      bt.dispatch('click');
      await new Promise((ok) => setTimeout(ok, 20));
      assert.deepEqual(escritos, [
        ['text/plain', 'a\tb\n1\t2'],
        ['text/html', '<meta charset="utf-8"><table><thead><tr><th>a</th><th>b</th></tr></thead><tbody><tr><td>1</td><td>2</td></tr></tbody></table>'],
      ]);
      assert.equal(bt.textContent, 'Copiado');
      escritos.length = 0;
      delete globalThis.ClipboardItem;
      assert.equal(await T.copiarTabela(tabelaDe(prosa.children[0])), true);
      assert.deepEqual(escritos, [['writeText', 'a\tb\n1\t2']]);
    } finally {
      if (antesCI === undefined) delete globalThis.ClipboardItem;
      else globalThis.ClipboardItem = antesCI;
      delete nav.clipboard;
    }
  });
});

describe('#105381 · onde a tabela entra', () => {
  test('pós-processador ligado antes dos outros, cópia pelos dois formatos e CSS da caixa', () => {
    const conv = readFileSync(js('lazy/n3a-conversa.js'), 'utf8');
    assert.match(conv, /import \{ tabelasNaProsa, copiaDoFragmento \} from '\.\/n3a-tabela-chat\.js';/);
    assert.match(conv, /tabelasNaProsa\(c\.lt\);\s*\n\s*processarLinksArquivosNaProsa\(c\.lt/, 'tabela antes dos caminhos e do realce');
    assert.match(conv, /setData\('text\/html', copia\.html\)/);
    assert.doesNotMatch(conv, /return frag\.textContent;/, 'a cópia não gruda mais o trecho numa linha só');
    const css = readFileSync(js('../css/lazy/n3a.css'), 'utf8');
    assert.match(css, /\.md-tabela-chat \.md-tabela \{ display: table; width: 100%;/, 'vence o `.prosa table { display: block }` do config.css');
    const formatar = readFileSync(js('lazy/formatar.js'), 'utf8');
    assert.doesNotMatch(formatar, /tabela|<table|'table'/i, 'nada no pacote inicial (orçamento C-33)');
  });
});
