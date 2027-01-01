// #105544 · Markdown completo na resposta do chat (n3a-markdown-chat.js), sem 1 byte na Faixa 1:
// títulos h1–h6, linha horizontal, citação e alertas, listas aninhadas e soltas sem perder a
// numeração (código dentro do item, número inicial, tarefas), tabela dentro de lista e citação,
// itálico/negrito/riscado aninhados com código e link, escapes, entidades, `<br>` e autolink.
// O que o formatar.js já fazia sai igual (os pós-processadores e os testes antigos seguem valendo),
// link de arquivo continua texto para o chip, e `![](caminho)` da área vira prévia + chip.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { instalarDomFalso, elementos } from './dom-falso.mjs';

const js = (rel) => new URL(`../crates/servico/web/ativos/js/${rel}`, import.meta.url);

let desinstalar;
let F;
let M;
let C;
let E;

before(async () => {
  desinstalar = instalarDomFalso();
  F = await import(js('lazy/formatar.js'));
  M = await import(js('lazy/n3a-markdown-chat.js'));
  C = await import(js('lazy/n3a-conversa.js'));
  E = await import(js('estado.js'));
});

after(() => {
  if (E && typeof E.limparEstado === 'function') E.limparEstado();
  if (typeof desinstalar === 'function') desinstalar();
});

function prosa(texto) {
  const el = document.createElement('div');
  el.className = 'prosa';
  M.renderizarMarkdownChat(el, texto);
  return el;
}

/** Forma da árvore: tags, atributos que importam e textos (o bloco de código vira um marcador). */
function forma(no) {
  if (no.nodeType === 3) return JSON.stringify(no.data);
  if (no.nodeType === 11) return no.childNodes.map(forma).join('');
  const tag = no.tagName.toLowerCase();
  if (no.classList.contains('codigo-bloco')) {
    const aberta = no.getAttribute('data-cerca-aberta') ? ' aberta' : '';
    return `<codigo ${no.querySelector('span').textContent}${aberta}>${JSON.stringify(no.querySelector('code').textContent)}</codigo>`;
  }
  if (no.classList.contains('md-tabela-chat')) {
    const linhas = no.querySelectorAll('tr').map((tr) => tr.children.map((c) => `${c.getAttribute('data-alin') ? `${c.getAttribute('data-alin')}:` : ''}${c.children.map((x) => x.tagName.toLowerCase()).join('+')}|${c.textContent}`));
    return `<tabela ${JSON.stringify(linhas)}>`;
  }
  const at = ['class', 'start', 'href', 'data-alerta', 'type', 'checked']
    .filter((k) => no.getAttribute(k) !== null)
    .map((k) => (no.getAttribute(k) === '' ? ` ${k}` : ` ${k}="${no.getAttribute(k)}"`))
    .join('');
  return `<${tag}${at}>${no.childNodes.map(forma).join('')}</${tag}>`;
}
const md = (texto) => prosa(texto).childNodes.map(forma).join('');
const A = (href) => `<a href="${href}">`;

describe('#105544 · o que o formatar.js já fazia sai igual', () => {
  test('parágrafo com <br>, listas rasas, bloco de código, `código`, **negrito** e links: mesma árvore', () => {
    const textos = [
      'Primeiro\nsegunda linha\n\n- um\n- dois\n\n1. a\n2) b\n\n```rust\nfn x() {}\n<script>\n```\n\nfim `<b>x</b>`',
      'Veja **isto** e [o site](https://exemplo.com/a) e https://exemplo.com/b, depois [arquivo](src/a.rs#L10).',
      'Sem fim de cerca:\n```\nparcial',
      'Texto <b>cru</b> e [x](javascript:alert(1)) ficam texto.',
      '- item com `código`\n- item com **negrito**\n\nfim',
    ];
    for (const t of textos) {
      const velho = document.createElement('div');
      F.renderizar(velho, t);
      const novo = prosa(t);
      const semCerca = (el) => el.childNodes.map(forma).join('').replace(/ aberta>/g, '>');
      assert.equal(semCerca(novo), semCerca(velho), `mesma árvore para ${JSON.stringify(t)}`);
    }
  });

  test('link que não é http(s) fica como texto inteiro num nó só (o chip de arquivo lê o texto)', () => {
    const el = prosa('Abra [o guia_v2](docs/guia_v2.md#L3) e ![](/srv/x/y_z.png) agora');
    const p = el.children[0];
    assert.equal(p.childNodes.length, 1);
    assert.equal(p.textContent, 'Abra [o guia_v2](docs/guia_v2.md#L3) e ![](/srv/x/y_z.png) agora');
  });
});

describe('#105544 · blocos', () => {
  test('títulos h1–h6 com `#` final; 7 `#`, `#tag` e `#` sem espaço não são título; `===` sob a linha é h1', () => {
    assert.equal(md('# Um\n## Dois ##\n### Três #nao\n###### Seis'), '<h1>"Um"</h1><h2>"Dois"</h2><h3>"Três #nao"</h3><h6>"Seis"</h6>');
    assert.equal(md('####### sete\n#tag e #1'), '<p>"####### sete"<br></br>"#tag e #1"</p>');
    assert.equal(md('Título\n===\ntexto'), '<h1>"Título"</h1><p>"texto"</p>');
    assert.equal(md('## **Resumo** com `x`'), '<h2><strong>"Resumo"</strong>" com "<code>"x"</code></h2>');
  });

  test('linha horizontal: ---, ***, ___ e - - -, também colada no parágrafo', () => {
    assert.equal(md('a\n\n---\n\n***\n___\n- - -\nb\n---'), '<p>"a"</p><hr></hr><hr></hr><hr></hr><hr></hr><p>"b"</p><hr></hr>');
  });

  test('citação com parágrafo, lista e código dentro; continuação preguiçosa; aninhada', () => {
    assert.equal(
      md('> diz **isto**\n> e mais\n>\n> - um\n> - dois\n>\n> ```sh\n> ls\n> ```\n\nfora'),
      '<blockquote><p>"diz "<strong>"isto"</strong><br></br>"e mais"</p><ul><li>"um"</li><li>"dois"</li></ul><codigo sh>"ls"</codigo></blockquote><p>"fora"</p>',
    );
    assert.equal(md('> começo\ncontinua\n\ndepois'), '<blockquote><p>"começo"<br></br>"continua"</p></blockquote><p>"depois"</p>');
    assert.equal(md('> a\n> > b'), '<blockquote><p>"a"</p><blockquote><p>"b"</p></blockquote></blockquote>');
  });

  test('alertas do GitHub viram caixa com título em português', () => {
    const casos = [['NOTE', 'nota', 'Nota'], ['TIP', 'dica', 'Dica'], ['IMPORTANT', 'importante', 'Importante'], ['WARNING', 'atencao', 'Atenção'], ['CAUTION', 'cuidado', 'Cuidado']];
    for (const [gh, id, tit] of casos) {
      assert.equal(md(`> [!${gh}]\n> Texto.`), `<blockquote class="md-alerta" data-alerta="${id}"><p class="md-alerta-tit">"${tit}"</p><p>"Texto."</p></blockquote>`);
    }
    assert.equal(md('> [!nota] não é alerta'), '<blockquote><p>"[!nota] não é alerta"</p></blockquote>');
  });

  test('lista aninhada por recuo de 2 e de 4, mista ol/ul, e recuo menor que o do item (2 sob `1.`)', () => {
    assert.equal(md('- a\n  - b\n    - c\n  - d\n- e'), '<ul><li>"a"<ul><li>"b"<ul><li>"c"</li></ul></li><li>"d"</li></ul></li><li>"e"</li></ul>');
    assert.equal(md('1. a\n    - b\n    - c\n2. d'), '<ol><li>"a"<ul><li>"b"</li><li>"c"</li></ul></li><li>"d"</li></ol>');
    assert.equal(md('1. a\n  - b\n2. c'), '<ol><li>"a"<ul><li>"b"</li></ul></li><li>"c"</li></ol>');
  });

  test('código cercado dentro do item não corta a lista nem recomeça a contagem (antes virava 1. de novo)', () => {
    assert.equal(
      md('1. Rode:\n   ```bash\n   npm test\n     --flag\n   ```\n2. Depois\n3. Fim'),
      '<ol><li>"Rode:"<codigo bash>"npm test\\n  --flag"</codigo></li><li>"Depois"</li><li>"Fim"</li></ol>',
    );
    // fecho desalinhado e linha sem recuo dentro do código (heredoc) continuam no bloco
    assert.equal(
      md('1. Crie:\n   ```\n   cat <<FIM\nsem recuo\n   FIM\n  ```\n2. Pronto'),
      '<ol><li>"Crie:"<codigo código>"cat <<FIM\\nsem recuo\\nFIM"</codigo></li><li>"Pronto"</li></ol>',
    );
  });

  test('lista solta (linha em branco entre itens) é uma lista só; número inicial vira start', () => {
    assert.equal(md('1. um\n\n2. dois\n\n3. três'), '<ol><li>"um"</li><li>"dois"</li><li>"três"</li></ol>');
    assert.equal(md('3. três\n4. quatro'), '<ol start="3"><li>"três"</li><li>"quatro"</li></ol>');
    assert.equal(md('- um\n\n  segundo parágrafo do um\n- dois'), '<ul><li>"um"<p>"segundo parágrafo do um"</p></li><li>"dois"</li></ul>');
    assert.equal(md('- um\n\ndepois da lista'), '<ul><li>"um"</li></ul><p>"depois da lista"</p>');
  });

  test('continuação preguiçosa fica no item; texto logo depois do código do item sai da lista', () => {
    assert.equal(md('1. **Passo**: faça\nmais detalhe\n2. Outro'), '<ol><li><strong>"Passo"</strong>": faça"<br></br>"mais detalhe"</li><li>"Outro"</li></ol>');
    assert.equal(md('- item\n  ```\n  x\n  ```\ndepois'), '<ul><li>"item"<codigo código>"x"</codigo></li></ul><p>"depois"</p>');
  });

  test('caixas de tarefa desabilitadas, em lista com e sem tarefa', () => {
    const el = prosa('- [ ] pendente\n- [x] feito\n- comum');
    assert.equal(forma(el.children[0]), '<ul class="md-tarefas"><li class="md-tarefa"><input type="checkbox"></input>"pendente"</li><li class="md-tarefa"><input type="checkbox" checked></input>"feito"</li><li>"comum"</li></ul>');
    const caixas = el.querySelectorAll('input');
    assert.deepEqual(caixas.map((c) => [c.disabled, c.checked, c.getAttribute('aria-label')]), [[true, false, 'A fazer'], [true, true, 'Feito']]);
  });

  test('tabela GFM: mesma caixa do n3a-tabela-chat; dentro de item de lista e de citação', () => {
    const el = prosa('| Loja | Preço |\n|:---|---:|\n| `a|b` | **ok** \\| sim |');
    assert.equal(md('| Loja | Preço |\n|:---|---:|\n| `a|b` | **ok** \\| sim |'), '<tabela [["|Loja","dir:|Preço"],["code|a|b","dir:strong|ok | sim"]]>');
    assert.ok(el.querySelector('button[data-acao="tabela-copiar"]'), 'barra com Copiar');
    assert.equal(md('- item\n\n  | a | b |\n  |---|---|\n  | 1 | 2 |'), '<ul><li>"item"<tabela [["|a","|b"],["|1","|2"]]></li></ul>');
    assert.equal(md('> | a |\n> |---|\n> | 1 |'), '<blockquote><tabela [["|a"],["|1"]]></blockquote>');
    assert.equal(md('a | b\n---'), '<p>"a | b"</p><hr></hr>', 'separador sem barra não é tabela');
  });

  test('código: cerca com info longa, cerca aberta marcada para o realce esperar, código recuado', () => {
    assert.equal(md('```js title="x.js"\nconst a = 1;\n```'), '<codigo js>"const a = 1;"</codigo>');
    assert.equal(md('texto\n\n```py\nprint(1)'), '<p>"texto"</p><codigo py aberta>"print(1)"</codigo>');
    assert.equal(md('    recuado\n      mais\n\nfim'), '<codigo código>"recuado\\n  mais"</codigo><p>"fim"</p>');
    assert.equal(md('texto\n    continua no parágrafo'), '<p>"texto"<br></br>"continua no parágrafo"</p>');
  });
});

describe('#105544 · inline', () => {
  test('itálico, negrito, os dois e riscado; `~` sozinho fica', () => {
    assert.equal(
      md('*a* _b_ **c** __d__ ***e*** ~~f~~ ~5 min'),
      '<p><em>"a"</em>" "<em>"b"</em>" "<strong>"c"</strong>" "<strong>"d"</strong>" "<em><strong>"e"</strong></em>" "<del>"f"</del>" ~5 min"</p>',
    );
  });

  test('`_` no meio da palavra não abre ênfase; `*` solto entre espaços fica', () => {
    assert.equal(md('nome_de_arquivo_v2.py e 5 * 3 = 15'), '<p>"nome_de_arquivo_v2.py e 5 * 3 = 15"</p>');
  });

  test('negrito com `código` e link dentro; link com negrito no rótulo; nada de link dentro de link', () => {
    assert.equal(md('**rode `npm test`**'), '<p><strong>"rode "<code>"npm test"</code></strong></p>');
    assert.equal(md('**veja https://x.com/a**'), `<p><strong>"veja "${A('https://x.com/a')}"https://x.com/a"</a></strong></p>`);
    assert.equal(md('[**forte**](https://x.com/)'), `<p>${A('https://x.com/')}<strong>"forte"</strong></a></p>`);
    assert.equal(md('[ver https://y.com](https://z.com/)'), `<p>${A('https://z.com/')}"ver https://y.com"</a></p>`);
  });

  test('crases múltiplas, escapes, entidades comuns e <br>', () => {
    assert.equal(md('`` a`b `` e \\*não\\* e \\_nem\\_'), '<p><code>"a`b"</code>" e *não* e _nem_"</p>');
    assert.equal(md('&lt;b&gt; &amp; x&nbsp;y &copy;'), '<p>"<b> & x y ©"</p>');
    assert.equal(md('um<br>dois<br/>três'), '<p>"um"<br></br>"dois"<br></br>"três"</p>');
    assert.equal(md('quebra\\\nfim'), '<p>"quebra"<br></br>"fim"</p>');
  });

  test('autolink <https://…>, URL com parênteses e pontuação no fim', () => {
    assert.equal(md('<https://a.com/x>'), `<p>${A('https://a.com/x')}"https://a.com/x"</a></p>`);
    assert.equal(md('(veja https://a.com/Foo_(bar).)'), `<p>"(veja "${A('https://a.com/Foo_(bar)')}"https://a.com/Foo_(bar)"</a>".)"</p>`);
    assert.equal(md('[wiki](https://a.com/Foo_(bar))'), `<p>${A('https://a.com/Foo_(bar)')}"wiki"</a></p>`);
  });

  test('imagem externa nunca carrega: vira link .md-img-ext (CT-3)', () => {
    const el = prosa('![gráfico](https://x.com/g.png) e ![](https://x.com/s.png)');
    assert.equal(el.querySelectorAll('img').length, 0);
    const links = el.querySelectorAll('a');
    assert.deepEqual(links.map((a) => [a.className, a.getAttribute('href'), a.textContent]), [
      ['md-img-ext', 'https://x.com/g.png', 'gráfico'],
      ['md-img-ext', 'https://x.com/s.png', 'imagem'],
    ]);
  });

  test('segurança: HTML vira texto, esquema proibido não vira link, nenhum atributo on* nem style', () => {
    const el = prosa('<script>alert(1)</script> <img src=x onerror=alert(1)> [a](javascript:alert(1)) [b](data:text/html,x) <javascript:x>');
    assert.equal(el.querySelectorAll('a').length, 0);
    assert.equal(el.querySelectorAll('img').length, 0);
    assert.equal(el.querySelectorAll('script').length, 0);
    for (const n of elementos(el)) {
      for (const k of n.attrs.keys()) assert.ok(!/^on/i.test(k) && k !== 'style', `atributo ${k}`);
    }
  });
});

describe('#105544 · tetos e desempenho', () => {
  test('entradas patológicas terminam rápido e com aninhamento limitado', () => {
    const casos = {
      asteriscos: '*a '.repeat(30000) + ' b*'.repeat(30000),
      sublinhados: '_'.repeat(50000),
      colchetes: '['.repeat(40000) + 'x' + '](y)'.repeat(2000),
      crases: '`'.repeat(1) + ' `` '.repeat(20000),
      citacoes: '>'.repeat(5000) + ' fundo',
      lista: Array.from({ length: 400 }, (_, k) => `${' '.repeat(k * 2)}- n${k}`).join('\n'),
      tabela: `${'| a '.repeat(500)}|\n${'|---'.repeat(500)}|\n${'| 1 '.repeat(500)}|`,
      linhas: 'x\n'.repeat(30000),
    };
    for (const [nome, texto] of Object.entries(casos)) {
      const t0 = Date.now();
      const el = prosa(texto);
      const ms = Date.now() - t0;
      assert.ok(ms < 5000, `${nome}: ${ms} ms`); // ~0,1–0,3 s aqui; folga para a VPS carregada
      let fundo = 0;
      const andar = (no, d) => {
        fundo = Math.max(fundo, d);
        for (const f of no.children) andar(f, d + 1);
      };
      andar(el, 0);
      assert.ok(fundo <= 3 * M.MAX_PROF_MD_CHAT + 8, `${nome}: profundidade ${fundo}`);
    }
  });

  test('texto acima do teto fica com a montagem do formatar.js', () => {
    const el = document.createElement('div');
    F.renderizar(el, '# antes');
    assert.equal(M.montarProsaRica(el, 'x'.repeat(M.MAX_CHARS_MD_CHAT + 1)), false);
    assert.equal(forma(el.children[0]), '<p><strong>"antes"</strong></p>');
  });
});

describe('#105544 · ligado na Conversa', () => {
  function conversaFalsa(textos) {
    const c = {
      itens: textos.map((texto) => ({ tipo: 'prosa', texto })),
      chamadas: 0,
      atualizarItem(it) {
        this.chamadas++;
        if (it.tipo === 'prosa') F.renderizar(it.elProsa, it.texto);
      },
    };
    for (const it of c.itens) {
      it.elProsa = document.createElement('div');
      it.elProsa.className = 'prosa';
      c.atualizarItem(it);
    }
    c.itens.push({ tipo: 'nota', texto: '# não é prosa' });
    return c;
  }

  test('remonta o que já estava na tela e toda prosa atualizada depois; idempotente', () => {
    const c = conversaFalsa(['## Feito\n\n- a\n  - b', 'texto *simples*']);
    assert.equal(forma(c.itens[0].elProsa.children[0]), '<p><strong>"Feito"</strong></p>', 'antes: o formatar.js');
    assert.equal(M.ligarMarkdownChat(c), true);
    assert.equal(M.ligarMarkdownChat(c), false, 'segunda vez não embrulha de novo');
    assert.equal(c.itens[0].elProsa.childNodes.map(forma).join(''), '<h2>"Feito"</h2><ul><li>"a"<ul><li>"b"</li></ul></li></ul>');
    assert.equal(c.itens[1].elProsa.childNodes.map(forma).join(''), '<p>"texto "<em>"simples"</em></p>');
    // ao vivo: o pedaço novo passa pelo atualizarItem da Faixa 1 e sai rico na mesma chamada
    const antes = c.chamadas;
    c.itens[1].texto += '\n\n> citação';
    c.atualizarItem(c.itens[1]);
    assert.equal(c.chamadas, antes + 1, 'a montagem base roda uma vez');
    assert.equal(c.itens[1].elProsa.childNodes.map(forma).join(''), '<p>"texto "<em>"simples"</em></p><blockquote><p>"citação"</p></blockquote>');
    const nota = { tipo: 'nota', texto: '# x' };
    c.atualizarItem(nota);
    assert.equal(nota.elProsa, undefined);
  });

  test('n3a-conversa.js liga o markdown antes dos pós-processadores do rodar()', () => {
    const src = readFileSync(js('lazy/n3a-conversa.js'), 'utf8');
    assert.match(src, /import \{ ligarMarkdownChat \} from '\.\/n3a-markdown-chat\.js';/);
    const iMd = src.indexOf('ligarMarkdownChat(c);');
    const iCam = src.indexOf('ligarCaminhosCurtos(c);');
    assert.ok(iMd > 0 && iCam > iMd, 'ligarMarkdownChat(c) antes de ligarCaminhosCurtos(c)');
    const formatar = readFileSync(js('lazy/formatar.js'), 'utf8');
    assert.ok(!formatar.includes('n3a-markdown-chat'), 'Faixa 1 intacta');
  });
});

describe('#105544 · imagem e rótulo vazio de arquivo da área', () => {
  function comAreas(fn) {
    const orig = { areas: E.estado.areas, ativa: E.estado.areaAtiva };
    E.estado.areas = [{ id: 'trabalho', caminho: '/srv/exemplo/areas/trabalho' }];
    E.estado.areaAtiva = 'trabalho';
    const host = document.createElement('div');
    document.body.append(host);
    try {
      return fn(host);
    } finally {
      E.estado.areas = orig.areas;
      E.estado.areaAtiva = orig.ativa;
      host.remove();
    }
  }

  test('`![](caminho da área)` vira prévia (rota do leitor) com o chip; clique abre no leitor', () => {
    comAreas((host) => {
      const abertos = [];
      const desligar = E.ouvir('arquivo:abrir', (x) => abertos.push(x));
      try {
        const el = prosa('Gerei o gráfico:\n![](/srv/exemplo/areas/trabalho/saida/graf_1.png)\n![capa](saida/capa.webp)');
        host.append(el);
        assert.equal(C.processarLinksArquivosNaProsa(host), 2);
        assert.equal(C.processarLinksArquivosNaProsa(host), 0, 'idempotente');
        const caixas = host.querySelectorAll('.n3a-img-chat');
        assert.equal(caixas.length, 2);
        const imgs = host.querySelectorAll('img');
        assert.deepEqual(imgs.map((i) => [i.getAttribute('src'), i.getAttribute('alt'), i.getAttribute('loading')]), [
          ['/api/v1/areas/trabalho/arquivos/conteudo?caminho=saida%2Fgraf_1.png', 'graf_1.png', 'lazy'],
          ['/api/v1/areas/trabalho/arquivos/conteudo?caminho=saida%2Fcapa.webp', 'capa', 'lazy'],
        ]);
        assert.equal(caixas[0].getAttribute('data-caminho-completo'), '/srv/exemplo/areas/trabalho/saida/graf_1.png');
        assert.ok(caixas[0].querySelector('.n3a-arq-chip'), 'chip embaixo da imagem');
        assert.ok(!host.textContent.includes('!['), 'nada de ![...] cru');
        caixas[0].querySelector('.n3a-img-abrir').dispatch('click');
        assert.deepEqual(abertos[0], { area: 'trabalho', caminho: 'saida/graf_1.png', linha: null, modo: null });
        // imagem que não carrega: fica só o chip
        imgs[0].dispatch('error');
        assert.equal(caixas[0].querySelector('img'), null);
        assert.ok(caixas[0].querySelector('.n3a-arq-chip'));
      } finally {
        desligar();
      }
    });
  });

  test('`[](arquivo)` vira chip com o nome; `!` de frase antes de link que não é imagem fica no texto; fora da área não carrega', () => {
    comAreas((host) => {
      const el = prosa('Pronto![relatório](docs/rel.md) e [](src/a.rs#L4) e ![](/etc/segredo.png)');
      host.append(el);
      assert.equal(C.processarLinksArquivosNaProsa(host), 3);
      assert.equal(host.querySelectorAll('img').length, 0, 'fora da área: sem prévia');
      const chips = host.querySelectorAll('.n3a-arq-chip');
      assert.equal(chips.length, 3);
      assert.ok(chips[1].textContent.startsWith('a.rs'), chips[1].textContent);
      assert.ok(el.children[0].textContent.startsWith('Pronto!'), el.children[0].textContent);
    });
  });
});
