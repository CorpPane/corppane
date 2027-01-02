// Suíte dedicada ao: leitor Markdown/código integrado + abrir e baixar arquivo citado.
import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

import { instalarDomFalso } from './dom-falso.mjs';

const js = (rel) => new URL(`../crates/servico/web/ativos/js/${rel}`, import.meta.url);

let desinstalar;
let R;
let L;
let C;
let F;
let E;
let V;
let A;

before(async () => {
  desinstalar = instalarDomFalso();
  R = await import(js('lazy/realce-codigo.js'));
  L = await import(js('lazy/n3a-leitor-md.js'));
  C = await import(js('lazy/n3a-conversa.js'));
  F = await import(js('lazy/formatar.js'));
  E = await import(js('estado.js'));
  V = await import(js('lazy/arquivos-vis.js'));
  A = await import(js('api.js'));
});

after(() => {
  if (E && typeof E.limparEstado === 'function') E.limparEstado();
  if (typeof desinstalar === 'function') desinstalar();
});

const clicar = (el) => {
  if (typeof el.click === 'function') el.click();
  else el.dispatch('click', { target: el });
};

function mockDownloadBlob() {
  const cliques = [];
  const urlsCriadas = [];
  const urlsRevogadas = [];
  const origCreate = URL.createObjectURL;
  const origRevoke = URL.revokeObjectURL;
  const origAppend = document.body.append.bind(document.body);

  URL.createObjectURL = (blob) => {
    const u = `blob:mock/${urlsCriadas.length + 1}`;
    urlsCriadas.push({ u, blob });
    return u;
  };
  URL.revokeObjectURL = (u) => {
    urlsRevogadas.push(u);
  };
  document.body.append = (...els) => {
    for (const el of els) {
      if (el && el.tagName === 'A') {
        el.click = () => {
          cliques.push({ href: el.getAttribute('href') || el.href, download: el.getAttribute('download') || el.download });
        };
      }
    }
    return origAppend(...els);
  };

  return {
    cliques,
    urlsCriadas,
    urlsRevogadas,
    restaurar() {
      URL.createObjectURL = origCreate;
      URL.revokeObjectURL = origRevoke;
      document.body.append = origAppend;
    },
  };
}

describe('1. Blocos Markdown e código em .codigo-bloco', () => {
  test('bloco markdown ganha Formatado | Código, Abrir no leitor e Baixar (.md)', async () => {
    const host = document.createElement('div');
    const prosa = document.createElement('div');
    prosa.className = 'prosa';
    F.renderizar(prosa, '```markdown\n# Título\n\nTexto **negrito** e <script>alert(1)</script>\n```');
    host.append(prosa);
    document.body.append(host);

    const n = R.realcarBlocosNaConversa(host);
    assert.equal(n, 1);

    const bloco = host.querySelector('.codigo-bloco');
    const btFmt = bloco.querySelector('button[data-acao="cod-md-formatado"]');
    const btCod = bloco.querySelector('button[data-acao="cod-md-codigo"]');
    const btLeitor = bloco.querySelector('button[data-acao="cod-leitor"]');
    const btBaixar = bloco.querySelector('button[data-acao="cod-baixar"]');

    assert.ok(btFmt && btCod && btLeitor && btBaixar, 'todos os controles presentes');
    assert.equal(btFmt.getAttribute('aria-pressed'), 'false');
    assert.equal(btCod.getAttribute('aria-pressed'), 'true');

    // Alterna para Formatado
    clicar(btFmt);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(btFmt.getAttribute('aria-pressed'), 'true');
    assert.equal(btCod.getAttribute('aria-pressed'), 'false');
    const mdBox = bloco.querySelector('.cod-md-formatado');
    assert.ok(mdBox && !mdBox.hidden, 'markdown formatado visível');
    assert.ok(mdBox.querySelector('h1'), 'heading renderizado');
    assert.equal(mdBox.querySelectorAll('script').length, 0, 'XSS neutralizado');
    assert.equal(bloco.querySelector('pre').hidden, true, 'pre oculto no modo formatado');

    // Alterna de volta para Código
    clicar(btCod);
    assert.equal(btFmt.getAttribute('aria-pressed'), 'false');
    assert.equal(btCod.getAttribute('aria-pressed'), 'true');
    assert.equal(mdBox.hidden, true);
    assert.equal(bloco.querySelector('pre').hidden, false);

    // Download Blob 1-clique
    const dl = mockDownloadBlob();
    try {
      clicar(btBaixar);
      assert.equal(dl.cliques.length, 1);
      assert.equal(dl.cliques[0].download, 'trecho.md');
      assert.equal(dl.urlsCriadas.length, 1);
      await new Promise((r) => setTimeout(r, 1050));
      assert.ok(dl.urlsRevogadas.includes(dl.urlsCriadas[0].u), 'ObjectURL revogada após o clique');
    } finally {
      dl.restaurar();
      host.remove();
    }
  });

  test('outros códigos (.rs, .sql) ganham Abrir no leitor e Baixar com extensão inferida', async () => {
    const host = document.createElement('div');
    const prosa = document.createElement('div');
    prosa.className = 'prosa';
    F.renderizar(prosa, '```rust\nfn main() { println!("oi"); }\n```\n\n```sql\nSELECT 1;\n```');
    host.append(prosa);
    document.body.append(host);

    R.realcarBlocosNaConversa(host);
    const blocos = host.querySelectorAll('.codigo-bloco');
    assert.equal(blocos.length, 2);
    assert.equal(blocos[0].querySelector('button[data-acao="cod-md-formatado"]'), null, 'Rust não tem alternador Markdown');

    const dl = mockDownloadBlob();
    try {
      clicar(blocos[0].querySelector('button[data-acao="cod-baixar"]'));
      clicar(blocos[1].querySelector('button[data-acao="cod-baixar"]'));
      assert.equal(dl.cliques[0].download, 'trecho.rs');
      assert.equal(dl.cliques[1].download, 'trecho.sql');
    } finally {
      dl.restaurar();
      host.remove();
    }
  });

  test('abrirLeitorMemoria abre modal em memória com Formatado | Código, Copiar, Baixar e fecha no Escape', async () => {
    L.abrirLeitorMemoria({
      titulo: 'Notas do plano',
      conteudo: '# Olá\n\nItem 1',
      langId: 'markdown',
      rotuloLang: 'Markdown',
      extensao: 'md',
    });

    const modal = document.querySelector('.leitor-md-modal');
    assert.ok(modal, 'modal aberto');
    assert.equal(modal.getAttribute('role'), 'dialog');
    assert.ok(modal.querySelector('.md-doc') && modal.querySelector('.md-doc').querySelector('h1'), 'abre formatado por padrão');

    clicar(modal.querySelector('button[data-acao="leitor-modo-codigo"]'));
    assert.ok(modal.querySelector('pre') && modal.querySelector('pre').querySelector('code'), 'alternou para código');

    clicar(modal.querySelector('button[data-acao="leitor-modo-formatado"]'));
    assert.ok(modal.querySelector('.md-doc') && modal.querySelector('.md-doc').querySelector('h1'), 'voltou para formatado');

    const dl = mockDownloadBlob();
    try {
      clicar(modal.querySelector('button[data-acao="leitor-baixar"]'));
      assert.equal(dl.cliques.length, 1);
      assert.equal(dl.cliques[0].download, 'trecho.md');
    } finally {
      dl.restaurar();
    }

    clicar(modal.querySelector('button[data-acao="leitor-fechar"]'));
    assert.equal(document.querySelector('.leitor-md-modal'), null, 'fechou pelo botão Fechar');
  });
});

describe('2. Arquivos citados no chat (.prosa): links, <code>, resolver, abrir e baixar', () => {
  test('resolverCaminhoEmArea resolve file://, absoluto, relativo, fallback pasta e recusa traversal/controle', () => {
    const areas = [
      { id: 'trabalho', caminho: '/srv/exemplo/areas/trabalho' },
      { id: 'pessoal', caminho: '/srv/exemplo/areas/pessoal' },
    ];
    const r1 = C.resolverCaminhoEmArea('file:///srv/exemplo/areas/trabalho/docs/guia.md#L10-L20', areas, 'trabalho');
    assert.deepEqual(r1, {
      dentro: true,
      areaId: 'trabalho',
      caminhoRel: 'docs/guia.md',
      linha: '10-20',
      nome: 'guia.md',
      caminhoCompleto: '/srv/exemplo/areas/trabalho/docs/guia.md#L10-L20',
    });

    const r2 = C.resolverCaminhoEmArea('src/app.rs:42', areas, 'trabalho');
    assert.equal(r2.dentro, true);
    assert.equal(r2.areaId, 'trabalho');
    assert.equal(r2.caminhoRel, 'src/app.rs');
    assert.equal(r2.linha, '42');

    const rFora = C.resolverCaminhoEmArea('/var/lib/corppane-no/brain/diagnostico-corppane-desktop.md', areas, 'trabalho');
    assert.equal(rFora.dentro, false);
    assert.equal(rFora.nome, 'diagnostico-corppane-desktop.md');

    const rFallback = C.resolverCaminhoEmArea('/home/pessoa/wt/sub/notas.md', [], 'trabalho', '/home/pessoa/wt');
    assert.equal(rFallback.dentro, true);
    assert.equal(rFallback.caminhoRel, 'sub/notas.md');

    assert.equal(C.resolverCaminhoEmArea('file:///srv/exemplo/areas/trabalho/../segredo.txt', areas, 'trabalho'), null);
    assert.equal(C.resolverCaminhoEmArea('pasta\\arquivo.txt', areas, 'trabalho'), null);
    assert.equal(C.resolverCaminhoEmArea('arq\u0007.txt', areas, 'trabalho'), null);

    // Percent-encoding: %20 válido vs %2e%2e / %2f / %5c / %00 / malformado rejeitados
    const rEsp = C.resolverCaminhoEmArea('file:///srv/exemplo/areas/trabalho/meus%20docs/guia%20final.md#L5', areas, 'trabalho');
    assert.equal(rEsp.dentro, true);
    assert.equal(rEsp.caminhoRel, 'meus docs/guia final.md');
    assert.equal(rEsp.linha, '5');
    assert.equal(C.resolverCaminhoEmArea('file:///srv/exemplo/areas/trabalho/%2e%2e/segredo.txt', areas, 'trabalho'), null);
    assert.equal(C.resolverCaminhoEmArea('file:///srv/exemplo/areas/trabalho/sub%2farq.txt', areas, 'trabalho'), null);
    assert.equal(C.resolverCaminhoEmArea('file:///srv/exemplo/areas/trabalho/sub%5carq.txt', areas, 'trabalho'), null);
    assert.equal(C.resolverCaminhoEmArea('file:///srv/exemplo/areas/trabalho/a%00b.txt', areas, 'trabalho'), null);
    assert.equal(C.resolverCaminhoEmArea('file:///srv/exemplo/areas/trabalho/%ZZ.txt', areas, 'trabalho'), null);
  });

  test('corrida em definirModoMd: clicar Formatado e logo Código mantém modo Código sem sobrepor', async () => {
    const host = document.createElement('div');
    const prosa = document.createElement('div');
    prosa.className = 'prosa';
    F.renderizar(prosa, '```markdown\n# Corrida\n```');
    host.append(prosa);
    document.body.append(host);

    R.realcarBlocosNaConversa(host);
    const bloco = host.querySelector('.codigo-bloco');
    const btFmt = bloco.querySelector('button[data-acao="cod-md-formatado"]');
    const btCod = bloco.querySelector('button[data-acao="cod-md-codigo"]');

    clicar(btFmt);
    clicar(btCod);
    await new Promise((r) => setTimeout(r, 30));

    assert.equal(bloco.getAttribute('data-md-modo'), 'codigo');
    assert.equal(bloco.querySelector('pre').hidden, false, '<pre> permanece visível');
    const mdBox = bloco.querySelector('.cod-md-formatado');
    assert.ok(!mdBox || mdBox.hidden, 'formatado não sobrepõe o código após corrida');
    host.remove();
  });

  test('abrirArquivoVps em main.js respeita opc.area na chave e montagem da aba', () => {
    const src = readFileSync(new URL('../crates/servico/web/ativos/js/main.js', import.meta.url), 'utf8');
    assert.match(src, /const area = opc\.area \|\| estado\.areaAtiva;/);
    assert.match(src, /chave: `arq:\$\{area\}:\$\{cam\}`/);
    assert.match(src, /const area = aba\.area \|\| estado\.areaAtiva;/);
  });

  test('links [rotulo](file:///...) e relativos viram chips clicáveis; fora da área vira chip seguro; <code> resolvido abre e baixa', () => {
    const areasOrig = E.estado.areas;
    const areaAtivaOrig = E.estado.areaAtiva;
    const aberturas = [];
    const desligar = E.ouvir('arquivo:abrir', (x) => aberturas.push(x));

    E.estado.areas = [{ id: 'trabalho', caminho: '/srv/exemplo/areas/trabalho' }];
    E.estado.areaAtiva = 'trabalho';

    const host = document.createElement('div');
    const prosa = document.createElement('div');
    prosa.className = 'prosa';
    F.renderizar(
      prosa,
      'Veja [guia](file:///srv/exemplo/areas/trabalho/docs/guia.md#L12), '
      + '[relatorio](notas/rel.txt:5), '
      + '[fora](file:///var/lib/corppane-no/brain/diagnostico-corppane-desktop.md) '
      + 'e `/srv/exemplo/areas/trabalho/crates/servico/src/main.rs:88`.',
    );
    host.append(prosa);
    document.body.append(host);

    const dl = mockDownloadBlob();
    try {
      const q1 = C.processarLinksArquivosNaProsa(host);
      const q2 = C.encurtarCaminhosNaProsa(host);
      assert.equal(q1, 3, '3 links markdown convertidos em chips');
      assert.ok(q2 >= 1, 'caminho em <code> encurtado e resolvido');

      // Idempotência na segunda passada
      assert.equal(C.processarLinksArquivosNaProsa(host), 0);
      assert.equal(C.encurtarCaminhosNaProsa(host), 0);

      const chips = host.querySelectorAll('.n3a-arq-chip');
      assert.equal(chips.length, 3);
      assert.ok(!prosa.textContent.includes('file:///'), 'nunca deixa [nome](file:///...) cru');

      // Clique no chip .md abre em modo previa com linha
      clicar(chips[0].querySelector('.n3a-arq-bt-abrir'));
      assert.equal(aberturas.length, 1);
      assert.deepEqual(aberturas[0], {
        area: 'trabalho',
        caminho: 'docs/guia.md',
        linha: '12',
        modo: 'previa',
      });

      // Clique no chip .txt abre sem forçar previa (padrão codigo)
      clicar(chips[1].querySelector('.n3a-arq-bt-abrir'));
      assert.deepEqual(aberturas[1], {
        area: 'trabalho',
        caminho: 'notas/rel.txt',
        linha: '5',
        modo: null,
      });

      // Chip fora da área não abre, tem selo "Fora da área" e Copiar caminho
      assert.ok(chips[2].classList.contains('fora-area'));
      assert.ok(chips[2].textContent.includes('Fora da área'));
      assert.equal(chips[2].querySelector('.n3a-arq-bt-abrir'), null);

      // Download 1-clique direto do chip e botões em ícone SVG (sem texto "Baixar"/"Copiar")
      const btBaixarChip = chips[0].querySelector('.n3a-arq-bt-baixar');
      const btCopiarChip = chips[0].querySelector('.n3a-arq-bt-copiar');
      const btCopiarFora = chips[2].querySelector('.n3a-arq-bt-copiar');
      assert.equal(btBaixarChip.textContent.trim(), '', 'botão Baixar do chip usa apenas SVG');
      assert.ok(btBaixarChip.querySelector('svg.icone-svg'), 'botão Baixar do chip tem ícone SVG');
      assert.ok(btBaixarChip.getAttribute('aria-label').includes('Baixar'));
      assert.equal(btCopiarChip.textContent.trim(), '', 'botão Copiar do chip usa apenas SVG');
      assert.ok(btCopiarChip.querySelector('svg.icone-svg'), 'botão Copiar do chip tem ícone SVG');
      assert.ok(btCopiarChip.getAttribute('aria-label').includes('Copiar caminho'));
      assert.equal(btCopiarFora.textContent.trim(), '', 'botão Copiar fora da área usa apenas SVG');
      assert.ok(btCopiarFora.querySelector('svg.icone-svg'), 'botão Copiar fora da área tem ícone SVG');
      clicar(btBaixarChip);
      assert.equal(dl.cliques.length, 1);
      assert.equal(dl.cliques[0].download, 'guia.md');
      assert.ok(dl.cliques[0].href.includes('/api/v1/areas/trabalho/arquivos/conteudo'));

      // <code> resolvido tem botões Baixar/Copiar em ícone SVG inline
      const acoesCode = prosa.querySelector('.n3a-arq-acoes');
      assert.ok(acoesCode, 'ações inline adicionadas ao <code> resolvido');
      const btBaixarCode = acoesCode.querySelector('.n3a-arq-bt-baixar');
      const btCopiarCode = acoesCode.querySelector('.n3a-arq-bt-copiar');
      assert.equal(btBaixarCode.textContent.trim(), '', 'botão Baixar inline usa apenas SVG');
      assert.ok(btBaixarCode.querySelector('svg.icone-svg'), 'botão Baixar inline tem ícone SVG');
      assert.equal(btCopiarCode.textContent.trim(), '', 'botão Copiar inline usa apenas SVG');
      assert.ok(btCopiarCode.querySelector('svg.icone-svg'), 'botão Copiar inline tem ícone SVG');
      clicar(btBaixarCode);
      assert.equal(dl.cliques.length, 2);
      assert.equal(dl.cliques[1].download, 'main.rs');
    } finally {
      desligar();
      dl.restaurar();
      E.estado.areas = areasOrig;
      E.estado.areaAtiva = areaAtivaOrig;
      host.remove();
    }
  });

  // Baixar dava 404 ("O arquivo não estava disponível no site"): a lista de áreas da sessão vem
  // sem `caminho`, e o fallback pela pasta da conversa (em subpasta da área) mandava
  // `src/chat/casca.ts` em vez de `produtos/bot/src/chat/casca.ts`.
  describe('conversa em subpasta da área, com a lista de áreas da sessão (sem caminho)', () => {
    const PASTA = '/srv/exemplo/areas/trabalho/produtos/bot';
    const LINKS = 'Mudei [casca.ts](file:///srv/exemplo/areas/trabalho/produtos/bot/src/chat/casca.ts#L40-L105) '
      + 'e [estilos.ts](file:///srv/exemplo/areas/trabalho/produtos/bot/src/chat/estilos.ts).';

    async function esperar(cond, ms = 2000) {
      const fim = Date.now() + ms;
      while (!cond()) {
        if (Date.now() > fim) throw new Error('tempo esgotado esperando a condição');
        await new Promise((r) => setTimeout(r, 5));
      }
    }

    function cenario({ papel, texto = LINKS, pasta = PASTA }) {
      const orig = { areas: E.estado.areas, ativa: E.estado.areaAtiva, eu: E.estado.eu, apiAreas: A.api.areas };
      const aberturas = [];
      const desligar = E.ouvir('arquivo:abrir', (x) => aberturas.push(x));
      const pedidos = [];
      A.api.areas = async (...args) => {
        pedidos.push(args);
        return { dados: { ok: true, areas: [
          { id: 'trabalho', nome: 'Trabalho', caminho: '/srv/exemplo/areas/trabalho' },
          { id: 'pessoal', nome: 'Pessoal', caminho: '/srv/exemplo/areas/pessoal' },
        ] } };
      };
      E.estado.eu = { pessoa: 'pessoa@exemplo.com', nome: 'Pessoa', papel };
      // Como vem de `/sessao-web/atual` (normalizado): sem a raiz das áreas.
      E.estado.areas = E.normalizarAreas([{ id: 'trabalho', nome: 'Trabalho' }, { id: 'pessoal', nome: 'Pessoal' }], 'trabalho');
      E.estado.areaAtiva = 'trabalho';
      const host = document.createElement('div');
      const prosa = document.createElement('div');
      prosa.className = 'prosa';
      F.renderizar(prosa, texto);
      host.append(prosa);
      document.body.append(host);
      const dl = mockDownloadBlob();
      const convertidos = C.processarLinksArquivosNaProsa(host, { pastaConversa: pasta });
      return {
        host, dl, aberturas, pedidos, convertidos,
        chips: () => host.querySelectorAll('.n3a-arq-chip'),
        restaurar() {
          desligar();
          dl.restaurar();
          A.api.areas = orig.apiAreas;
          E.estado.areas = orig.areas;
          E.estado.areaAtiva = orig.ativa;
          E.estado.eu = orig.eu;
          host.remove();
        },
      };
    }

    test('resolverCaminhoEmArea marca o fallback pela pasta (porPasta) e não o resultado por área', () => {
      const porPasta = C.resolverCaminhoEmArea(`${PASTA}/src/chat/casca.ts`, [{ id: 'trabalho' }], 'trabalho', PASTA);
      assert.equal(porPasta.dentro, true);
      assert.equal(porPasta.porPasta, true);
      assert.equal(porPasta.caminhoRel, 'src/chat/casca.ts');
      const porArea = C.resolverCaminhoEmArea(`${PASTA}/src/chat/casca.ts`, [{ id: 'trabalho', caminho: '/srv/exemplo/areas/trabalho' }], 'trabalho', PASTA);
      assert.equal(porArea.porPasta, undefined);
      assert.equal(porArea.caminhoRel, 'produtos/bot/src/chat/casca.ts');
    });

    test('admin: Baixar busca as raízes uma vez e baixa pelo caminho a partir da raiz da área', async () => {
      const c = cenario({ papel: 'administrador' });
      try {
        assert.equal(c.convertidos, 2);
        const [chCasca, chEstilos] = c.chips();
        clicar(chCasca.querySelector('.n3a-arq-bt-baixar'));
        await esperar(() => c.dl.cliques.length === 1);
        assert.equal(c.pedidos.length, 1, 'busca GET /api/v1/areas uma vez');
        assert.equal(c.dl.cliques[0].download, 'casca.ts');
        assert.equal(
          c.dl.cliques[0].href,
          '/api/v1/areas/trabalho/arquivos/conteudo?caminho=produtos%2Fbot%2Fsrc%2Fchat%2Fcasca.ts',
        );
        assert.ok(E.estado.areas.some((a) => a.caminho === '/srv/exemplo/areas/trabalho'), 'raízes guardadas no estado');

        // Com as raízes no estado, o próximo clique resolve na hora, sem nova busca.
        clicar(chEstilos.querySelector('.n3a-arq-bt-baixar'));
        assert.equal(c.dl.cliques.length, 2);
        assert.equal(c.pedidos.length, 1);
        assert.equal(
          c.dl.cliques[1].href,
          '/api/v1/areas/trabalho/arquivos/conteudo?caminho=produtos%2Fbot%2Fsrc%2Fchat%2Festilos.ts',
        );

        clicar(chCasca.querySelector('.n3a-arq-bt-abrir'));
        assert.deepEqual(c.aberturas, [{ area: 'trabalho', caminho: 'produtos/bot/src/chat/casca.ts', linha: '40-105', modo: null }]);
      } finally {
        c.restaurar();
      }
    });

    test('admin: Abrir antes das raízes também espera a busca e abre o caminho certo', async () => {
      const c = cenario({ papel: 'administrador' });
      try {
        clicar(c.chips()[0].querySelector('.n3a-arq-bt-abrir'));
        await esperar(() => c.aberturas.length === 1);
        assert.equal(c.pedidos.length, 1);
        assert.deepEqual(c.aberturas[0], { area: 'trabalho', caminho: 'produtos/bot/src/chat/casca.ts', linha: '40-105', modo: null });
      } finally {
        c.restaurar();
      }
    });

    test('admin: caminho fora de toda área (pasta da conversa fora delas) não baixa nem abre', async () => {
      const c = cenario({
        papel: 'administrador',
        pasta: '/home/pessoa/wt',
        texto: 'Veja [notas.md](file:///home/pessoa/wt/sub/notas.md).',
      });
      try {
        assert.equal(c.convertidos, 1);
        clicar(c.chips()[0].querySelector('.n3a-arq-bt-baixar'));
        await esperar(() => c.pedidos.length === 1);
        await new Promise((r) => setTimeout(r, 20));
        assert.equal(c.dl.cliques.length, 0, 'sem download de caminho que não existe na área');
        assert.equal(c.aberturas.length, 0);
      } finally {
        c.restaurar();
      }
    });

    test('conta comum (sem raízes): segue o fallback pela pasta, sem buscar áreas', () => {
      const c = cenario({
        papel: 'membro',
        pasta: '/srv/exemplo/areas/trabalho',
        texto: 'Veja [casca.ts](file:///srv/exemplo/areas/trabalho/produtos/bot/src/chat/casca.ts).',
      });
      try {
        clicar(c.chips()[0].querySelector('.n3a-arq-bt-baixar'));
        assert.equal(c.pedidos.length, 0);
        assert.equal(c.dl.cliques.length, 1);
        assert.equal(
          c.dl.cliques[0].href,
          '/api/v1/areas/trabalho/arquivos/conteudo?caminho=produtos%2Fbot%2Fsrc%2Fchat%2Fcasca.ts',
        );
      } finally {
        c.restaurar();
      }
    });
  });

  test('main.js busca a raiz das áreas (GET /api/v1/areas) no início quando a conta é admin', () => {
    const src = readFileSync(new URL('../crates/servico/web/ativos/js/main.js', import.meta.url), 'utf8');
    assert.match(src, /if \(!inicial \|\| !estado\.areas\.length \|\| \(souAdmin\(\) && !estado\.areas\.some\(\(a\) => a\.caminho\)\)\) carregarAreas\(\);/);
  });

  test('raizes_nos: resolve caminho citado por sessão em outro nó e reavalia chip Fora da área após áreas chegarem', () => {
    const areasOrig = E.estado.areas;
    const areaAtivaOrig = E.estado.areaAtiva;
    const aberturas = [];
    const desligar = E.ouvir('arquivo:abrir', (x) => aberturas.push(x));

    const areasComNos = E.normalizarAreas([
      {
        id: 'trabalho',
        nome: 'Trabalho',
        caminho: '/srv/exemplo/areas/trabalho',
        raizes_nos: ['/workspaces/projeto-exemplo', '/srv/no-secundario/areas/trabalho', '/'],
      },
    ], 'trabalho');

    // Resolve diretamente contra raiz_no de outro nó (ex.: sessão em nó remoto) e ignora raiz bare "/"
    const resNo = C.resolverCaminhoEmArea(
      '/workspaces/projeto-exemplo/operacao/integracao/CONTRATO.md',
      areasComNos,
      'trabalho',
      '/workspaces/projeto-exemplo/produtos/servico-a',
    );
    assert.deepEqual(resNo, {
      dentro: true,
      areaId: 'trabalho',
      caminhoRel: 'operacao/integracao/CONTRATO.md',
      linha: null,
      nome: 'CONTRATO.md',
      caminhoCompleto: '/workspaces/projeto-exemplo/operacao/integracao/CONTRATO.md',
    });
    const resEtc = C.resolverCaminhoEmArea('/etc/passwd', areasComNos, 'trabalho');
    assert.equal(resEtc.dentro, false, 'raiz bare "/" em raizes_nos nunca libera o sistema inteiro');

    // Corrida de abertura direta: conversa renderiza antes de GET /api/v1/areas (sem caminho/raizes_nos)
    // com pasta em subpasta e arquivo irmão -> nasce "Fora da área", depois promove ao chegarem as áreas.
    E.estado.areas = E.normalizarAreas([{ id: 'trabalho', nome: 'Trabalho' }], 'trabalho');
    E.estado.areaAtiva = 'trabalho';
    const host = document.createElement('div');
    const prosa = document.createElement('div');
    prosa.className = 'prosa';
    F.renderizar(
      prosa,
      'Contrato em [CONTRATO.md](file:///workspaces/projeto-exemplo/operacao/integracao/CONTRATO.md) '
      + 'e `/workspaces/projeto-exemplo/operacao/integracao/CONTRATO.md`.',
    );
    host.append(prosa);
    document.body.append(host);

    const dl = mockDownloadBlob();
    try {
      const ctxConv = { pastaConversa: '/workspaces/projeto-exemplo/produtos/servico-a', areaAtiva: 'trabalho', no: 'no-remoto-1' };
      assert.equal(C.processarLinksArquivosNaProsa(host, ctxConv), 1);
      assert.ok(C.encurtarCaminhosNaProsa(host, ctxConv) >= 1);
      assert.ok(host.querySelector('.n3a-arq-chip.fora-area'), 'antes das raízes fica marcado Fora da área');
      assert.equal(host.querySelector('.n3a-arq-acoes'), null, 'code ainda sem ações antes das raízes');

      // Chega GET /api/v1/areas com caminho + raizes_nos
      E.estado.areas = areasComNos;
      assert.equal(C.processarLinksArquivosNaProsa(host, ctxConv), 1, 'chip Fora da área promovido para dentro da área');
      assert.equal(C.processarLinksArquivosNaProsa(host, ctxConv), 0, 'idempotente após promoção');
      assert.ok(C.encurtarCaminhosNaProsa(host, ctxConv) >= 1, 'code ganha ações inline após raízes');
      assert.equal(C.encurtarCaminhosNaProsa(host, ctxConv), 0, 'idempotente no code');

      const chip = host.querySelector('.n3a-arq-chip');
      assert.ok(chip && !chip.classList.contains('fora-area'));
      assert.equal(chip.getAttribute('data-area'), 'trabalho');
      assert.equal(chip.getAttribute('data-caminho'), 'operacao/integracao/CONTRATO.md');

      clicar(chip.querySelector('.n3a-arq-bt-abrir'));
      assert.deepEqual(aberturas[0], {
        area: 'trabalho',
        caminho: 'operacao/integracao/CONTRATO.md',
        linha: null,
        modo: 'previa',
        no: 'no-remoto-1',
      });
      clicar(chip.querySelector('.n3a-arq-bt-baixar'));
      assert.equal(dl.cliques.length, 1);
      assert.equal(dl.cliques[0].download, 'CONTRATO.md');
      assert.equal(
        dl.cliques[0].href,
        '/api/v1/areas/trabalho/arquivos/conteudo?caminho=operacao%2Fintegracao%2FCONTRATO.md&no=no-remoto-1',
      );
      const acoesCode = prosa.querySelector('.n3a-arq-acoes');
      assert.ok(acoesCode, 'ações inline adicionadas ao <code> promovido');
      clicar(acoesCode.querySelector('.n3a-arq-bt-baixar'));
      assert.equal(dl.cliques.length, 2);
      assert.equal(
        dl.cliques[1].href,
        '/api/v1/areas/trabalho/arquivos/conteudo?caminho=operacao%2Fintegracao%2FCONTRATO.md&no=no-remoto-1',
      );
    } finally {
      desligar();
      dl.restaurar();
      E.estado.areas = areasOrig;
      E.estado.areaAtiva = areaAtivaOrig;
      host.remove();
    }
  });
});

describe('3. VisualizadorArquivo: opc.modo e alternância Código | Markdown em texto', () => {
  test('modoInicialValido e alternância Código | Markdown em arquivo .txt e .md', async () => {
    const euOrig = E.estado.eu;
    const areaOrig = E.estado.areaAtiva;
    const origLer = A.api.arquivosTexto;

    E.estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa' };
    E.estado.areaAtiva = 'trabalho';
    A.api.arquivosTexto = async (_area, caminho) => ({
      dados: { ok: true, caminho, conteudo: '# Titulo\n\nCorpo', etag: '"e1"', tamanho: 16, truncado: false },
    });

    try {
      const boxMd = document.createElement('div');
      const visMd = new V.VisualizadorArquivo(boxMd, {
        area: 'trabalho',
        caminho: 'docs/leia.md',
        modo: 'codigo',
      });
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(visMd.modo, 'codigo', 'respeitou opc.modo="codigo" em .md');
      assert.ok(boxMd.querySelector('button[data-modo-vis="previa"]'), 'mantém data-modo-vis="previa"');
      assert.ok(boxMd.querySelector('button[data-modo-vis="codigo"]'), 'mantém data-modo-vis="codigo"');
      visMd.destruir();

      const boxTxt = document.createElement('div');
      const visTxt = new V.VisualizadorArquivo(boxTxt, {
        area: 'trabalho',
        caminho: 'notas.txt',
      });
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(visTxt.tipo, 'texto');
      assert.equal(visTxt.modo, 'codigo', 'padrão de texto segue código');
      const btMd = boxTxt.querySelector('button[data-modo-vis="previa"]');
      assert.ok(btMd && btMd.textContent === 'Markdown', 'botão Markdown presente em arquivo de texto');

      clicar(btMd);
      assert.equal(visTxt.modo, 'previa');
      assert.ok(boxTxt.querySelector('.md-doc') && boxTxt.querySelector('.md-doc').querySelector('h1'), 'renderizou texto como Markdown');
      visTxt.destruir();
    } finally {
      A.api.arquivosTexto = origLer;
      E.estado.eu = euOrig;
      E.estado.areaAtiva = areaOrig;
    }
  });
});

describe('4. F18: bloco markdown >= 4 linhas remove .com-linhas no modo Formatado e CSS usa grid-column / --f-mono', () => {
  test('alternar entre Formatado e Código atualiza .com-linhas no corpo e leitor-md.css corrige layout', async () => {
    const host = document.createElement('div');
    const prosa = document.createElement('div');
    prosa.className = 'prosa';
    F.renderizar(prosa, '```markdown\n# Linha 1\n\nLinha 2\nLinha 3\nLinha 4\n```');
    host.append(prosa);
    document.body.append(host);

    R.realcarBlocosNaConversa(host);
    const bloco = host.querySelector('.codigo-bloco');
    const corpo = bloco.querySelector('.cod-bloco-corpo');
    const btFmt = bloco.querySelector('button[data-acao="cod-md-formatado"]');
    const btCod = bloco.querySelector('button[data-acao="cod-md-codigo"]');
    assert.equal(corpo.classList.contains('com-linhas'), true, 'inicia com .com-linhas para >= 4 linhas');

    clicar(btFmt);
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(corpo.classList.contains('com-linhas'), false, 'remove .com-linhas em modo formatado');

    clicar(btCod);
    assert.equal(corpo.classList.contains('com-linhas'), true, 'restaura .com-linhas ao voltar para código');
    host.remove();

    const css = readFileSync(new URL('../crates/servico/web/ativos/css/lazy/leitor-md.css', import.meta.url), 'utf8');
    assert.match(css, /\.codigo-bloco\[data-md-modo="formatado"\]\s*\.cod-bloco-corpo\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)/);
    assert.match(css, /\.cod-md-formatado\s*\{[^}]*grid-column:\s*1\s*\/\s*-1/);
    assert.match(css, /var\(--f-mono\)/);
    assert.doesNotMatch(css, /var\(--mono\)/);
    assert.doesNotMatch(css, /\.n3a-arq-chip[^{]*\{[^}]*border-style:\s*dashed/);
    assert.doesNotMatch(css, /\.n3a-arq-(?:chip|selo)[^{]*\{[^}]*var\(--borda\)/);
  });
});
