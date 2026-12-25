// Tarefa 8 · leitura incremental de GET /api/orq/estado no portal (lazy/orq-delta.js, contrato da #2257):
// 304, `sem_mudancas`, delta (seções, removidas, alterados, removidos, ordem), `completo: true`, servidor
// antigo sem `versao`, troca de área/aba/busca, dessincronia, resposta fora de ordem e o redesenho da tela.
// O servidor destes testes é o porte do contrato em servidor-simulado/orq-estado.mjs.
// Rodar: node --test portal-testes/orq-estado-delta.test.mjs

import { test, describe, beforeEach, afterEach } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { instalarDomFalso } from './dom-falso.mjs';
import { criarEstadoIncremental } from './servidor-simulado/orq-estado.mjs';

const js = (p) => new URL(`../crates/servico/web/ativos/js/${p}`, import.meta.url);
const { api, ErroApi, definirReconexao } = await import(js('api.js'));
const { estado, ouvir, limparEstado, iniciarTrocaArea } = await import(js('estado.js'));
const { aplicarGlobal } = await import(js('main.js'));
const { aplicarDelta, esquecerEstados } = await import(js('lazy/orq-delta.js'));

const dormir = (ms) => new Promise((r) => setTimeout(r, ms));
const congelar = (x) => {
  if (x && typeof x === 'object' && !Object.isFrozen(x)) { Object.freeze(x); Object.values(x).forEach(congelar); }
  return x;
};
const semEnvelope = ({ agora, versao, completo, ...resto }) => resto;

const conversa = (id, titulo = `Conversa ${id}`) => ({ id, titulo, situacao: 'trabalhando', gasto: { tokens: id * 10 } });
const estadoInicial = () => ({
  area: 'trabalho',
  contagens: { abertas: 3, entregas_prontas: 1, duvidas_abertas: 2 },
  eu: { usuario: 'ana', modelo: 'jev', esforco: 'low' },
  roteador: { ligado: true, opcoes: { modelos: ['jev', 'opus'] } },
  conversas: [conversa(103), conversa(102), conversa(101)],
  itens: [{ id: 7, texto: 'Pedido 7', estado: 'pendente' }],
  entregas: [{ id: 50, estado: 'pronta', sha: 'a'.repeat(40) }],
  duvidas: [{ id: 21, pergunta: 'Pode subir?', estado: 'aberta' }, { id: 22, pergunta: 'Qual pasta?', estado: 'aberta' }],
  // corpo com peso: sem ele o delta passa de 80% do inteiro e o servidor manda tudo
  avisos: Array.from({ length: 40 }, (_, i) => ({ chave: `aviso-${i}`, texto: 'texto do aviso '.repeat(6) })),
});

/** Servidor em memória por trás do fetch; `modo`: 'novo' (contrato), 'etag' (antigo com ETag) ou 'cru' (antigo sem nada). */
function subirServidor(modo = 'novo') {
  let inc = criarEstadoIncremental();
  let relogio = 1_798_131_600_000;
  const s = {
    modo, valor: estadoInicial(), pedidos: [], desvios: [],
    reiniciar() { inc = criarEstadoIncremental(); },
    tipos: () => s.pedidos.map((p) => p.tipo),
  };
  const responder = (status, corpo, cab = {}) => new Response(status === 304 ? null : JSON.stringify(corpo), { status, headers: { ...(status === 304 ? {} : { 'content-type': 'application/json' }), ...cab } });
  s.fetch = async (url, op = {}) => {
    const u = new URL(String(url), 'http://x');
    if (u.pathname !== '/api/orq/estado') return responder(200, {});
    const q = (k) => u.searchParams.get(k);
    const p = { url: String(url), versao: q('versao'), modo: q('modo'), inm: op.headers['If-None-Match'] ?? null, area: q('area'), aba: q('aba'), busca: q('busca'), tipo: '' };
    s.pedidos.push(p);
    relogio += 1000;
    const valor = { agora: relogio, ...structuredClone(typeof s.valor === 'function' ? s.valor(p) : s.valor) };
    const normal = () => {
      if (s.modo === 'novo') {
        const r = inc.resolver({ chave: [p.area, p.aba, p.busca].join('\0'), valor, agora: relogio, ifNoneMatch: p.inm, versao: p.versao, modo: p.modo });
        p.tipo = r.status === 304 ? '304' : r.corpo.sem_mudancas ? 'sem_mudancas' : r.corpo.delta ? 'delta' : r.corpo.completo ? 'completo' : 'inteiro';
        p.bytes = r.corpo ? Buffer.byteLength(JSON.stringify(r.corpo)) : 0;
        return { status: r.status, corpo: r.corpo, cab: r.cab };
      }
      const etag = `W/"${createHash('sha256').update(JSON.stringify(s.valor)).digest('hex').slice(0, 16)}"`;
      if (s.modo === 'etag' && p.inm === etag) { p.tipo = '304'; return { status: 304, cab: { ETag: etag } }; }
      p.tipo = 'inteiro';
      return { status: 200, corpo: valor, cab: s.modo === 'etag' ? { ETag: etag } : {} };
    };
    const desvio = s.desvios.shift();
    const r = desvio ? await desvio({ p, op, normal }) : normal();
    return responder(r.status, r.corpo, r.cab);
  };
  globalThis.fetch = s.fetch;
  return s;
}

const fetchOrig = globalThis.fetch;
const ler = (...a) => api.orqEstado('trabalho', ...a).then((r) => r.dados);

beforeEach(() => { esquecerEstados(); definirReconexao({ recuoMs: [1, 1, 1], jitter: 0, prazoMs: 20 }); });
afterEach(() => { globalThis.fetch = fetchOrig; esquecerEstados(); definirReconexao(); });

describe('aplicarDelta · espelho de aplicar_delta_estado_orq', () => {
  test('exemplo do contrato: seções, alterados, removidos e ordem', () => {
    const base = congelar({
      versao: 'e1:9a3f10c2e8b4710d', agora: 1798131600000, area: 'trabalho',
      contagens: { abertas: 12, entregas_prontas: 9, duvidas_abertas: 3 },
      conversas: [{ id: 104100, titulo: 'velha' }, { id: 104827, titulo: 'servidor' }, { id: 104724, titulo: '@chefe', situacao: 'trabalhando' }],
      entregas: [{ id: 2257, estado: 'pronta' }], itens: [], duvidas: [],
    });
    const novo = aplicarDelta(base, {
      versao: 'e1:4c81b02f19d0aa7e', base_versao: 'e1:9a3f10c2e8b4710d', agora: 1798131630000, delta: true, sem_mudancas: false,
      secoes: { contagens: { abertas: 12, entregas_prontas: 10, duvidas_abertas: 3 } }, secoes_removidas: [],
      colecoes: {
        conversas: { alterados: [{ id: 104724, titulo: '@chefe · atualizado', situacao: 'trabalhando' }], removidos: [104100], ordem: [104724, 104827] },
        entregas: { alterados: [{ id: 2263, estado: 'pronta' }], removidos: [] },
      },
    });
    assert.deepEqual(novo, {
      versao: 'e1:4c81b02f19d0aa7e', agora: 1798131630000, area: 'trabalho',
      contagens: { abertas: 12, entregas_prontas: 10, duvidas_abertas: 3 },
      conversas: [{ id: 104724, titulo: '@chefe · atualizado', situacao: 'trabalhando' }, { id: 104827, titulo: 'servidor' }],
      entregas: [{ id: 2257, estado: 'pronta' }, { id: 2263, estado: 'pronta' }], itens: [], duvidas: [],
    });
    assert.equal(novo.conversas[1], base.conversas[1], 'o que não mudou é reaproveitado, sem cópia');
  });

  test('sem `ordem`: os antigos ficam onde estavam e os novos vão para o fim; partes vazias podem faltar', () => {
    const base = congelar({ versao: 'a', conversas: [conversa(1), conversa(2), conversa(3)], modo_fora: { ativo: true } });
    const novo = aplicarDelta(base, { versao: 'b', colecoes: { conversas: { alterados: [conversa(3, 'nova 3'), conversa(9)], removidos: [1] } }, secoes_removidas: ['modo_fora'] });
    assert.deepEqual(novo.conversas.map((c) => [c.id, c.titulo]), [[2, 'Conversa 2'], [3, 'nova 3'], [9, 'Conversa 9']]);
    assert.equal('modo_fora' in novo, false);
    assert.deepEqual(aplicarDelta(base, { versao: 'c' }), { ...base, versao: 'c', agora: undefined });
  });

  test('coleção que nasce, some ou deixa de ter id único vem inteira em `secoes`', () => {
    const base = congelar({ versao: 'a', itens: [{ id: 1 }], entregas: [{ id: 5 }] });
    assert.deepEqual(aplicarDelta(base, { versao: 'b', secoes: { duvidas: [{ id: 2 }], itens: [{ id: 1 }, { id: 1 }] }, secoes_removidas: ['entregas'] }),
      { versao: 'b', agora: undefined, itens: [{ id: 1 }, { id: 1 }], duvidas: [{ id: 2 }] });
    assert.deepEqual(aplicarDelta(congelar({ versao: 'a' }), { versao: 'b', colecoes: { itens: { alterados: [{ id: 3 }] } } }).itens, [{ id: 3 }], 'coleção que não existia aqui parte do vazio');
  });

  test('delta que não casa com a base devolve null (quem chama busca o estado inteiro)', () => {
    const base = congelar({ versao: 'a', conversas: [conversa(1), conversa(2)] });
    const d = (c) => aplicarDelta(base, { versao: 'b', colecoes: { conversas: c } });
    assert.equal(d({ removidos: [99] }), null, 'removido que não está aqui');
    assert.equal(d({ ordem: [2, 77] }), null, 'ordem com id desconhecido');
    assert.equal(d({ ordem: [2] }), null, 'ordem que esquece um item');
    assert.equal(d({ ordem: [2, 2] }), null, 'ordem com id repetido');
    assert.deepEqual(d({ ordem: [2, 1] }).conversas.map((c) => c.id), [2, 1]);
  });
});

describe('api.orqEstado · versão por combinação (area, aba, busca)', () => {
  test('1ª leitura pede o estado inteiro; a 2ª leva If-None-Match e ?versao=…&modo=delta e o 304 devolve o mesmo objeto', async () => {
    const s = subirServidor();
    const a = await ler();
    const b = await ler();
    assert.deepEqual(s.tipos(), ['inteiro', '304']);
    assert.deepEqual([s.pedidos[0].versao, s.pedidos[0].modo, s.pedidos[0].inm], [null, null, null]);
    assert.match(s.pedidos[1].versao, /^e1:[0-9a-f]{16}$/);
    assert.deepEqual([s.pedidos[1].modo, s.pedidos[1].inm], ['delta', `W/"${s.pedidos[1].versao}"`]);
    assert.equal(b, a, 'nada mudou: a mesma referência, para a tela saber que não precisa redesenhar');
    assert.deepEqual(semEnvelope(a), s.valor);
  });

  test('`sem_mudancas` (intermediário que tira o If-None-Match): mesmo objeto, só `agora` e `versao` andam', async () => {
    const s = subirServidor();
    const a = await ler();
    const antes = a.agora;
    s.desvios.push(({ p, normal }) => { p.inm = null; return normal(); });
    const b = await ler();
    assert.equal(s.tipos()[1], 'sem_mudancas');
    assert.equal(b, a);
    assert.ok(b.agora > antes, '`agora` atualizado');
    assert.deepEqual(semEnvelope(b), s.valor);
  });

  test('delta: item alterado, removido, novo, reordenado, seção mudada e seção removida chegam iguais ao servidor', async () => {
    const s = subirServidor();
    const a = await ler();
    s.valor.modo_fora = { ate: 1 };
    s.valor.contagens.abertas = 4;
    s.valor.conversas = [conversa(104), { ...conversa(101), titulo: 'mudou' }, conversa(103)];
    const b = await ler();
    delete s.valor.modo_fora;
    s.valor.entregas.push({ id: 51, estado: 'falhou', sha: 'b'.repeat(40) });
    const c = await ler();
    assert.deepEqual(s.tipos(), ['inteiro', 'delta', 'delta']);
    assert.notEqual(b, a);
    assert.deepEqual(b.conversas.map((x) => x.id), [104, 101, 103]);
    assert.deepEqual(semEnvelope(c), s.valor);
    assert.equal(s.pedidos[2].versao, b.versao, 'a versão do pedido é a do último estado remontado');
    assert.ok(s.pedidos[2].bytes * 10 < s.pedidos[0].bytes, `delta ${s.pedidos[2].bytes} B contra ${s.pedidos[0].bytes} B`);
  });

  test('versão que o servidor já esqueceu: `completo: true` troca o estado inteiro e o incremental segue dali', async () => {
    const s = subirServidor();
    await ler();
    s.reiniciar();
    s.valor.duvidas = [];
    const b = await ler();
    s.valor.duvidas = [{ id: 30, pergunta: 'E agora?', estado: 'aberta' }];
    const c = await ler();
    assert.deepEqual(s.tipos(), ['inteiro', 'completo', 'delta']);
    assert.deepEqual(b.duvidas, []);
    assert.equal('completo' in b, false, 'marca do envelope não vira dado');
    assert.deepEqual(semEnvelope(c), s.valor);
  });

  test('servidor antigo sem `versao`: segue por ETag, nunca manda ?versao= e troca o estado inteiro', async () => {
    const s = subirServidor('etag');
    const a = await ler();
    const b = await ler();
    s.valor.duvidas = [];
    const c = await ler();
    assert.deepEqual(s.tipos(), ['inteiro', '304', 'inteiro']);
    assert.ok(s.pedidos.every((p) => p.versao === null && p.modo === null));
    assert.equal(b, a);
    assert.deepEqual(c.duvidas, []);
    s.modo = 'cru';
    assert.notEqual(await ler(), c, 'sem ETag nem versao: sempre o estado inteiro, objeto novo');
    await ler();
    assert.deepEqual([s.tipos().at(-1), s.pedidos.at(-1).inm], ['inteiro', null]);
  });

  test('servidor trocado no meio da sessão (subida ou volta de versão): a tela segue nos dois sentidos', async () => {
    const s = subirServidor('etag');
    await ler();
    s.modo = 'novo';
    await ler(); // o ETag antigo não casa: inteiro, agora com versao
    s.valor.contagens.abertas = 9;
    assert.equal((await ler()).contagens.abertas, 9);
    s.modo = 'etag'; // voltou a versão: ignora ?versao= e manda tudo
    s.valor.contagens.abertas = 10;
    assert.equal((await ler()).contagens.abertas, 10);
    assert.equal((await ler()).contagens.abertas, 10);
    assert.deepEqual(s.tipos(), ['inteiro', 'inteiro', 'delta', 'inteiro', '304']);
    assert.equal(s.pedidos.at(-1).versao, null, 'resposta sem versao apaga a que havia');
  });

  test('aba e busca: cada combinação tem a própria versão e nenhuma vai no pedido da outra', async () => {
    const s = subirServidor();
    s.valor = (p) => ({ ...estadoInicial(), aba_carregada: p.aba, contagens: { abertas: (p.aba || '').length + (p.busca || '').length } });
    const a = await ler();
    const b = await ler('caixa');
    const c = await ler('caixa', 'nota');
    assert.deepEqual(s.tipos(), ['inteiro', 'inteiro', 'inteiro']);
    assert.ok(s.pedidos.every((p) => p.versao === null && p.inm === null), 'combinação nova não leva versão de outra');
    assert.deepEqual([a, b, c].map((x) => x.contagens.abertas), [0, 5, 9]);
    assert.deepEqual([await ler(), await ler('caixa'), await ler('caixa', 'nota')], [a, b, c]);
    assert.deepEqual(s.pedidos.slice(3).map((p) => p.versao), [a, b, c].map((x) => x.versao));
  });

  test('trocar de área ou sair esquece as versões: a leitura seguinte é inteira', async () => {
    const desfazer = instalarDomFalso();
    try {
      const s = subirServidor();
      const a = await ler();
      iniciarTrocaArea('outra');
      await api.orqEstado('outra');
      iniciarTrocaArea('trabalho');
      const b = await ler();
      limparEstado();
      await ler();
      assert.deepEqual(s.tipos(), ['inteiro', 'inteiro', 'inteiro', 'inteiro']);
      assert.ok(s.pedidos.every((p) => p.versao === null && p.inm === null));
      assert.notEqual(b, a);
    } finally { limparEstado(); desfazer(); }
  });

  test('resposta que estava a caminho quando a área trocou não fica guardada', async () => {
    const desfazer = instalarDomFalso();
    try {
      const s = subirServidor();
      await ler();
      let soltar;
      s.desvios.push(({ normal }) => new Promise((ok) => { soltar = () => ok(normal()); }));
      const voo = ler();
      iniciarTrocaArea('outra');
      soltar();
      await voo;
      await ler();
      assert.equal(s.pedidos.at(-1).versao, null);
    } finally { limparEstado(); desfazer(); }
  });

  test('erro do servidor: descarta a versão e a próxima leitura é inteira', async () => {
    const s = subirServidor();
    await ler();
    s.desvios.push(() => ({ status: 403, corpo: { ok: false, erro: { codigo: 'acesso.negado', mensagem: 'não' } } }));
    await assert.rejects(ler(), (e) => e instanceof ErroApi && e.status === 403);
    await ler();
    assert.equal(s.pedidos.length, 3, '403 não repete sozinho');
    assert.deepEqual([s.pedidos[2].versao, s.pedidos[2].inm, s.tipos()[2]], [null, null, 'inteiro']);
  });

  test('erro 500 ou 400 só do pedido incremental: refaz inteiro na hora, uma vez', async () => {
    for (const status of [500, 400]) {
      esquecerEstados();
      const s = subirServidor();
      await ler();
      s.valor.contagens.abertas = 5;
      const falha = () => ({ status, corpo: { erro: 'delta quebrado' } });
      s.desvios.push(falha);
      assert.equal((await ler()).contagens.abertas, 5);
      assert.deepEqual([s.pedidos.length, s.pedidos[2].versao], [3, null]);
      s.desvios.push(falha, falha);
      await assert.rejects(ler(), (e) => e.status === status);
      assert.equal(s.pedidos.length, 5, 'inteiro que também falha não vira laço');
    }
  });

  test('dessincronia (base trocada, ordem que não fecha, corpo torto): busca inteiro uma vez e acerta', async () => {
    const tortos = [
      (d) => ({ ...d, base_versao: 'e1:0000000000000000' }),
      (d) => ({ ...d, colecoes: { conversas: { ordem: [1, 2, 3] } } }),
      (d) => ({ ...d, colecoes: { conversas: { removidos: [999] } } }),
      (d) => ({ ...d, colecoes: { conversas: { alterados: [null] } } }),
      (d) => ({ ...d, colecoes: { conversas: null } }),
      (d) => ({ ...d, versao: undefined }),
    ];
    for (const [i, entortar] of tortos.entries()) {
      esquecerEstados();
      const s = subirServidor();
      await ler();
      s.valor.conversas[0].titulo = `mudou ${i}`;
      s.desvios.push(({ normal }) => { const r = normal(); return { ...r, corpo: entortar(r.corpo) }; });
      const b = await ler();
      assert.deepEqual(semEnvelope(b), s.valor, `caso ${i}`);
      assert.deepEqual([s.pedidos.length, s.pedidos[2].versao, s.pedidos[2].inm], [3, null, null], `caso ${i}`);
    }
  });

  test('servidor que insiste em mandar só a diferença a quem pediu tudo dá erro, sem laço e sem apagar a tela', async () => {
    const s = subirServidor();
    const a = await ler();
    const torto = ({ p }) => ({ status: 200, corpo: { delta: true, base_versao: 'x', versao: 'y', n: p.tipo } });
    s.desvios.push(torto, torto);
    await assert.rejects(ler(), (e) => e.codigo === 'estado.delta_sem_base');
    assert.equal(s.pedidos.length, 3);
    assert.deepEqual(semEnvelope(a), s.valor);
  });

  test('resposta atrasada não desfaz a mais nova', async () => {
    const s = subirServidor();
    await ler();
    s.valor.contagens.abertas = 1;
    let soltar;
    s.desvios.push(({ normal }) => { const r = normal(); return new Promise((ok) => { soltar = () => ok(r); }); });
    const lenta = ler();
    s.valor.contagens.abertas = 2;
    const nova = await ler();
    soltar();
    assert.equal(await lenta, nova, 'quem pediu antes recebe o estado mais novo');
    assert.equal((await ler()).contagens.abertas, 2);
    assert.equal(s.tipos().at(-1), '304');
  });

  test('marca que a tela faz no próprio objeto não entra na base: o delta seguinte traz o que o servidor diz', async () => {
    const s = subirServidor();
    const a = await ler();
    a.duvidas[0].respondida = true;
    a.duvidas[0].estado = 'respondida';
    a.eu.modelo = 'outro';
    a.conversas.length = 0;
    assert.equal((await ler()).duvidas[0].respondida, true, '304: a tela segue com a marca, como já seguia');
    s.valor.contagens.abertas += 1; // mudou outra coisa; a dúvida 21 segue aberta no servidor
    const b = await ler();
    assert.equal(s.tipos().at(-1), 'delta');
    assert.deepEqual(semEnvelope(b), s.valor);
  });

  test('`inteiro` (conferência antes de aprovar): sem versão nem ETag, mesmo com estado guardado', async () => {
    const s = subirServidor();
    await ler('subir');
    s.valor.entregas[0].sha = 'c'.repeat(40);
    const { dados } = await api.orqEstado('trabalho', 'subir', '', undefined, true);
    assert.deepEqual([s.pedidos[1].versao, s.pedidos[1].inm, s.tipos()[1]], [null, null, 'inteiro']);
    assert.equal(dados.entregas[0].sha, 'c'.repeat(40));
  });

  test('guarda poucas combinações: a mais antiga sai', async () => {
    const s = subirServidor();
    for (let i = 0; i < 9; i++) await ler('caixa', `b${i}`);
    await ler('caixa', 'b0');
    await ler('caixa', 'b8');
    assert.deepEqual(s.pedidos.slice(9).map((p) => Boolean(p.versao)), [false, true]);
  });

  test('a 1ª leitura da página sai na hora, sem esperar o módulo incremental', async () => {
    const outra = await import(`${js('api.js')}?pagina-nova`);
    const s = subirServidor();
    const p = outra.api.orqEstado('trabalho');
    assert.equal(s.pedidos.length, 1, 'o pedido parte no mesmo instante');
    assert.deepEqual(semEnvelope((await p).dados), s.valor);
    await outra.api.orqEstado('trabalho');
    assert.deepEqual(s.tipos(), ['inteiro', '304']);
  });
});

describe('nenhuma atualização se perde', () => {
  // gerador determinístico (mulberry32): a sequência que falhar se repete
  const sorteio = (semente) => () => {
    semente = (semente + 0x6d2b79f5) | 0;
    let t = Math.imul(semente ^ (semente >>> 15), 1 | semente);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };

  function mudarAlgo(v, rnd, prox) {
    const nome = ['conversas', 'itens', 'entregas', 'duvidas'][Math.floor(rnd() * 4)];
    const l = Array.isArray(v[nome]) ? v[nome] : (v[nome] = []);
    const i = Math.floor(rnd() * l.length);
    const acao = Math.floor(rnd() * 11);
    if (acao <= 1) l.splice(Math.floor(rnd() * (l.length + 1)), 0, { id: prox(), texto: `novo ${rnd()}` });
    else if (acao === 2 && l.length) l.splice(i, 1);
    else if (acao <= 4 && l.length) l[i] = { ...l[i], texto: `mudou ${rnd()}`, extra: { n: rnd() } };
    else if (acao === 5 && l.length) l.push(...l.splice(0, i));
    else if (acao === 6) v.contagens = { abertas: Math.floor(rnd() * 50) };
    else if (acao === 7) { if ('modo_fora' in v) delete v.modo_fora; else v.modo_fora = { ate: rnd() }; }
    else if (acao === 8 && l.length) l.push({ ...l[0] }); // id repetido: a coleção vira seção
    else if (acao === 9) { const vistos = new Set(); v[nome] = l.filter((x) => !vistos.has(x.id) && vistos.add(x.id)); }
    else if (acao === 10) delete v[nome];
  }

  test('900 passos sorteados, com telas marcando os objetos: o remontado é sempre igual ao do servidor', async () => {
    const tipos = {};
    for (const semente of [1, 2, 3]) {
      esquecerEstados();
      const s = subirServidor();
      const rnd = sorteio(semente);
      let id = 1000;
      let ultima = null;
      for (let passo = 0; passo < 300; passo++) {
        for (let k = Math.floor(rnd() * 3); k > 0; k--) mudarAlgo(s.valor, rnd, () => ++id);
        if (rnd() < 0.02) s.reiniciar();
        if (ultima && rnd() < 0.3) {
          if (ultima.duvidas?.[0]) ultima.duvidas[0].respondida = true;
          ultima.eu.modelo = 'marcado na tela';
          ultima.marcada = true;
        }
        const d = await ler();
        const p = s.pedidos.at(-1);
        tipos[p.tipo] = (tipos[p.tipo] || 0) + 1;
        if (p.tipo === '304') assert.equal(d, ultima, `semente ${semente} passo ${passo}: 304 devolve o mesmo objeto`);
        else assert.deepEqual(semEnvelope(d), s.valor, `semente ${semente} passo ${passo} (${p.tipo})`);
        ultima = d;
      }
      assert.equal(s.pedidos.length, 300, 'nenhuma dessincronia: uma leitura por passo');
    }
    assert.ok(tipos.delta > 400 && tipos['304'] > 100 && tipos.completo > 5, JSON.stringify(tipos));
  });
});

describe('main.js · carregarOrqEstado', () => {
  let desfazerDom;
  let n;
  let evento = 0;
  const desligar = [];
  const sse = async (nome = 'orq.atualizado') => {
    evento += 1;
    aplicarGlobal(nome, { evento_id: evento, nome, dados: {} });
    await dormir(330); // debounce de 250 ms do portal
  };
  beforeEach(() => {
    desfazerDom = instalarDomFalso();
    limparEstado();
    estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', capacidades: {} };
    estado.areaAtiva = 'trabalho';
    estado.maiorEventoGlobal = 0;
    evento = 0;
    n = { estado: 0, contador: 0 };
    desligar.push(ouvir('orq-estado', () => { n.estado += 1; }), ouvir('contador', () => { n.contador += 1; }));
  });
  afterEach(() => { desligar.splice(0).forEach((f) => f()); limparEstado(); desfazerDom(); });

  test('304 não redesenha nem recalcula nada; o que muda redesenha uma vez, com dúvidas e avisos em dia', async () => {
    const s = subirServidor();
    await sse();
    assert.deepEqual([n.estado, estado.orqDuvidas.length, estado.orqAvisos.length], [1, 2, 40]);
    const antes = { ...n };
    const mostrado = estado.orqEstado;
    await sse();
    assert.equal(s.tipos().at(-1), '304');
    assert.deepEqual(n, antes, '304: nenhum evento para as telas');
    assert.equal(estado.orqEstado, mostrado);
    s.valor.duvidas.push({ id: 23, pergunta: 'Nova?', estado: 'aberta' });
    await sse('subir.entrega');
    assert.deepEqual([s.tipos().at(-1), n.estado, n.contador], ['delta', antes.estado + 1, antes.contador + 1]);
    assert.deepEqual(estado.orqDuvidas.map((d) => d.id), [21, 22, 23]);
    assert.equal(estado.orqDuvidas, estado.orqEstado.duvidas);
  });

  test('outra tela trocou o estado mostrado (Caixa lê aba=caixa): o 304 da leitura geral devolve o dela e avisa', async () => {
    const s = subirServidor();
    await sse();
    const geral = estado.orqEstado;
    estado.orqEstado = (await api.orqEstado('trabalho', 'caixa')).dados;
    const antes = n.estado;
    await sse();
    assert.equal(s.tipos().at(-1), '304');
    assert.equal(estado.orqEstado, geral);
    assert.equal(n.estado, antes + 1);
  });

  test('outra tela leu a mesma combinação antes (Coordenação): a leitura geral ainda põe as dúvidas em dia', async () => {
    const s = subirServidor();
    await sse();
    s.valor.duvidas.push({ id: 23, pergunta: 'Nova?', estado: 'aberta' });
    estado.orqEstado = await ler(); // n3a-coordenacao.js troca só `orqEstado`
    assert.equal(estado.orqDuvidas.length, 2);
    await sse();
    assert.deepEqual([s.tipos().at(-1), estado.orqDuvidas.length], ['304', 3]);
  });

  test('leitura que falhou e voltou: `orqDisponivel` volta a valer e a tela é avisada', async () => {
    const s = subirServidor();
    await sse();
    s.desvios.push(() => ({ status: 501, corpo: { ok: false, erro: { codigo: 'indisponivel', mensagem: 'fora' } } }));
    await sse();
    assert.equal(estado.orqDisponivel, false);
    const antes = n.estado;
    await sse();
    assert.deepEqual([estado.orqDisponivel, n.estado, s.pedidos.at(-1).versao], [true, antes + 1, null]);
  });
});
