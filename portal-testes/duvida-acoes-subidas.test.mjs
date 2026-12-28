// Testes unitários: ações executáveis inline nas dúvidas (entregas, lotes, cautela e opção 1-clique).

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { estado, limparEstado } from '../crates/servico/web/ativos/js/estado.js';
import {
  coletarAcoesSubidasDaDuvida,
  resolverPlanoOpcaoDuvida,
  executarItemAcaoSubida,
  executarPlanoOpcaoDuvida,
  sincronizarAcoesNaDuvida,
} from '../crates/servico/web/ativos/js/lazy/n3a-duvida-acoes.js';
import { responderDuvidaNaTela } from '../crates/servico/web/ativos/js/lazy/n3a-duvida-conversa.js';

const DUVIDA_104939 = {
  id: 102901,
  conversa_id: 104939,
  pergunta: 'Seis subidas falharam: #2056, #2083, #2276, #2278, #2280 e #2285. No #2276 não mande de novo antes de conferir.',
  opcoes: [
    'Vou mandar de novo na aba Subir',
    'Antes, investigar por que a release não abre',
    'Deixa como está',
  ],
  acoes_subidas: [
    { tipo: 'entrega', id: 2278, produto: 'nerdofertas-mcp', branch: 'fix/mcp', sha: 'aaa1111111111', estado: 'falhou', acoes: ['subir_entrega', 'retirar_entrega'], cautela: false, nao_mexer: false, pode_executar: true },
    { tipo: 'entrega', id: 2280, produto: 'qualeletrica', branch: 'fix/qa', sha: 'bbb2222222222', estado: 'falhou', acoes: ['subir_entrega', 'retirar_entrega'], cautela: false, nao_mexer: false, pode_executar: true },
    { tipo: 'entrega', id: 2276, produto: 'cupons', branch: 'fix/cupom', sha: 'ccc3333333333', estado: 'falhou', acoes: ['subir_entrega', 'retirar_entrega'], cautela: true, nao_mexer: false, motivo_cautela: 'Cautela citada na dúvida — confira antes de enviar', pode_executar: true },
  ],
};

const DUVIDA_102880 = {
  id: 102880,
  conversa_id: 104939,
  pergunta: 'Os lotes #796 e #807 estão aprovados. Não mexa no #867.',
  opcoes: ['Cliquei em Mandar subir nos dois', 'Cliquei em Voltar lote', 'Deixa como está'],
  acoes_subidas: [
    { tipo: 'lote', id: 796, produto: 'historico-precos', estado: 'aprovada', entregas: [{ id: 2056 }], acoes: ['mandar_lote', 'voltar_lote'], cautela: false, nao_mexer: false, pode_executar: true },
    { tipo: 'lote', id: 807, produto: 'conta-do-afiliado', estado: 'aprovada', entregas: [{ id: 2083 }], acoes: ['mandar_lote', 'voltar_lote'], cautela: false, nao_mexer: false, pode_executar: true },
    { tipo: 'lote', id: 867, produto: 'corppane', estado: 'subindo', entregas: [{ id: 2290 }], acoes: [], cautela: true, nao_mexer: true, motivo_cautela: 'A dúvida orienta a não mexer neste item', pode_executar: true },
  ],
};

describe('Ações executáveis inline nas dúvidas (subidas e lotes)', () => {
  test('resolverPlanoOpcaoDuvida separa opções executáveis, exclui cautela/nao_mexer e ignora opções negativas', () => {
    limparEstado();
    estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };

    const pSubir = resolverPlanoOpcaoDuvida(DUVIDA_104939, 'Vou mandar de novo na aba Subir');
    assert.ok(pSubir, 'opção "Vou mandar de novo na aba Subir" resolve plano');
    assert.equal(pSubir.acao, 'subir');
    assert.deepEqual(pSubir.itens.map((x) => x.id), [2278, 2280], '#2276 com cautela fica de fora do lote automático');

    assert.equal(resolverPlanoOpcaoDuvida(DUVIDA_104939, 'Antes, investigar por que a release não abre'), null);
    assert.equal(resolverPlanoOpcaoDuvida(DUVIDA_104939, 'Deixa como está'), null);

    const pLotes = resolverPlanoOpcaoDuvida(DUVIDA_102880, 'Cliquei em Mandar subir nos dois');
    assert.deepEqual(pLotes.itens.map((x) => x.id), [796, 807], '#867 (nao_mexer) fica de fora');

    const pVoltar = resolverPlanoOpcaoDuvida(DUVIDA_102880, 'Cliquei em Voltar lote');
    assert.equal(pVoltar.acao, 'voltar_lote');
    assert.deepEqual(pVoltar.itens.map((x) => x.id), [796, 807]);
    limparEstado();
  });

  test('executarPlanoOpcaoDuvida aprova+manda cada entrega segura e responde a dúvida com recibo citando cautela mantida', async () => {
    limparEstado();
    estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
    const chamadas = [];
    let seqLote = 900;
    const chamarMock = async (caminho, opts = {}) => {
      chamadas.push({ caminho, metodo: opts.metodo, corpo: opts.corpo });
      if (caminho === '/api/orq/subidas/lotes/aprovar') {
        seqLote += 1;
        return { dados: { ok: true, lote_id: seqLote } };
      }
      return { dados: { ok: true } };
    };

    const duv = structuredClone(DUVIDA_104939);
    const plano = resolverPlanoOpcaoDuvida(duv, 'Vou mandar de novo na aba Subir');
    const res = await executarPlanoOpcaoDuvida(duv, plano, 'Vou mandar de novo na aba Subir', {
      preferirV1: false,
      chamarImpl: chamarMock,
    });

    assert.equal(res.ok, true);
    assert.equal(res.duvidaRespondida, true);
    assert.equal(duv.respondida, true);
    assert.deepEqual(chamadas.map((c) => c.caminho), [
      '/api/orq/subidas/lotes/aprovar',
      '/api/orq/subidas/lotes/901/mandar',
      '/api/orq/subidas/lotes/aprovar',
      '/api/orq/subidas/lotes/902/mandar',
      '/api/orq/duvidas/102901/responder',
    ]);
    assert.deepEqual(chamadas[0].corpo.entregas, [2278]);
    assert.equal(chamadas[0].corpo.commit_confirmado, 'aaa1111111111');
    assert.match(chamadas[4].corpo.resposta, /#2278/);
    assert.match(chamadas[4].corpo.resposta, /#2280/);
    assert.match(chamadas[4].corpo.resposta, /Mantidos sem envio \(cautela\): #2276/);

    // Estado local agora marca 2278 e 2280 como subindo (sem novas ações)
    const itensDepois = coletarAcoesSubidasDaDuvida(duv);
    assert.equal(itensDepois.find((x) => x.id === 2278).estado, 'subindo');
    assert.equal(itensDepois.find((x) => x.id === 2276).estado, 'falhou');
    limparEstado();
  });

  test('falha parcial em uma entrega NÃO fecha a dúvida em falso', async () => {
    limparEstado();
    estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
    const chamadas = [];
    const chamarMock = async (caminho) => {
      chamadas.push(caminho);
      if (caminho.includes('/lotes/807/mandar')) throw new Error('Produto ocupado');
      return { dados: { ok: true } };
    };

    const duv = structuredClone(DUVIDA_102880);
    const plano = resolverPlanoOpcaoDuvida(duv, 'Cliquei em Mandar subir nos dois');
    const res = await executarPlanoOpcaoDuvida(duv, plano, 'Cliquei em Mandar subir nos dois', {
      preferirV1: false,
      chamarImpl: chamarMock,
    });

    assert.equal(res.ok, false);
    assert.equal(res.duvidaRespondida, false);
    assert.equal(duv.respondida, undefined);
    assert.equal(res.sucessos.length, 1);
    assert.equal(res.falhas.length, 1);
    assert.ok(!chamadas.some((c) => c.includes('/responder')), 'não responde a dúvida quando há falha');
    limparEstado();
  });

  test('sincronizarAcoesNaDuvida desenha bloco com botões 1-clique, botão de lote e respeita nao_mexer/cautela', () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      const art = document.createElement('article');
      art.className = 'cartao permissao duvida';
      const perg = document.createElement('div');
      perg.className = 'duv-pergunta';
      art.append(perg);
      document.body.append(art);

      const n = sincronizarAcoesNaDuvida(art, structuredClone(DUVIDA_102880), {});
      assert.equal(n, 3);
      assert.ok(art.querySelector('[data-n3a-acoes-subidas="1"]'));
      assert.ok(art.querySelector('[data-acao="duvida-subidas-todas"]'));
      const card796 = art.querySelector('[data-duvida-subida="lote:796"]');
      const card867 = art.querySelector('[data-duvida-subida="lote:867"]');
      assert.ok(card796.querySelector('[data-subida-acao="mandar_lote"]'));
      assert.ok(card796.querySelector('[data-subida-acao="voltar_lote"]'));
      assert.equal(card867.querySelector('[data-acao="duvida-subida-exec"]'), null, 'item nao_mexer não recebe botão executável');
    } finally {
      limparEstado();
      des();
    }
  });

  test('executarItemAcaoSubida suporta retirar_entrega, voltar_lote e subir_entrega via dona', async () => {
    limparEstado();
    const rotas = [];
    const chamarMock = async (caminho) => { rotas.push(caminho); return { dados: { ok: true } }; };
    const r1 = await executarItemAcaoSubida({ tipo: 'entrega', id: 2278, produto: 'mcp', acoes: ['retirar_entrega'] }, 'retirar_entrega', { chamarImpl: chamarMock });
    const r2 = await executarItemAcaoSubida({ tipo: 'lote', id: 796, produto: 'hp', acoes: ['voltar_lote'] }, 'voltar_lote', { chamarImpl: chamarMock });
    const r3 = await executarItemAcaoSubida({ tipo: 'entrega', id: 2047, produto: 'painel', sha: '68f211c59b', sobe: 'dona', acoes: ['subir_entrega'] }, 'subir_entrega', { chamarImpl: chamarMock });
    assert.equal(r1.estado, 'retirada');
    assert.equal(r2.estado, 'pronta');
    assert.equal(r3.estado, 'subindo');
    assert.deepEqual(rotas, ['/api/orq/subidas/entregas/2278/retirar', '/api/orq/subidas/lotes/796/voltar', '/api/orq/subidas/entregas/2047/aprovar']);
    limparEstado();
  });

  test('responderDuvidaNaTela na conversa executa plano de subida quando a opção escolhida é executável', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    globalThis.fetch = async (url, init = {}) => {
      chamadas.push({ url: String(url), method: init.method || 'GET', body: init.body ? JSON.parse(init.body) : null });
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      const duv = structuredClone(DUVIDA_102880);
      let refez = 0;
      await responderDuvidaNaTela(duv, 'Cliquei em Mandar subir nos dois', () => { refez++; });
      assert.equal(duv.respondida, true);
      assert.ok(refez >= 2);
      assert.deepEqual(chamadas.map((c) => new URL(c.url, 'http://local').pathname), [
        '/api/orq/subidas/lotes/796/mandar',
        '/api/orq/subidas/lotes/807/mandar',
        '/api/orq/duvidas/102880/responder',
      ]);
    } finally {
      limparEstado();
      globalThis.fetch = fetchOrig;
      des();
    }
  });

  test('#103065: extrai nome limpo sem aspas/ponto final, liga script C6 (/api/v1/agenda/scripts) e aceita estado já ligado', async () => {
    limparEstado();
    estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
    const duv103065 = {
      id: 103065,
      pergunta: 'Como ligar a primeira: Mais › Agendados › aba Rotinas › "Moderação de comentários".',
      opcoes: ['Liguei a moderação; prepara as outras duas (recomendado)'],
    };
    const plano = resolverPlanoOpcaoDuvida(duv103065, 'Liguei a moderação; prepara as outras duas (recomendado)');
    assert.ok(plano, 'deve detectar ação de rotina');
    assert.equal(plano.acao, 'rotina_ligar');
    assert.equal(plano.itens[0].nome, 'Moderação de comentários');

    const chamadas = [];
    let ligada = false;
    const chamarMock = async (caminho, opts = {}) => {
      chamadas.push({ caminho, metodo: opts.metodo || 'GET' });
      if (caminho === '/api/v1/agenda/scripts') {
        return { dados: { scripts: [{ id: 'migrs_1ac038c4', slug: 'so-moderacao-comentarios', nome: 'Moderação de comentários', ligada, etag: 'et-1' }] } };
      }
      if (caminho === '/api/v1/agenda/rotinas') return { dados: { rotinas: [] } };
      if (caminho.includes('/ligar')) { ligada = true; return { dados: { ok: true } }; }
      return { dados: { ok: true } };
    };

    const r1 = await executarPlanoOpcaoDuvida(duv103065, plano, 'Liguei a moderação; prepara as outras duas (recomendado)', { chamarImpl: chamarMock });
    assert.equal(r1.ok, true);
    assert.equal(r1.duvidaRespondida, true);
    assert.ok(chamadas.some((c) => c.caminho === '/api/v1/agenda/scripts/migrs_1ac038c4/ligar?etag_base=et-1' && c.metodo === 'POST'));

    // Segunda vez com rotina já ligada: sucesso idempotente sem chamar /ligar de novo
    chamadas.length = 0;
    const r2 = await executarPlanoOpcaoDuvida({ ...duv103065 }, plano, 'Liguei a moderação; prepara as outras duas (recomendado)', { chamarImpl: chamarMock });
    assert.equal(r2.ok, true);
    assert.match(r2.sucessos[0], /já estava ligada/);
    assert.ok(!chamadas.some((c) => c.caminho.includes('/ligar')));
    limparEstado();
  });

  test('falha de rotina exibe mensagem real (não genérico Algo deu errado) e texto livre (executarAcao:false) não dispara interceptor', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    globalThis.fetch = async (url, init = {}) => {
      chamadas.push({ url: String(url), method: init.method || 'GET' });
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      const duv = {
        id: 103065,
        pergunta: 'Como ligar: Mais › Agendados › aba Rotinas › "Rotina Inexistente".',
        opcoes: ['Liguei a rotina'],
      };
      const plano = resolverPlanoOpcaoDuvida(duv, 'Liguei a rotina');
      const rErro = await executarPlanoOpcaoDuvida(duv, plano, 'Liguei a rotina', {
        chamarImpl: async () => ({ dados: { scripts: [], rotinas: [] } }),
      });
      assert.equal(rErro.ok, false);
      assert.match(rErro.falhas[0], /Rotina Inexistente não encontrada/);
      assert.doesNotMatch(rErro.falhas[0], /Algo deu errado/);

      // Texto livre igual ao rótulo da opção com executarAcao:false envia direto sem interceptar
      await responderDuvidaNaTela(duv, 'Liguei a rotina', () => {}, { executarAcao: false });
      assert.equal(duv.respondida, true);
      assert.deepEqual(chamadas.map((c) => new URL(c.url, 'http://local').pathname), [
        '/api/orq/duvidas/103065/responder',
      ]);
    } finally {
      limparEstado();
      globalThis.fetch = fetchOrig;
      des();
    }
  });

  test('dúvida pedindo aprovação de rotina na Agenda (#103178) executa POST /api/orq/rotinas-so/:id/aprovar com CAS e responde a dúvida', async () => {
    limparEstado();
    estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
    const duv103178 = {
      id: 103178,
      pergunta: 'A rotina do Melhores Tech ainda está desligada.\nOnde: Agenda › Rotinas › grupo "Sites & Portais" › cartão "Melhores Tech: posts novos (roda em conversa)" › Aprovar.',
      opcoes: [
        'Cliquei em Aprovar lá na Agenda agora',
        'Deixa desligada por enquanto',
      ],
    };
    const planoOk = resolverPlanoOpcaoDuvida(duv103178, 'Cliquei em Aprovar lá na Agenda agora');
    assert.ok(planoOk, 'deve detectar plano rotina_aprovar');
    assert.equal(planoOk.acao, 'rotina_aprovar');
    assert.equal(planoOk.itens[0].nome, 'Melhores Tech: posts novos (roda em conversa)');
    assert.equal(resolverPlanoOpcaoDuvida(duv103178, 'Deixa desligada por enquanto'), null);

    const chamadas = [];
    let pendente = true;
    const chamarMock = async (caminho, opts = {}) => {
      chamadas.push({ caminho, metodo: opts.metodo || 'GET', corpo: opts.corpo });
      if (caminho === '/api/orq/rotinas-so') {
        return {
          dados: {
            rotinas: [{
              id: 134,
              slug: 'melhores-tech-posts',
              nome: 'Melhores Tech: posts novos (roda em conversa)',
              situacao: pendente ? 'pendente' : 'ativa',
              ligada: !pendente,
              hash_revisao: 'hr-134',
              atualizado_em: 1798450000000,
            }],
          },
        };
      }
      if (caminho === '/api/orq/rotinas-so/134/aprovar') {
        pendente = false;
        return { dados: { ok: true, ligada: true } };
      }
      return { dados: { ok: true } };
    };

    const res = await executarPlanoOpcaoDuvida(duv103178, planoOk, 'Cliquei em Aprovar lá na Agenda agora', { chamarImpl: chamarMock });
    assert.equal(res.ok, true);
    assert.equal(res.duvidaRespondida, true);
    const aprovarCall = chamadas.find((c) => c.caminho === '/api/orq/rotinas-so/134/aprovar');
    assert.ok(aprovarCall, 'deve chamar POST /api/orq/rotinas-so/134/aprovar');
    assert.equal(aprovarCall.metodo, 'POST');
    assert.deepEqual(aprovarCall.corpo, {
      ligar: true,
      hash_revisao: 'hr-134',
      esperado_atualizado_em: 1798450000000,
    });
    assert.ok(chamadas.some((c) => c.caminho === '/api/orq/duvidas/103178/responder'));
    limparEstado();
  });
});
