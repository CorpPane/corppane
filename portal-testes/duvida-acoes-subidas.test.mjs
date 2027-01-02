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
      if (caminho.startsWith('/api/v1/agenda/scripts') && (opts.metodo || 'GET') === 'GET') {
        return { dados: { scripts: [{ id: 'migrs_1ac038c4', slug: 'so-moderacao-comentarios', nome: 'Moderação de comentários', ligada, etag: 'et-1' }] } };
      }
      if (caminho.startsWith('/api/v1/agenda/rotinas') && (opts.metodo || 'GET') === 'GET') return { dados: { rotinas: [] } };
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

  test('#103452: opção recomendada com "(manter só nos timers...)" pausa todos os 4 scripts; opção 2 pausa só os 2 citados; opção de migrar fica sem execução automática', async () => {
    limparEstado();
    estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
    const duv103452 = {
      id: 103452,
      pergunta: [
        '**Os backups reais estão verdes e rodaram com sucesso hoje (`31/12`).**',
        '1. **`backup-postgres-cruzado`** — em alarme hoje.',
        '2. **`securo-backup`** — em alarme hoje.',
        '3. **`so-walg-painel-ensaio`** — vai falhar amanhã.',
        '4. **`vigia-index-lock`** — duplicado a cada min com `corppane-ops-vigia-index-lock.timer`.',
        '**Ação:** em **Agenda › Rotinas**, desligar esses 4 itens duplicados.',
      ].join('\n'),
      opcoes: [
        '(Recomendado) Desliguei os 4 duplicados na Agenda do CorpPane (manter só nos timers corppane-ops-*)',
        'Desliguei só os 2 em alarme (backup-postgres-cruzado e securo-backup)',
        'Migrar securo-backup pro CorpPane sem sudo (estilo crawlseo-backup) e desligar os outros 3',
        'Manter como está por enquanto',
      ],
    };

    const p1 = resolverPlanoOpcaoDuvida(duv103452, duv103452.opcoes[0]);
    assert.ok(p1, 'opção 1 recomendada deve ser executável');
    assert.equal(p1.acao, 'rotina_pausar');
    assert.deepEqual(p1.itens.map((x) => x.slug), [
      'backup-postgres-cruzado',
      'securo-backup',
      'so-walg-painel-ensaio',
      'vigia-index-lock',
    ]);

    const p2 = resolverPlanoOpcaoDuvida(duv103452, duv103452.opcoes[1]);
    assert.ok(p2, 'opção 2 deve ser executável apenas para os 2 alvos citados');
    assert.equal(p2.acao, 'rotina_pausar');
    assert.deepEqual(p2.itens.map((x) => x.slug), [
      'backup-postgres-cruzado',
      'securo-backup',
    ]);

    assert.equal(resolverPlanoOpcaoDuvida(duv103452, duv103452.opcoes[2]), null, 'opção mista com migração não deve executar parcialmente');
    assert.equal(resolverPlanoOpcaoDuvida(duv103452, duv103452.opcoes[3]), null, 'manter como está não deve executar');

    const pausados = [];
    const scripts = [
      { id: 'migrs_1', slug: 'backup-postgres-cruzado', nome: 'Backup cruzado', ligada: true, etag: 'e1' },
      { id: 'migrs_2', slug: 'securo-backup', nome: 'Backup do Securo', ligada: true, etag: 'e2' },
      { id: 'migrs_3', slug: 'so-walg-painel-ensaio', nome: 'Ensaio WAL-G', ligada: true, etag: 'e3' },
      { id: 'migrs_4', slug: 'vigia-index-lock', nome: 'Vigia index.lock', ligada: true, etag: 'e4' },
    ];
    const chamarMock = async (caminho, opts = {}) => {
      if (caminho.startsWith('/api/v1/agenda/scripts') && opts.metodo === 'GET') {
        assert.match(caminho, /limite=200/, 'deve pedir limite=200 para não cortar após 50 scripts');
        return { dados: { scripts } };
      }
      if (caminho.startsWith('/api/v1/agenda/rotinas') && opts.metodo === 'GET') {
        return { dados: { rotinas: [] } };
      }
      if (caminho.includes('/pausar')) {
        pausados.push(caminho);
        return { dados: { ok: true } };
      }
      return { dados: { ok: true } };
    };

    const res = await executarPlanoOpcaoDuvida({ ...duv103452 }, p1, duv103452.opcoes[0], { chamarImpl: chamarMock });
    assert.equal(res.ok, true);
    assert.equal(res.duvidaRespondida, true);
    assert.deepEqual(pausados, [
      '/api/v1/agenda/scripts/migrs_1/pausar?etag_base=e1',
      '/api/v1/agenda/scripts/migrs_2/pausar?etag_base=e2',
      '/api/v1/agenda/scripts/migrs_3/pausar?etag_base=e3',
      '/api/v1/agenda/scripts/migrs_4/pausar?etag_base=e4',
    ]);
    limparEstado();
  });

  test('#103581: opções mistas (Aprovar N3 + pausar Worker), ações opostas (ligar+pausar) e alvos não-rotina não viram rotina_pausar automático', () => {
    limparEstado();
    estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
    const duv103581 = {
      id: 103581,
      pergunta: [
        'Rotinas — exige Passkey N3 em Agenda › aprovar em lote:',
        '6 prioritárias: so-vigia-saude, so-latencia, so-latencia-diario, orquestrador-backup-r2, crawlseo-backup, so-nota-backup-confere.',
        '+10 ativas em 31/12: so-fiscal-subidas, limpa-disco-vps, so-seguranca-ronda, so-vigia-feed, so-crawlseo-analisar, crawlseo-sync-gsc, so-actions-cota, so-produtos-fetch, so-wiki-coletor, so-wiki-lint-semanal.',
        'Bot de cupom Amazon (Worker 32a7f877): 97,8% bloqueadas.',
      ].join('\n'),
      opcoes: [
        'Aprovar N3 (6 prioritárias + 10 ativas de 31/12) e pausar/aposentar o Worker amazon-cupom-bot',
        'Pausar o Worker amazon-cupom-bot',
        'Pausar amazon-cupom-bot',
        'Worker amazon-cupom-bot: pausar',
        'Desligar a rotina so-vigia-saude e pausar o Worker amazon-cupom-bot',
        'Ligar so-vigia-saude e pausar so-latencia',
        'Aprovar N3 as 6 prioritárias e pausar as 9 encerradas',
        'Pausar e remover a rotina so-latencia',
        'Pausar só a rotina so-latencia',
      ],
    };

    for (let i = 0; i < 8; i++) {
      assert.equal(
        resolverPlanoOpcaoDuvida(duv103581, duv103581.opcoes[i]),
        null,
        `opção [${i}] "${duv103581.opcoes[i]}" não pode virar execução automática de rotina`,
      );
    }

    // Opção simples e inequívoca de pausar uma rotina específica da pergunta continua funcionando
    const pValida = resolverPlanoOpcaoDuvida(duv103581, duv103581.opcoes[8]);
    assert.ok(pValida, 'pausar rotina específica sem conflito continua executável');
    assert.equal(pValida.acao, 'rotina_pausar');
    assert.deepEqual(pValida.itens.map((x) => x.slug), ['so-latencia']);

    // Cron de Worker citado na pergunta com menção a outra rotina não deve virar rotina_editar
    const duvCronWorker = {
      id: 103599,
      pergunta: 'Rotina so-vigia-saude ok. Worker amazon-cupom-bot roda em */5 * * * *.',
      opcoes: [
        'Alterar o cron do Worker amazon-cupom-bot para */15 * * * *',
        'Alterar o cron da rotina so-vigia-saude para */30 * * * *',
      ],
    };
    assert.equal(resolverPlanoOpcaoDuvida(duvCronWorker, duvCronWorker.opcoes[0]), null);
    const pCronValido = resolverPlanoOpcaoDuvida(duvCronWorker, duvCronWorker.opcoes[1]);
    assert.ok(pCronValido);
    assert.equal(pCronValido.acao, 'rotina_editar');
    assert.equal(pCronValido.itens[0].slug, 'so-vigia-saude');
    assert.equal(pCronValido.itens[0].cron, '*/30 * * * *');
    limparEstado();
  });

  test('#103630: "(branch so-infra)" não vira slug de rotina e pausa todas as 5 rotinas do loop', () => {
    limparEstado();
    estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
    const duv103630 = {
      id: 103630,
      pergunta: [
        'Duplicado na Agenda: envio-github foi reativado. Outros 4 scripts (backup-postgres-cruzado, securo-backup, so-walg-painel-ensaio, vigia-index-lock) voltaram ligada=1.',
        'for s in envio-github backup-postgres-cruzado securo-backup so-walg-painel-ensaio vigia-index-lock; do sudo -u corppane-prod /opt/corppane/atual/servico operar rotina pausar --slug "$s"; done',
        'Posso pôr .secrets/nb-4070-hp-leitura.env no .gitignore em branch so-infra?',
      ].join('\n'),
      opcoes: [
        'Pausei os 5 duplicados na Agenda + pode pôr .secrets/nb-4070-hp-leitura.env no .gitignore (branch so-infra)',
        'Pausei os 5 duplicados na Agenda + liberar chmod g+r em .secrets/nb-4070-hp-leitura.env',
      ],
    };

    const p1 = resolverPlanoOpcaoDuvida(duv103630, duv103630.opcoes[0]);
    assert.ok(p1, 'opção 1 deve resolver rotina_pausar das 5 rotinas reais');
    assert.equal(p1.acao, 'rotina_pausar');
    assert.deepEqual(p1.itens.map((x) => x.slug), [
      'envio-github',
      'backup-postgres-cruzado',
      'securo-backup',
      'so-walg-painel-ensaio',
      'vigia-index-lock',
    ]);
    assert.ok(!p1.itens.some((x) => x.slug === 'so-infra'), 'branch so-infra nunca pode virar rotina');
    limparEstado();
  });
});
