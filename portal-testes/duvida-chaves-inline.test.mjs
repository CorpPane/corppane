// Testes unitários: campo inline de credencial/chave direto no cartão da Dúvida.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { h } from '../crates/servico/web/ativos/js/dom.js';
import { estado, limparEstado } from '../crates/servico/web/ativos/js/estado.js';
import {
  combinarPedidosComDuvida,
  detectarCredencialNoTexto,
  extrairAlvosSugeridos,
  sincronizarChavesNaDuvida,
  limparCacheDuvidaChaves,
} from '../crates/servico/web/ativos/js/lazy/n3a-duvida-chaves.js';

const DUVIDA_103029 = {
  id: 103029,
  conversa_id: 105190,
  estado: 'aberta',
  pergunta: [
    'Para subir, faltam duas coisas:',
    '1. Chave de teste. Abra https://dashboard.stripe.com/test/apikeys, copie a chave secreta (começa com sk_test_) e cole no pedido NOTA_STRIPE_TEST_SECRET_KEY, na tela de chaves daqui, com destino https://api.stripe.com.',
    '2. Lembrete de teste grátis em https://dashboard.stripe.com/settings/billing/automatic.',
  ].join('\n'),
};

const PEDIDO_STRIPE = {
  id: 'pch_1e390644fe0d0ec0c2942fdacedea414',
  sessao_id: 'conversa:105190',
  nome: 'NOTA_STRIPE_TEST_SECRET_KEY',
  servico: 'Stripe do Nota do Afiliado (modo de teste)',
  pra: 'Ensaiar a cobrança no modo de teste. Destino a liberar: https://api.stripe.com',
  onde: 'https://dashboard.stripe.com/test/apikeys',
  app_slug: null,
  estado: 'pendente',
};

const COFRES_INFO = {
  preferidoId: 'cfr_pessoal',
  lista: [
    { id: 'cfr_pessoal', nome: 'Cofre local', provedor: 'local_hkdf', escopo: 'pessoal' },
    { id: 'cfr_proton', nome: 'Proton Pass', provedor: 'proton_pass', escopo: 'time' },
  ],
};

describe('Credencial inline dentro do cartão da Dúvida', () => {
  test('extrairAlvosSugeridos pega destino de API e ignora painéis/onde', () => {
    const alvos = extrairAlvosSugeridos(
      `${PEDIDO_STRIPE.pra}\n${DUVIDA_103029.pergunta}`,
      [PEDIDO_STRIPE.onde],
    );
    assert.deepEqual(alvos, ['https://api.stripe.com']);
  });

  test('combinarPedidosComDuvida casa por conversa_id ou nome (mesmo sem underscore) e ignora resolvidos', () => {
    const porSessao = combinarPedidosComDuvida(DUVIDA_103029, [PEDIDO_STRIPE]);
    assert.equal(porSessao.length, 1);
    assert.equal(porSessao[0].id, PEDIDO_STRIPE.id);

    const semSub = {
      id: 999,
      conversa_id: 99999,
      pergunta: 'Cole no pedido NOTASTRIPETESTSECRETKEY com destino https://api.stripe.com',
    };
    const porNome = combinarPedidosComDuvida(semSub, [PEDIDO_STRIPE]);
    assert.equal(porNome.length, 1);

    const jaGuardada = { ...PEDIDO_STRIPE, estado: 'guardada' };
    assert.equal(combinarPedidosComDuvida(DUVIDA_103029, [jaGuardada]).length, 0);
  });

  test('detectarCredencialNoTexto reconhece pedido de chave e não gera falso positivo em dúvida comum', () => {
    const det = detectarCredencialNoTexto(DUVIDA_103029);
    assert.ok(det);
    assert.equal(det.nomeSugerido, 'NOTA_STRIPE_TEST_SECRET_KEY');
    assert.deepEqual(det.alvos, ['https://api.stripe.com']);
    assert.equal(det.onde, 'https://dashboard.stripe.com/test/apikeys');

    const comum = {
      id: 103047,
      conversa_id: 105140,
      pergunta: 'Posso fazer um conserto no CorpPane para ele não cair quando as conversas enchem a CPU?',
    };
    assert.equal(detectarCredencialNoTexto(comum), null);

    const falsoPositivo1 = {
      id: 103060,
      conversa_id: 105140,
      pergunta: 'O motor perdeu uma credencial temporária e registrou aviso de segredos nos registros.',
    };
    assert.equal(detectarCredencialNoTexto(falsoPositivo1), null);

    const falsoPositivo2 = {
      id: 103076,
      conversa_id: 105200,
      pergunta: 'Posso responder ao cliente do notas.dev explicando como funciona a API de emissão?',
    };
    assert.equal(detectarCredencialNoTexto(falsoPositivo2), null);
  });

  test('sincronizarChavesNaDuvida renderiza formulário mascarado para pedido vinculado e guarda + aplica alvos', async () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      limparCacheDuvidaChaves();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };

      const art = h('article.cartao.permissao.duvida', { 'data-duvida': '103029' },
        h('div.duv-pergunta', DUVIDA_103029.pergunta));
      document.body.append(art);

      const chamadas = [];
      const chamarMock = async (caminho, opts = {}) => {
        chamadas.push({ caminho, metodo: opts.metodo, corpo: opts.corpo });
        if (caminho.endsWith('/guardar')) {
          return {
            dados: {
              ok: true,
              chave: {
                id: 'chv_nova_stripe',
                nome: 'NOTA_STRIPE_TEST_SECRET_KEY',
                escopo: 'pessoal',
                sufixo_mascarado: '••••9999',
              },
            },
          };
        }
        return { dados: { ok: true } };
      };
      const desafios = [];
      const obterDesafioMock = async (tipo, spec) => {
        desafios.push({ tipo, acao: spec.acao_codigo, alvo: spec.alvo });
        return 'des_ok_123';
      };
      const guardadas = [];

      const n = await sincronizarChavesNaDuvida(art, DUVIDA_103029, {
        pedidosPendentes: [PEDIDO_STRIPE],
        cofresInfo: COFRES_INFO,
        chamarImpl: chamarMock,
        obterDesafioImpl: obterDesafioMock,
        aoChaveGuardada: (nome) => guardadas.push(nome),
        permitirDesconectado: true,
      });

      assert.equal(n, 1);
      const inpValor = art.querySelector('[data-campo="duvida-chave-valor"]');
      const inpAlvos = art.querySelector('[data-campo="duvida-chave-alvos"]');
      const btGuardar = art.querySelector('[data-acao="duvida-chave-guardar"]');
      assert.ok(inpValor && inpAlvos && btGuardar);
      assert.equal(inpValor.getAttribute('type'), 'password');
      assert.equal(inpAlvos.value, 'https://api.stripe.com');

      inpValor.value = 'sk_test_ficticio_unitario_9999';
      btGuardar.dispatch('click');
      await new Promise((r) => setTimeout(r, 20));

      assert.equal(chamadas.length, 2);
      assert.equal(chamadas[0].caminho, `/api/v1/conexoes/chaves/pedidos/${PEDIDO_STRIPE.id}/guardar`);
      assert.equal(chamadas[0].corpo.cofre_id, 'cfr_pessoal');
      assert.equal(chamadas[0].corpo.valor, 'sk_test_ficticio_unitario_9999');
      assert.equal(chamadas[1].caminho, '/api/v1/conexoes/chaves/chv_nova_stripe/modelo');
      assert.deepEqual(chamadas[1].corpo.alvos, ['https://api.stripe.com']);
      assert.equal(desafios[0].acao, 'conexoes.chaves.pedidos.guardar');
      assert.equal(desafios[1].acao, 'conexoes.chaves.modelo');
      assert.deepEqual(guardadas, ['NOTA_STRIPE_TEST_SECRET_KEY']);

      const itemSalvo = art.querySelector('[data-duvida-chave-estado="guardada"]');
      assert.ok(itemSalvo, 'cartão passa a mostrar Guardada no cofre');
    } finally {
      limparEstado();
      limparCacheDuvidaChaves();
      des();
    }
  });

  test('modo manual (sem chaves_pedidos) cria chave direto pela dúvida e aplica alvos', async () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      limparCacheDuvidaChaves();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };

      const art = h('article.cartao.permissao.duvida', { 'data-duvida': '103029' },
        h('div.duv-pergunta', DUVIDA_103029.pergunta));
      document.body.append(art);

      const chamadas = [];
      const chamarMock = async (caminho, opts = {}) => {
        chamadas.push({ caminho, metodo: opts.metodo, corpo: opts.corpo });
        if (caminho === '/api/v1/conexoes/chaves') {
          return { dados: { ok: true, chave: { id: 'chv_manual_1', nome: 'NOTA_STRIPE_TEST_SECRET_KEY', sufixo_mascarado: '••••8888' } } };
        }
        return { dados: { ok: true } };
      };
      const obterDesafioMock = async () => 'des_ok_456';

      const n = await sincronizarChavesNaDuvida(art, DUVIDA_103029, {
        pedidosPendentes: [],
        cofresInfo: COFRES_INFO,
        chamarImpl: chamarMock,
        obterDesafioImpl: obterDesafioMock,
        permitirDesconectado: true,
      });

      assert.equal(n, 1);
      const inpNome = art.querySelector('[data-campo="duvida-chave-nome"]');
      const inpValor = art.querySelector('[data-campo="duvida-chave-valor"]');
      const btGuardar = art.querySelector('[data-acao="duvida-chave-guardar"]');
      assert.equal(inpNome.value, 'NOTA_STRIPE_TEST_SECRET_KEY');
      inpValor.value = 'sk_test_ficticio_manual_8888';

      btGuardar.dispatch('click');
      await new Promise((r) => setTimeout(r, 20));

      assert.equal(chamadas.length, 2);
      assert.equal(chamadas[0].caminho, '/api/v1/conexoes/chaves');
      assert.equal(chamadas[0].corpo.nome, 'NOTA_STRIPE_TEST_SECRET_KEY');
      assert.equal(chamadas[1].caminho, '/api/v1/conexoes/chaves/chv_manual_1/modelo');
      assert.deepEqual(chamadas[1].corpo.alvos, ['https://api.stripe.com']);
    } finally {
      limparEstado();
      limparCacheDuvidaChaves();
      des();
    }
  });
});
