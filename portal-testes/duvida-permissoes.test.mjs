// Testes de UI para aprovação inline de permissões S-24 dentro dos cartões de Dúvida
// (Por ti › Tudo/Dúvidas + Dúvida dentro da conversa) e pedidos SSH em Por ti › Envios.
// Rodar: node --test portal-testes/duvida-permissoes.test.mjs

import test, { describe, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';

const desfazerDom = instalarDomFalso();
const domMod = await import(new URL('../crates/servico/web/ativos/js/dom.js', import.meta.url));
const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const vistasMod = await import(new URL('../crates/servico/web/ativos/js/vistas.js', import.meta.url));
const portiMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-porti.js', import.meta.url));
const duvPermMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-duvida-permissoes.js', import.meta.url));
const duvConvMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-duvida-conversa.js', import.meta.url));
test.after(() => desfazerDom());

const { estado } = estadoMod;
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
const json = (corpo, status = 200) => new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });
const fetchOrig = globalThis.fetch;

function prepararEstado() {
  estadoMod.limparEstado();
  estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', seq_atual: 'g1:42' };
  estado.cursorGlobal = 'g1:42';
  estado.areaAtiva = 'trabalho';
  estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
  estado.permissoesSituacao = 'ok';
  estado.sessoesSituacao = 'ok';
  estado.orqDuvidas = [];
  estado.orqAvisos = [];
  estado.orqEstado = { itens: [], entregas: [] };
}

beforeEach(() => {
  globalThis.fetch = fetchOrig;
  prepararEstado();
  vistasMod.rascunhosDuvida.clear();
  vistasMod.duvidasDescartadas.clear();
});

describe('Permissões vinculadas na própria Dúvida (S-24)', () => {
  test('renderiza comando cru, selo Nível 3 e botões inline no cartão de Dúvida de Por ti e da conversa', async () => {
    const duv = {
      id: 102651,
      conversa_id: 104584,
      pergunta: 'Aprove sp24_31b31d1ea2e7d4957262d2ef em bot-pg-sp.',
      estado: 'aberta',
      opcoes: ['Já aprovei'],
      permissoes_vinculadas: [
        {
          tipo: 'servidor_s24',
          id: 'sp24_31b31d1ea2e7d4957262d2ef',
          servidor_slug: 'bot-pg-sp',
          operacao: 'executar',
          conteudo_cru: 'sudo -u postgres psql -c "SELECT 1"',
          nivel_acao: 3,
          estado: 'expirado',
          expirado: true,
          resumo: 'a'.repeat(64),
          pode_aprovar: false,
          pode_reexecutar_expirado: true,
        },
      ],
    };
    estado.orqDuvidas = [duv];
    globalThis.fetch = async (url) => {
      const u = new URL(String(url), 'http://x');
      if (u.pathname === '/api/v1/por-ti/duvidas') return json({ ok: true, duvidas: [] });
      if (u.pathname === '/api/v1/por-ti/envios') return json({ ok: true, envios: [] });
      if (u.pathname === '/api/v1/por-ti/avisos') return json({ ok: true, itens: [], contadores: { nao_lidos_total: 0 } });
      return json({ ok: true });
    };

    const raiz = domMod.h('section');
    document.body.append(raiz);
    try {
      const v = new vistasMod.VistaPorTi(raiz, { aoRecarregar: () => Promise.resolve() });
      portiMod.ligar(v);
      await esperar(80);
      v.definirSubvista('duvidas');

      const art = raiz.querySelector('article[data-duvida="102651"]');
      assert.ok(art, 'cartão da dúvida deve existir em Por ti');
      const bloco = art.querySelector('.n3a-duv-perms');
      assert.ok(bloco, 'bloco de permissões vinculadas deve aparecer dentro da dúvida');
      assert.ok(bloco.textContent.includes('Servidor SSH · bot-pg-sp'));
      assert.ok(bloco.textContent.includes('Nível 3'));
      assert.ok(bloco.textContent.includes('sudo -u postgres psql -c "SELECT 1"'));
      const btReaut = bloco.querySelector('[data-acao="duvida-perm-aprovar-responder"]');
      assert.ok(btReaut, 'botão Reautorizar, executar e responder deve existir');
      assert.ok(bloco.querySelector('[data-acao="duvida-perm-aprovar"]'));
      assert.ok(bloco.querySelector('[data-acao="duvida-perm-negar"]'));

      // Também aparece na dúvida dentro da conversa.
      const alvoConv = domMod.h('div');
      const qtd = duvConvMod.atualizarDuvidaConversa(alvoConv, 104584);
      assert.equal(qtd, 1);
      const blocoConv = alvoConv.querySelector('.n3a-duv-perms');
      assert.ok(blocoConv, 'bloco de permissões vinculadas deve aparecer na dúvida dentro da conversa');
      assert.ok(blocoConv.textContent.includes('sudo -u postgres psql -c "SELECT 1"'));
    } finally {
      raiz.remove();
    }
  });

  test('decidirPedidoS24 exige Nível 3, renova cursor e envia reemitir_se_expirado + responder_duvida', async () => {
    const chamadas = [];
    const desafios = [];
    const chamarMock = async (url, opc = {}) => {
      chamadas.push({ url, opc });
      if (url === '/api/v1/eu') return { status: 200, dados: { seq_atual: 'g1:99' } };
      return {
        status: 200,
        dados: {
          ok: true,
          situacao: 'aplicada',
          pedido_executado: 'sp24_novo999999999999999',
          reemitido: true,
          duvida_respondida: true,
          resultado: { ok: true, codigo_saida: 0, saida_cercada: 'count=7' },
        },
      };
    };
    const obterN3 = async (pid) => {
      desafios.push(pid);
      return 'des_n3_ok_1';
    };

    const res = await duvPermMod.decidirPedidoS24(
      {
        id: 'sp24_31b31d1ea2e7d4957262d2ef',
        nivel_acao: 3,
        resumo: 'b'.repeat(64),
      },
      {
        aprovar: true,
        reemitirSeExpirado: true,
        duvidaId: 102651,
        responderDuvida: true,
        textoDuvida: 'Confere também os erros de hoje',
        chamarImpl: chamarMock,
        obterDesafioN3: obterN3,
      },
    );

    assert.deepEqual(desafios, ['sp24_31b31d1ea2e7d4957262d2ef']);
    const post = chamadas.find((c) => c.opc && c.opc.metodo === 'POST');
    assert.ok(post, 'deve fazer POST em /api/v1/permissoes/{id}/responder');
    assert.equal(post.url, '/api/v1/permissoes/sp24_31b31d1ea2e7d4957262d2ef/responder');
    assert.equal(post.opc.corpo.opcao, 'permitir');
    assert.equal(post.opc.corpo.resumo, 'b'.repeat(64));
    assert.equal(post.opc.corpo.origem_entrada, 'app');
    assert.equal(post.opc.corpo.visto_ate_evento_id, 'g1:99');
    assert.equal(post.opc.corpo.desafio_nivel3_id, 'des_n3_ok_1');
    assert.equal(post.opc.corpo.reemitir_se_expirado, true);
    assert.equal(post.opc.corpo.duvida_id, 102651);
    assert.equal(post.opc.corpo.responder_duvida, true);
    assert.equal(post.opc.corpo.texto_duvida, 'Confere também os erros de hoje');
    assert.equal(res.dados.duvida_respondida, true);
  });

  test('só pessoa vê botões de aprovação; credencial de serviço não vê ações (S-24)', () => {
    estado.eu = { pessoa: 'bot', tipo_ator: 'servico' };
    const art = domMod.h('article.cartao.permissao.duvida', domMod.h('div.duv-pergunta', 'Teste'));
    duvPermMod.sincronizarPermissoesNaDuvida(art, {
      id: 901,
      permissoes_vinculadas: [{
        tipo: 'servidor_s24',
        id: 'sp24_servico00000000000000',
        servidor_slug: 'bot-pg-sp',
        conteudo_cru: 'SELECT 1',
        nivel_acao: 2,
        estado: 'pendente',
        resumo: 'c'.repeat(64),
        pode_aprovar: true,
      }],
    });
    assert.ok(art.querySelector('.n3a-duv-perm-cod'), 'mostra o comando para leitura');
    assert.equal(art.querySelector('[data-acao="duvida-perm-aprovar-responder"]'), null);
    assert.equal(art.querySelector('[data-acao="duvida-perm-aprovar"]'), null);
    assert.equal(art.querySelector('[data-acao="duvida-perm-negar"]'), null);
  });

  test('Por ti › Envios renderiza pedido sp24_* avulso com selo Nível 3 e botões SSH', async () => {
    globalThis.fetch = async (url) => {
      const u = new URL(String(url), 'http://x');
      if (u.pathname === '/api/v1/por-ti/duvidas') return json({ ok: true, duvidas: [] });
      if (u.pathname === '/api/v1/por-ti/avisos') return json({ ok: true, itens: [], contadores: { nao_lidos_total: 0 } });
      if (u.pathname === '/api/v1/por-ti/envios') {
        return json({
          ok: true,
          envios: [{
            id: 'sp24_avulso00000000000001',
            titulo: 'Executar comando em bot-pg-sp',
            canal: 'servidor_ssh',
            destino: 'bot-pg-sp',
            previa: 'psql -c "SELECT count(*) FROM erros"',
            nivel_acao: 3,
            agente: 'dev-bot',
            situacao: 'pendente',
            resumo: 'd'.repeat(64),
            pode_responder: true,
          }],
        });
      }
      return json({ ok: true });
    };

    const raiz = domMod.h('section');
    document.body.append(raiz);
    try {
      const v = new vistasMod.VistaPorTi(raiz, { aoRecarregar: () => Promise.resolve() });
      portiMod.ligar(v);
      await esperar(80);
      v.definirSubvista('envios');
      const card = raiz.querySelector('article[data-envio="sp24_avulso00000000000001"]');
      assert.ok(card, 'cartão sp24_* avulso deve renderizar em Envios');
      assert.equal(card.getAttribute('data-envio-canal'), 'servidor_ssh');
      assert.ok(card.textContent.includes('Nível 3'));
      assert.ok(card.textContent.includes('Aprovar operação SSH'));
      assert.ok(card.textContent.includes('psql -c "SELECT count(*) FROM erros"'));
    } finally {
      raiz.remove();
    }
  });

  test('servidor_acesso renderiza seletor de nível, selo Nível 3 dinâmico e salva + responde dúvida (recuperando conflito de etag)', async () => {
    const chamadasSrv = [];
    let tentativas = 0;
    const apiSrvMock = {
      obterPermissoes: async (id) => ({ status: 200, dados: { ok: true, etag: `etag_novo_${id}` } }),
      salvarPermissoes: async (id, corpo, opc) => {
        chamadasSrv.push({ id, corpo, opc });
        tentativas++;
        if (tentativas === 1) {
          const err = new Error('etag antigo');
          err.status = 409;
          err.codigo = 'servidor.conflito_etag';
          throw err;
        }
        return { status: 200, dados: { ok: true, etag: 'etag_final' } };
      },
    };
    const chamadasHttp = [];
    const chamarMock = async (url, opc = {}) => {
      chamadasHttp.push({ url, opc });
      return { status: 200, dados: { ok: true } };
    };

    const duv = {
      id: 102631,
      conversa_id: 104522,
      pergunta: 'Mude @dev-bot para operar_com_aprovacao na kvm4 e salve.',
      estado: 'aberta',
      permissoes_vinculadas: [{
        tipo: 'servidor_acesso',
        id: 'srv_acesso:srv_kvm4:42',
        servidor_id: 'srv_kvm4',
        servidor_slug: 'kvm4',
        servidor_nome: 'KVM4 Coolify',
        destino: 'kvm4',
        ambiente: 'producao',
        etag: 'etag_velho',
        funcionario_id: 42,
        funcionario_slug: 'dev-bot',
        funcionario_nome: 'Dev Bot do Afiliado',
        nivel_atual: 'nenhum',
        nivel_sugerido: 'operar_com_aprovacao',
        pastas_permitidas: [],
        comandos_negados_extra: [],
        nivel_acao: 3,
        estado: 'pendente',
        pode_aprovar: true,
      }],
    };

    const art = domMod.h('article.cartao.permissao.duvida', domMod.h('div.duv-pergunta', duv.pergunta));
    let respondida = false;
    duvPermMod.sincronizarPermissoesNaDuvida(art, duv, {
      preferirV1: false,
      apiServidoresImpl: apiSrvMock,
      chamarImpl: chamarMock,
      lerTextoLivre: () => 'Pode rodar a mescla agora',
      aoDuvidaRespondida: () => { respondida = true; },
    });

    assert.ok(art.textContent.includes('Acesso SSH · kvm4'));
    assert.ok(art.textContent.includes('@dev-bot'));
    assert.ok(art.textContent.includes('Atual: Sem acesso'));
    const sel = art.querySelector('select[data-perm-nivel="srv_acesso:srv_kvm4:42"]');
    assert.ok(sel, 'seletor de nível deve existir');
    assert.equal(sel.value, 'operar_com_aprovacao');

    const btSalvarResp = art.querySelector('[data-acao="duvida-perm-salvar-responder"]');
    assert.ok(btSalvarResp, 'botão Salvar permissão e responder deve existir');
    assert.ok(art.querySelector('[data-acao="duvida-perm-salvar"]'));

    btSalvarResp.dispatch('click');
    await esperar(30);

    assert.equal(chamadasSrv.length, 2, 'deve tentar 1x, recuperar 409 etag e salvar');
    assert.equal(chamadasSrv[0].corpo.etag, 'etag_velho');
    assert.equal(chamadasSrv[1].corpo.etag, 'etag_novo_srv_kvm4');
    assert.equal(chamadasSrv[1].opc.nivel3, true);
    assert.deepEqual(chamadasSrv[1].corpo.permissoes, [{
      funcionario_id: 42,
      nivel_permissao: 'operar_com_aprovacao',
      pastas_permitidas: [],
      comandos_negados_extra: [],
    }]);
    assert.equal(respondida, true, 'deve responder a dúvida automaticamente após salvar');
    const respOrq = chamadasHttp.find((c) => c.url === '/api/orq/duvidas/102631/responder');
    assert.ok(respOrq, 'deve chamar POST /api/orq/duvidas/102631/responder');
    assert.ok(respOrq.opc.corpo.resposta.includes('kvm4'));
    assert.ok(respOrq.opc.corpo.resposta.includes('@dev-bot'));
    assert.ok(respOrq.opc.corpo.resposta.includes('operar_com_aprovacao'));
    assert.ok(respOrq.opc.corpo.resposta.includes('Pode rodar a mescla agora'));
  });

  test('salvarAcessoConector envia PUT /api/v1/conexoes/conectores/{id}/permissoes', async () => {
    const reqs = [];
    await duvPermMod.salvarAcessoConector(
      { conector_id: 7, funcionario_slug: 'dev-bot', nivel_sugerido: 'pede_aprovacao' },
      {
        nivelPermissao: 'leitura_escrita',
        chamarImpl: async (url, opc) => {
          reqs.push({ url, opc });
          return { status: 200, dados: { ok: true } };
        },
      },
    );
    assert.equal(reqs.length, 1);
    assert.equal(reqs[0].url, '/api/v1/conexoes/conectores/7/permissoes');
    assert.equal(reqs[0].opc.metodo, 'PUT');
    assert.deepEqual(reqs[0].opc.corpo, { permissoes: { 'dev-bot': 'leitura_escrita' } });
  });
});
