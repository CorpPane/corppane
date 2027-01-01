// Testes de regressão #105445:
// 1) servidores-api.js envia `X-Nucleo-Acao: 1` em toda mutação (fetch + XHR) e não envia em GET/HEAD,
//    destravando salvar permissões SSH (na Dúvida e em Servidores) e aprovar S-24 sem 403 acesso.cabecalho_acao_obrigatorio.
// 2) Categoria/sub-aba Por ti › Permissões exibe dúvidas com permissão vinculada (orq + v1, deduplicadas)
//    e pedidos S-24 avulsos, soma no contador sem duplicar em Tudo, limpa o estado vazio e preserva escolha do <select>.
// Rodar: node --test portal-testes/porti-permissoes-acao.test.mjs

import test, { describe, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';
import { criarSimuladoServidoresN3 } from './servidor-simulado/servidores-n3.mjs';

const desfazerDom = instalarDomFalso();
const domMod = await import(new URL('../crates/servico/web/ativos/js/dom.js', import.meta.url));
const estadoMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const vistasMod = {
  ...(await import(new URL('../crates/servico/web/ativos/js/vistas.js', import.meta.url))),
  ...(await import(new URL('../crates/servico/web/ativos/js/lazy/vista-porti.js', import.meta.url))),
};
const portiMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-porti.js', import.meta.url));
const duvPermMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-duvida-permissoes.js', import.meta.url));
const srvApiMod = await import(new URL('../crates/servico/web/ativos/js/lazy/servidores-api.js', import.meta.url));
test.after(() => desfazerDom());

const { estado } = estadoMod;
const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
const json = (corpo, status = 200) => new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });
const fetchOrig = globalThis.fetch;

function prepararEstado() {
  estadoMod.limparEstado();
  estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', seq_atual: 'g1:50' };
  estado.cursorGlobal = 'g1:50';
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

describe('X-Nucleo-Acao em servidores-api.js (#105445)', () => {
  test('GET não envia X-Nucleo-Acao; mutações (PUT/POST/PATCH/DELETE) sempre enviam X-Nucleo-Acao: 1', async () => {
    const chamadas = [];
    const api = srvApiMod.criarApiServidores({
      fetchImpl: async (url, init = {}) => {
        chamadas.push({ url, method: (init.method || 'GET').toUpperCase(), headers: init.headers || {} });
        return json({ ok: true, servidores: [], permissoes: [], etag: 'e1' });
      },
      pedirDesafioN3: async () => 'dn3-ok',
    });

    await api.listar();
    await api.obterPermissoes('srv_kvm4');
    await api.salvarPermissoes('srv_kvm4', {
      permissoes: [{ funcionario_id: 42, nivel_permissao: 'operar_com_aprovacao', pastas_permitidas: [], comandos_negados_extra: [] }],
      etag: 'e1',
    }, { nivel3: true });
    await api.sondar('srv_kvm4');

    const gets = chamadas.filter((c) => c.method === 'GET');
    assert.equal(gets.length, 2);
    for (const g of gets) {
      assert.equal(g.headers['X-Nucleo-Acao'], undefined, `GET ${g.url} não deve enviar X-Nucleo-Acao`);
    }
    const muts = chamadas.filter((c) => c.method !== 'GET');
    assert.equal(muts.length, 2);
    for (const m of muts) {
      assert.equal(m.headers['X-Nucleo-Acao'], '1', `${m.method} ${m.url} deve enviar X-Nucleo-Acao: 1`);
    }
  });

  test('upload SFTP via XHR também envia X-Nucleo-Acao: 1', async () => {
    const xhrOrig = globalThis.XMLHttpRequest;
    const cabEnv = {};
    class FakeXHR {
      constructor() { this.upload = {}; }
      open(m, u) { this.method = m; this.url = u; }
      setRequestHeader(k, v) { cabEnv[k.toLowerCase()] = String(v); }
      send() {
        this.status = 200;
        this.responseText = JSON.stringify({ ok: true });
        this.onload?.();
      }
    }
    globalThis.XMLHttpRequest = FakeXHR;
    try {
      const api = srvApiMod.criarApiServidores({ pedirDesafioN3: async () => 'dn3-sftp' });
      await api.enviarArquivo('srv_kvm4', {
        caminho: '/tmp/a.txt',
        arquivo: 'dados',
        nivel3: true,
        aoProgresso: () => {},
      });
      assert.equal(cabEnv['x-nucleo-acao'], '1');
      assert.equal(cabEnv['x-nucleo-desafio-n3'], 'dn3-sftp');
      assert.ok(cabEnv['idempotency-key']);
    } finally {
      globalThis.XMLHttpRequest = xhrOrig;
    }
  });

  test('fluxo real servidor_acesso na Dúvida (#102631) passa pelo simulado exigindo X-Nucleo-Acao + Nível 3 + corpo_sha256', async () => {
    const sim = criarSimuladoServidoresN3({
      servidores: { srv_kvm4: { ambiente: 'producao', estado_conexao: 'online' } },
    });
    const apiSrvReal = srvApiMod.criarApiServidores({
      fetchImpl: sim.fetch,
      pedirDesafioN3: (acao, alvo) => sim.pedirDesafio(acao, alvo),
    });
    const respDuv = [];
    const chamarMock = async (url, opc = {}) => {
      respDuv.push({ url, opc });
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
        etag: 'e1',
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
      apiServidoresImpl: apiSrvReal,
      chamarImpl: chamarMock,
      aoDuvidaRespondida: () => { respondida = true; },
    });

    art.querySelector('[data-acao="duvida-perm-salvar-responder"]').dispatch('click');
    await esperar(30);

    assert.equal(sim.atendidas.length, 1);
    assert.equal(sim.atendidas[0].rota, 'permissoes');
    const put = sim.chamadas.find((c) => c.metodo === 'PUT');
    assert.ok(put, 'deve ter disparado PUT /api/v1/servidores/srv_kvm4/permissoes');
    assert.equal(put.cab['x-nucleo-acao'], '1');
    assert.ok(put.cab['x-nucleo-desafio-n3']);
    assert.ok(put.cab['idempotency-key']);
    assert.equal(respondida, true);
    assert.equal(respDuv.length, 1);
    assert.equal(respDuv[0].url, '/api/orq/duvidas/102631/responder');
  });
});

describe('Por ti › Permissões com dúvidas de permissão e S-24 (#105445)', () => {
  test('aba Permissões mostra dúvidas com permissão vinculada (deduplicadas) + sp24_* avulso, conta certo e limpa estado vazio', async () => {
    const duvAcesso = {
      id: 102631,
      conversa_id: 104522,
      pergunta: 'Libere @dev-bot na kvm4 em operar_com_aprovacao.',
      estado: 'aberta',
      permissoes_vinculadas: [{
        tipo: 'servidor_acesso',
        id: 'srv_acesso:srv_kvm4:42',
        servidor_id: 'srv_kvm4',
        servidor_slug: 'kvm4',
        servidor_nome: 'KVM4 Coolify',
        destino: 'kvm4',
        ambiente: 'producao',
        etag: 'e1',
        funcionario_id: 42,
        funcionario_slug: 'dev-bot',
        nivel_atual: 'nenhum',
        nivel_sugerido: 'operar_com_aprovacao',
        nivel_acao: 3,
        estado: 'pendente',
        pode_aprovar: true,
      }],
    };
    const duvS24 = {
      id: 102665,
      conversa_id: 104584,
      pergunta: 'Aprove sp24_79b53770a4b9dc60797fc1e5 em bot-pg-sp.',
      estado: 'aberta',
      permissoes_vinculadas: [{
        tipo: 'servidor_s24',
        id: 'sp24_79b53770a4b9dc60797fc1e5',
        servidor_slug: 'bot-pg-sp',
        operacao: 'executar',
        conteudo_cru: 'docker exec -i -u postgres bot-pg18 psql -c "SELECT 1"',
        nivel_acao: 3,
        estado: 'pendente',
        expirado: false,
        resumo: 'a'.repeat(64),
        pode_aprovar: true,
        pode_reexecutar_expirado: false,
      }],
    };
    const duvComum = {
      id: 102662,
      conversa_id: 104615,
      pergunta: 'Posso cancelar a recorrência na Kiwify?',
      estado: 'aberta',
    };
    const duvJaResolvida = {
      id: 102600,
      conversa_id: 104500,
      pergunta: 'Pedido já executado.',
      estado: 'aberta',
      permissoes_vinculadas: [{
        tipo: 'servidor_s24',
        id: 'sp24_executado0000000000001',
        servidor_slug: 'bot-pg-sp',
        estado: 'executado',
        pode_aprovar: false,
      }],
    };

    estado.orqDuvidas = [duvAcesso, duvS24, duvComum, duvJaResolvida];
    globalThis.fetch = async (url) => {
      const u = new URL(String(url), 'http://x');
      if (u.pathname === '/api/v1/por-ti/duvidas') {
        // Mesma dúvida #102631 retornada em v1 (id string) NÃO deve duplicar em Permissões;
        // já a dúvida exclusiva de v1 (#200001) com conector_acesso DEVE entrar.
        return json({
          ok: true,
          duvidas: [
            { ...duvAcesso, id: '102631', respondida: false },
            {
              id: '200001',
              conversa_id: 104700,
              titulo: 'Liberar conector Stripe',
              pergunta: 'Liberar conector stripe para @dev-bot',
              respondida: false,
              permissoes_vinculadas: [{
                tipo: 'conector_acesso',
                id: 'con_acesso:7:42',
                conector_id: 7,
                conector_slug: 'stripe',
                destino: 'stripe',
                funcionario_id: 42,
                funcionario_slug: 'dev-bot',
                nivel_atual: 'nao',
                nivel_sugerido: 'pede_aprovacao',
                nivel_acao: 2,
                estado: 'pendente',
                pode_aprovar: true,
              }],
            },
          ],
        });
      }
      if (u.pathname === '/api/v1/por-ti/envios') {
        return json({
          ok: true,
          envios: [
            // Este sp24_* já está vinculado à #102665 -> não deve duplicar como envio avulso em Permissões.
            {
              id: 'sp24_79b53770a4b9dc60797fc1e5',
              titulo: 'Executar comando em bot-pg-sp',
              canal: 'servidor_ssh',
              destino: 'bot-pg-sp',
              previa: 'docker exec ...',
              nivel_acao: 3,
              conversa_id: 104584,
              situacao: 'pendente',
              resumo: 'a'.repeat(64),
              pode_responder: true,
            },
            // Este sp24_* é avulso (sem dúvida aberta) -> deve aparecer em Permissões!
            {
              id: 'sp24_avulso99999999999901',
              titulo: 'Executar comando em farm-a1',
              canal: 'servidor_ssh',
              destino: 'farm-a1',
              previa: 'systemctl status feedofertas',
              nivel_acao: 3,
              conversa_id: 104999,
              situacao: 'pendente',
              resumo: 'b'.repeat(64),
              pode_responder: true,
            },
          ],
        });
      }
      if (u.pathname === '/api/v1/por-ti/avisos') {
        return json({ ok: true, itens: [], contadores: { nao_lidos_total: 0 } });
      }
      return json({ ok: true });
    };

    const raiz = domMod.h('section');
    document.body.append(raiz);
    try {
      const v = new vistasMod.VistaPorTi(raiz, { aoRecarregar: () => Promise.resolve() });
      portiMod.ligar(v);
      await esperar(80);
      v.definirSubvista('permissoes');

      // Contador de Permissões = 2 orq (#102631, #102665) + 1 v1 exclusiva (#200001) + 1 sp24 avulso = 4.
      assert.equal(v.chipsEls.get('permissoes').cont.textContent, '4');
      // Contador de Tudo NÃO duplica permissões nem dúvidas já em orqDuvidas: 4 duvOrq + 1 duvN3a exclusiva (#200001) + 2 envios = 7.
      assert.equal(v.abas.get('tudo').cont.textContent, '7');

      // Estado vazio da base foi removido.
      assert.equal(raiz.querySelector('.vazio'), null);
      assert.equal(raiz.querySelector('.estado-vazio'), null);

      // Cartões certos na tela, sem duplicatas e sem dúvidas comuns/já resolvidas.
      assert.equal(raiz.querySelectorAll('article[data-duvida="102631"]').length, 1);
      assert.equal(raiz.querySelectorAll('article[data-duvida-n3a="102631"]').length, 0);
      assert.ok(raiz.querySelector('article[data-duvida="102631"]').querySelector('.n3a-duv-perms'), 'bloco de permissão inline na #102631');
      assert.ok(raiz.querySelector('article[data-duvida="102665"]').querySelector('.n3a-duv-perms'), 'bloco S-24 inline na #102665');
      assert.ok(raiz.querySelector('article[data-duvida-n3a="200001"]').querySelector('.n3a-duv-perms'), 'bloco conector_acesso inline na #200001');
      assert.equal(raiz.querySelector('article[data-duvida="102662"]'), null, 'dúvida comum não aparece em Permissões');
      assert.equal(raiz.querySelector('article[data-duvida="102600"]'), null, 'dúvida com permissão já executada não aparece em Permissões');
      assert.equal(raiz.querySelector('article[data-envio="sp24_79b53770a4b9dc60797fc1e5"]'), null, 'sp24 já exibido na dúvida não duplica');
      assert.ok(raiz.querySelector('article[data-envio="sp24_avulso99999999999901"]'), 'sp24 avulso aparece em Permissões');
    } finally {
      raiz.remove();
    }
  });

  test('seleção de nível no <select> sobrevive a re-render com novo etag e escrevendoEm protege <select>', () => {
    const duv = {
      id: 102631,
      conversa_id: 104522,
      pergunta: 'Libere @dev-bot na kvm4.',
      estado: 'aberta',
      permissoes_vinculadas: [{
        tipo: 'servidor_acesso',
        id: 'srv_acesso:srv_kvm4:42',
        servidor_id: 'srv_kvm4',
        servidor_slug: 'kvm4',
        destino: 'kvm4',
        ambiente: 'producao',
        etag: 'etag_1',
        funcionario_id: 42,
        funcionario_slug: 'dev-bot',
        nivel_atual: 'nenhum',
        nivel_sugerido: 'operar_com_aprovacao',
        nivel_acao: 3,
        estado: 'pendente',
        pode_aprovar: true,
      }],
    };
    const art = domMod.h('article.cartao.permissao.duvida', domMod.h('div.duv-pergunta', duv.pergunta));
    document.body.append(art);
    try {
      duvPermMod.sincronizarPermissoesNaDuvida(art, duv, {});
      const sel1 = art.querySelector('select[data-perm-nivel="srv_acesso:srv_kvm4:42"]');
      assert.equal(sel1.value, 'operar_com_aprovacao');
      sel1.value = 'somente_leitura';
      sel1.dispatch('change');
      sel1.focus();
      assert.equal(portiMod.escrevendoEm(art), true, 'foco no <select> conta como interação ativa');

      // Re-render com etag novo (altera assinatura e recria o bloco) mantém o valor escolhido pelo usuário.
      const duvNovoEtag = {
        ...duv,
        permissoes_vinculadas: [{ ...duv.permissoes_vinculadas[0], etag: 'etag_2' }],
      };
      duvPermMod.sincronizarPermissoesNaDuvida(art, duvNovoEtag, {});
      const sel2 = art.querySelector('select[data-perm-nivel="srv_acesso:srv_kvm4:42"]');
      assert.equal(sel2.value, 'somente_leitura', 'escolha manual do usuário deve persistir após troca de etag');
    } finally {
      art.remove();
    }
  });

  test('lista congelada em Por ti › Permissões detecta nova dúvida de permissão no botão Atualizar', async () => {
    estado.orqDuvidas = [{
      id: 102631,
      conversa_id: 104522,
      pergunta: 'Libere kvm4',
      estado: 'aberta',
      permissoes_vinculadas: [{
        tipo: 'servidor_acesso',
        id: 'srv_acesso:srv_kvm4:42',
        servidor_id: 'srv_kvm4',
        servidor_slug: 'kvm4',
        destino: 'kvm4',
        ambiente: 'producao',
        etag: 'e1',
        funcionario_id: 42,
        funcionario_slug: 'dev-bot',
        nivel_atual: 'nenhum',
        nivel_sugerido: 'operar_com_aprovacao',
        nivel_acao: 3,
        estado: 'pendente',
        pode_aprovar: true,
      }],
    }];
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
      await esperar(60);
      v.definirSubvista('permissoes');
      await esperar(5);
      raiz.dispatch('pointermove'); // congela a sub-aba aberta

      estado.orqDuvidas = [
        ...estado.orqDuvidas,
        {
          id: 102665,
          conversa_id: 104584,
          pergunta: 'Aprove sp24_novo',
          estado: 'aberta',
          permissoes_vinculadas: [{
            tipo: 'servidor_s24',
            id: 'sp24_novo00000000000000001',
            servidor_slug: 'bot-pg-sp',
            estado: 'pendente',
            pode_aprovar: true,
          }],
        },
      ];
      estadoMod.emitir('orq-estado');
      await esperar(40);

      assert.equal(v.contNovas.hidden, false);
      assert.equal(v.contNovas.textContent, '1');
      assert.equal(raiz.querySelector('article[data-duvida="102665"]'), null, 'não muda sozinho enquanto congelado');

      v.btAtualizar.dispatch('click');
      await esperar(20);
      assert.ok(raiz.querySelector('article[data-duvida="102665"]'), 'Atualizar traz a nova permissão');
      assert.equal(v.chipsEls.get('permissoes').cont.textContent, '2');
    } finally {
      raiz.remove();
    }
  });
});
