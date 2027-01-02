// Testes unitários: Governança 3 etapas do Roteador IA para Apps (n4t-apps-roteador.js)
// e filtro "Ocultos de apps" + alternância de visibilidade em /conversas (n3a-lembrete.js).
// Rodar: node --test portal-testes/apps-roteador-ocultos.test.mjs

import test, { describe } from 'node:test';
import assert from 'node:assert/strict';
import { instalarDomFalso } from './dom-falso.mjs';

const desfazerDom = instalarDomFalso();
const domMod = await import(new URL('../crates/servico/web/ativos/js/dom.js', import.meta.url));
const estMod = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
const visMod = await import(new URL('../crates/servico/web/ativos/js/lazy/vista-conversas.js', import.meta.url));
const lembMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n3a-lembrete.js', import.meta.url));
const rotMod = await import(new URL('../crates/servico/web/ativos/js/lazy/n4t-apps-roteador.js', import.meta.url));
lembMod.ligarCasca();

test.after(() => desfazerDom());

function mockFetch(handler) {
  const orig = globalThis.fetch;
  globalThis.fetch = async (url, init = {}) => {
    const r = await handler(String(url), init);
    const status = r.status ?? 200;
    const body = r.body !== undefined ? JSON.stringify(r.body) : '{}';
    return {
      ok: status >= 200 && status < 300,
      status,
      headers: new Headers({ 'content-type': 'application/json' }),
      text: async () => body,
      json: async () => JSON.parse(body),
    };
  };
  return () => { globalThis.fetch = orig; };
}

async function drenarMicrotarefas(n = 6) {
  for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0));
}

describe('Governança 3 etapas · n4t-apps-roteador.js', () => {
  test('renderiza manifesto, alerta de reaprovação, aprovação do admin e consentimento da pessoa', async () => {
    estMod.limparEstado();
    estMod.estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };

    const chamadas = [];
    let estadoSrv = {
      ok: true,
      app: { slug: 'crm-vendas', titulo: 'CRM Vendas', estado: 'no_ar' },
      sou_admin: true,
      manifesto: {
        declarado: true,
        motivo: 'Resumir leads automaticamente em background',
        modo: 'automatico',
        visibilidade: 'escolha',
        rodando_max: 4,
        atualizado_em: 200,
      },
      aprovacao: {
        habilitado: true,
        modo_teto: 'pergunta_sempre',
        visibilidade: 'visivel',
        rodando_max: 2,
        precisa_reaprovacao: true,
        ativa: false,
      },
      consentimento: {
        permitido: false,
        modo_escolhido: 'pergunta_sempre',
        permite_chat_oculto: false,
      },
      efetivo: {
        pode_rotear: false,
        motivo_bloqueio: 'reaprovacao_admin_necessaria',
        modo_teto_admin: 'pergunta_sempre',
        permite_visivel_admin: false,
        permite_oculto_admin: false,
        rodando_max: 1,
        modo: 'pergunta_sempre',
        permite_visivel: false,
        permite_oculto: false,
        chats_ativos: 0,
        chats_ocultos: 0,
      },
    };

    const restaurar = mockFetch((url, init) => {
      const metodo = (init.method || 'GET').toUpperCase();
      const corpo = init.body ? JSON.parse(init.body) : null;
      chamadas.push({ metodo, url, corpo });
      if (metodo === 'GET' && url.endsWith('/api/v1/apps/crm-vendas/roteador')) {
        return { status: 200, body: estadoSrv };
      }
      if (metodo === 'PUT' && url.endsWith('/api/v1/apps/crm-vendas/roteador/aprovacao')) {
        estadoSrv = {
          ...estadoSrv,
          aprovacao: {
            habilitado: corpo.habilitado,
            modo_teto: corpo.modo_teto,
            visibilidade: corpo.visibilidade,
            rodando_max: corpo.rodando_max,
            precisa_reaprovacao: false,
            ativa: corpo.habilitado,
          },
          efetivo: {
            ...estadoSrv.efetivo,
            motivo_bloqueio: 'consentimento_pessoa_pendente',
            modo_teto_admin: corpo.modo_teto,
            permite_visivel_admin: corpo.visibilidade !== 'oculto',
            permite_oculto_admin: corpo.visibilidade !== 'visivel',
            rodando_max: corpo.rodando_max,
          },
        };
        return { status: 200, body: estadoSrv };
      }
      if (metodo === 'PUT' && url.endsWith('/api/v1/apps/crm-vendas/roteador/consentimento')) {
        estadoSrv = {
          ...estadoSrv,
          consentimento: {
            permitido: corpo.permitido,
            modo_escolhido: corpo.modo_escolhido,
            permite_chat_oculto: corpo.permite_chat_oculto,
          },
          efetivo: {
            ...estadoSrv.efetivo,
            pode_rotear: corpo.permitido,
            motivo_bloqueio: corpo.permitido ? null : 'consentimento_pessoa_pendente',
            modo: corpo.modo_escolhido,
            permite_visivel: true,
            permite_oculto: Boolean(corpo.permite_chat_oculto),
          },
        };
        return { status: 200, body: estadoSrv };
      }
      return { status: 404, body: { ok: false } };
    });

    try {
      const dlg = rotMod.abrirDialogoRoteadorApp({ slug: 'crm-vendas', nome: 'CRM Vendas' });
      assert.ok(dlg);
      await drenarMicrotarefas();

      const raiz = document.body.querySelector('[data-roteador-app="crm-vendas"]');
      assert.ok(raiz, 'diálogo montado');
      assert.match(raiz.textContent, /Resumir leads automaticamente em background/);
      assert.match(raiz.textContent, /aumentou as permissões pedidas/);

      // Admin aprova teto "automatico" + "escolha" + 4 simultâneos
      raiz.querySelector('[data-campo="admin-habilitado"]').checked = true;
      raiz.querySelector('[data-campo="admin-modo"]').value = 'automatico';
      raiz.querySelector('[data-campo="admin-visibilidade"]').value = 'escolha';
      raiz.querySelector('[data-campo="admin-rodando"]').value = '4';
      raiz.querySelector('[data-acao="salvar-aprovacao-admin"]').dispatch('click');
      await drenarMicrotarefas();

      const putAdmin = chamadas.find((c) => c.url.endsWith('/roteador/aprovacao'));
      assert.ok(putAdmin);
      assert.deepEqual(putAdmin.corpo, {
        habilitado: true,
        modo_teto: 'automatico',
        visibilidade: 'escolha',
        rodando_max: 4,
      });

      // Pessoa libera com modo aceita_edicoes e opt-in de chats ocultos
      raiz.querySelector('[data-campo="pessoa-permitido"]').checked = true;
      raiz.querySelector('[data-campo="pessoa-modo"]').value = 'aceita_edicoes';
      const chkOc = raiz.querySelector('[data-campo="pessoa-oculto"]');
      assert.equal(Boolean(chkOc.disabled), false, 'opt-in de chat oculto destravado após aprovação admin');
      chkOc.checked = true;
      raiz.querySelector('[data-acao="salvar-consentimento-pessoa"]').dispatch('click');
      await drenarMicrotarefas();

      const putCons = chamadas.find((c) => c.url.endsWith('/roteador/consentimento'));
      assert.ok(putCons);
      assert.deepEqual(putCons.corpo, {
        permitido: true,
        modo_escolhido: 'aceita_edicoes',
        permite_chat_oculto: true,
      });
      assert.match(raiz.textContent, /Liberado agora/);
      assert.match(raiz.textContent, /chats visíveis e ocultos/);

      dlg.close();
    } finally {
      restaurar();
      estMod.limparEstado();
    }
  });
});

describe('/conversas · filtro Ocultos de apps e alternância de visibilidade', () => {
  test('toggle carrega ?incluir_ocultas=1 sem poluir estado.sessoes e botão Mostrar na barra chama PUT /visibilidade', async () => {
    estMod.limparEstado();
    estMod.estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    estMod.estado.sessoesSituacao = 'ok';
    estMod.estado.sessoesOcultasTotal = 1;
    estMod.estado.sessoes.set('s-vis-1', {
      sessao: 's-vis-1',
      titulo: 'Chat normal',
      estado: 'dormindo',
      agente: 'claude',
      no: 'no-1',
      pasta: '/srv/trabalho',
      ultima_atividade: '2026-12-27T15:00:00Z',
    });

    const chamadas = [];
    const restaurar = mockFetch((url, init) => {
      const metodo = (init.method || 'GET').toUpperCase();
      const corpo = init.body ? JSON.parse(init.body) : null;
      chamadas.push({ metodo, url, corpo });
      if (metodo === 'GET' && url.includes('/api/v1/sessoes') && url.includes('incluir_ocultas=1')) {
        return {
          status: 200,
          body: {
            ok: true,
            ocultas_total: 1,
            sessoes: [
              {
                sessao: 's-oc-1',
                titulo: 'Tarefa de fundo do CRM',
                estado: 'dormindo',
                agente: 'claude',
                no: 'no-1',
                pasta: '/srv/trabalho',
                ultima_atividade: '2026-12-27T15:05:00Z',
                orq: { origem_app: 'crm-vendas', oculta: true },
              },
            ],
          },
        };
      }
      if (metodo === 'PUT' && url.endsWith('/api/v1/sessoes/s-oc-1/visibilidade')) {
        return { status: 200, body: { ok: true, sessao: 's-oc-1', conversa_id: 99, oculta: false } };
      }
      return { status: 200, body: { ok: true } };
    });

    const raiz = domMod.h('section');
    const proto = Object.getPrototypeOf(raiz);
    const tinhaInsertBefore = typeof proto.insertBefore === 'function';
    if (!tinhaInsertBefore) {
      proto.insertBefore = function insertBefore(novo, ref) {
        if (novo.parentNode) novo.remove();
        const idx = ref ? this.childNodes.indexOf(ref) : -1;
        novo.parentNode = this;
        if (idx >= 0) this.childNodes.splice(idx, 0, novo);
        else this.childNodes.push(novo);
        return novo;
      };
    }
    document.body.append(raiz);
    try {
      const vc = new visMod.VistaConversas(raiz, { aoRecarregar: () => {}, aoNova: () => {} });
      vc.render();

      const btToggle = raiz.querySelector('[data-acao="toggle-ocultas-apps"]');
      assert.ok(btToggle, 'botão Ocultos de apps presente');
      assert.match(btToggle.textContent, /Ocultos de apps \(1\)/);

      btToggle.dispatch('click');
      await drenarMicrotarefas();

      assert.equal(estMod.estado.sessoes.has('s-oc-1'), false, 'chat oculto NÃO entra em estado.sessoes (barra lateral limpa)');
      const secOc = raiz.querySelector('[data-secao="ocultos-apps"]');
      assert.ok(secOc && !secOc.hidden);
      assert.match(secOc.textContent, /App · crm-vendas/);
      assert.match(secOc.textContent, /Oculto/);

      const btMostrar = secOc.querySelector('[data-acao="alternar-visibilidade"]');
      assert.ok(btMostrar, 'botão Mostrar na barra renderizado');
      btMostrar.dispatch('click');
      await drenarMicrotarefas();

      const putVis = chamadas.find((c) => c.url.endsWith('/api/v1/sessoes/s-oc-1/visibilidade'));
      assert.ok(putVis);
      assert.deepEqual(putVis.corpo, { oculta: false });
      assert.equal(estMod.estado.sessoes.has('s-oc-1'), true, 'ao tornar visível, entra na barra lateral');
    } finally {
      if (!tinhaInsertBefore) delete proto.insertBefore;
      raiz.remove();
      restaurar();
      estMod.limparEstado();
    }
  });
});
