// Onboarding de pasta padrão vs. pasta existente em Configurações › Áreas,
// guia Primeiros passos (areas + maquinas) e dica de pasta padrão no pareamento de nós.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import {
  estado, limparEstado, ouvir, salvarPastaNo, resolverPastasParaArea, pastaInvalidaParaArea, rotuloPerfilCredencial,
} from '../crates/servico/web/ativos/js/estado.js';
import { VistaConfig } from '../crates/servico/web/ativos/js/lazy/config.js';
import { PRIMEIROS_PASSOS, PainelAtualizacoes } from '../crates/servico/web/ativos/js/lazy/n4t-config-b.js';
import { PainelAgentes } from '../crates/servico/web/ativos/js/lazy/n4t-config-agentes.js';
import { abrirNovaSessao } from '../crates/servico/web/ativos/js/lazy/novaSessao.js';
import { VistaNos } from '../crates/servico/web/ativos/js/lazy/nos.js';

const clicar = (el) => el.dispatch('click');
const assentar = (ms = 25) => new Promise((r) => setTimeout(r, ms));

describe('Onboarding · pasta padrão do CorpPane vs. pasta existente', () => {
  test('PRIMEIROS_PASSOS inclui configuração de pasta/Áreas e conexão de máquina (nó)', () => {
    assert.ok(PRIMEIROS_PASSOS.some(([id]) => id === 'areas'), 'passo areas no guia');
    assert.ok(PRIMEIROS_PASSOS.some(([id, , alvo]) => id === 'maquinas' && alvo === 'vista:conexoes'), 'passo maquinas direciona para conexões');
  });

  test('Configurações › Áreas oferece escolher entre pasta padrão do CorpPane e pasta existente', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    limparEstado();
    estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };
    estado.areas = [{ id: 'trabalho', nome: 'Trabalho', cor: 'ambar', caminho: '/srv/corppane/areas/trabalho' }];
    estado.areaAtiva = 'trabalho';
    globalThis.fetch = async (url, init = {}) => {
      const u = String(url);
      const metodo = (init.method || 'GET').toUpperCase();
      const corpo = init.body ? JSON.parse(init.body) : null;
      chamadas.push({ metodo, url: u, corpo });
      const mk = (obj, status = 200) => ({ ok: status >= 200 && status < 300, status, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
      if (u.startsWith('/api/v1/areas') && metodo === 'GET') return mk({ ok: true, areas: estado.areas });
      if (u === '/api/v1/areas' && metodo === 'POST') return mk({ ok: true, area: { id: corpo.id, nome: corpo.nome } }, 201);
      return mk({ ok: true });
    };

    const raiz = document.createElement('div');
    document.body.append(raiz);
    const v = new VistaConfig(raiz, {
      aoTrocarArea: () => {},
      aoRecarregarAreas: () => {},
      aoMudarTema: () => {},
      obterPreferenciaTema: () => 'sistema',
      aoMudarAparencia: () => {},
    });
    try {
      v.definirSecao('areas');
      await assentar(40);

      const form = raiz.querySelector('form[aria-label="Nova área de trabalho"]');
      assert.ok(form, 'formulário Nova área presente');

      const btPadrao = form.querySelector('[data-origem-pasta="vazia"]');
      const btExistente = form.querySelector('[data-origem-pasta="pasta_existente"]');
      const blocoExistente = form.querySelector('[data-bloco-pasta-existente="1"]');
      const previa = form.querySelector('[data-previa-pasta-padrao="1"]');
      assert.equal(btPadrao.getAttribute('aria-checked'), 'true', 'começa em Criar pasta padrão');
      assert.equal(btExistente.getAttribute('aria-checked'), 'false');
      assert.equal(Boolean(blocoExistente.hidden), true, 'campo de pasta existente começa oculto');
      assert.equal(Boolean(previa.hidden), false, 'prévia da pasta padrão visível');

      // 1) Criar área usando a pasta padrão do CorpPane
      const inpId = form.querySelector('input[aria-label="Slug da nova área"]');
      const inpNome = form.querySelector('input[aria-label="Nome da nova área"]');
      inpId.value = 'marketing';
      inpId.dispatch('input');
      assert.match(previa.textContent, /\/srv\/corppane\/areas\/marketing/);
      inpNome.value = 'Marketing';
      form.dispatch('submit');
      await assentar(40);

      const posts1 = chamadas.filter((c) => c.metodo === 'POST' && c.url === '/api/v1/areas');
      assert.equal(posts1.length, 1);
      assert.equal(posts1[0].corpo.id, 'marketing');
      assert.equal(posts1[0].corpo.origem, 'vazia');
      assert.equal('caminho' in posts1[0].corpo, false, 'não manda caminho manual no modo pasta padrão');

      // 2) Alternar para "Usar uma pasta que já tenho" exige o caminho e envia origem=pasta_existente
      const form2 = raiz.querySelector('form[aria-label="Nova área de trabalho"]');
      const btExistente2 = form2.querySelector('[data-origem-pasta="pasta_existente"]');
      clicar(btExistente2);
      assert.equal(btExistente2.getAttribute('aria-checked'), 'true');
      assert.equal(form2.querySelector('[data-bloco-pasta-existente="1"]').hidden, false);

      form2.querySelector('input[aria-label="Slug da nova área"]').value = 'loja';
      form2.querySelector('input[aria-label="Nome da nova área"]').value = 'Loja';
      form2.dispatch('submit');
      await assentar(20);
      assert.equal(chamadas.filter((c) => c.metodo === 'POST' && c.url === '/api/v1/areas').length, 1, 'bloqueia envio sem caminho');

      form2.querySelector('[data-campo="pasta-existente-area"]').value = '/srv/corppane/areas/loja-existente';
      form2.dispatch('submit');
      await assentar(40);

      const posts2 = chamadas.filter((c) => c.metodo === 'POST' && c.url === '/api/v1/areas');
      assert.equal(posts2.length, 2);
      assert.equal(posts2[1].corpo.origem, 'pasta_existente');
      assert.equal(posts2[1].corpo.caminho, '/srv/corppane/areas/loja-existente');
    } finally {
      raiz.remove();
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('Pareamento de máquina informa a pasta padrão e o vínculo automático', () => {
    const des = instalarDomFalso();
    limparEstado();
    estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };
    estado.nosSituacao = 'ok';
    estado.nos = [];
    estado.pareamentos = [];
    estado.codigoPareamento = { codigo: 'ABCD-1234', expira_em: new Date(Date.now() + 600000).toISOString(), endereco: 'wss://srv:24283', executavel: 'motor' };
    const raiz = document.createElement('div');
    document.body.append(raiz);
    try {
      const vn = new VistaNos(raiz);
      vn.render();
      const dica = raiz.querySelector('[data-dica-pasta-padrao="1"]');
      assert.ok(dica, 'dica da pasta padrão presente no cartão de pareamento');
      assert.match(dica.textContent, /corppane\/areas\/trabalho/);
      assert.match(dica.textContent, /vinculada automaticamente/i);
    } finally {
      raiz.remove();
      limparEstado();
      des();
    }
  });

  test('Nova conversa traduz pasta-mãe /srv/corppane/areas para a pasta da área ativa e limpa perfil c10-ct', async () => {
    const areas = [
      { id: 'trabalho', nome: 'Trabalho', cor: 'ambar', caminho: '/srv/corppane/areas/trabalho' },
      { id: 'marketing', nome: 'Marketing', cor: 'azul', caminho: '/srv/corppane/areas/marketing' },
    ];
    assert.deepEqual(
      resolverPastasParaArea(['/srv/corppane/areas'], 'trabalho', areas),
      ['/srv/corppane/areas/trabalho'],
      'substitui a raiz das áreas pela subpasta da área ativa (evita PS-A1)',
    );
    assert.deepEqual(
      resolverPastasParaArea(['/srv/corppane/areas', '/srv/corppane/areas/marketing'], 'trabalho', areas),
      ['/srv/corppane/areas/trabalho'],
      'remove pastas de outras áreas',
    );
    assert.deepEqual(
      resolverPastasParaArea(['/srv/corppane/areas'], 'trabalho', [{ id: 'trabalho', nome: 'Trabalho', caminho: '' }]),
      ['/srv/corppane/areas/trabalho'],
      'mesmo sem caminho de admin, resolve /srv/corppane/areas para /srv/corppane/areas/trabalho',
    );
    assert.deepEqual(
      resolverPastasParaArea(['C:\\projetos'], 'trabalho', areas),
      ['C:\\projetos'],
      'não interfere em pastas de nós remotos Windows',
    );
    assert.equal(pastaInvalidaParaArea('/srv/corppane/areas', 'trabalho', areas), true);
    assert.equal(pastaInvalidaParaArea('/srv/corppane/areas/trabalho', 'trabalho', areas), false);
    assert.equal(
      rotuloPerfilCredencial({ nome: 'c10-ct_9515903a9565209eb698bd2d', tipo: 'login_no_agente', estado: 'desconhecido' }, true),
      'Conta 951590 · assinatura · não conferido',
    );

    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    limparEstado();
    estado.eu = { pessoa: 'lucas', nome: 'Lucas', papel: 'administrador', tipo_ator: 'pessoa' };
    estado.areas = areas;
    estado.areaAtiva = 'trabalho';
    estado.nos = [{
      no: 'lucasguedes-me',
      nome: 'lucasguedes-me',
      dono: 'lucas',
      estado_conexao: 'conectado',
      ultimo_estado: {
        agentes: [{ agente: 'claude', instalado: true }],
        perfis: [{ nome: 'c10-ct_9515903a9565209eb698bd2d', agente: 'claude', tipo: 'login_no_agente', estado: 'desconhecido' }],
        politica: { valida: true, pastas_permitidas: ['/srv/corppane/areas'] },
      },
    }];
    // Simula pasta-mãe inválida salva anteriormente no localStorage.
    salvarPastaNo('lucasguedes-me', '/srv/corppane/areas', 'trabalho');
    globalThis.fetch = async (url) => ({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-type': 'application/json' }),
      json: async () => (String(url).includes('/estado') ? { ok: true, estado: estado.nos[0].ultimo_estado } : { ok: true, resultado: {} }),
    });
    try {
      const dlg = abrirNovaSessao('lucasguedes-me');
      await assentar(40);
      const inpPasta = dlg.querySelector('input[name="pasta"]');
      assert.equal(inpPasta.value, '/srv/corppane/areas/trabalho', 'pré-preenche a subpasta da área, nunca /srv/corppane/areas');
      const chips = [...dlg.querySelectorAll('button[data-pasta]')].map((b) => b.getAttribute('data-pasta'));
      assert.deepEqual(chips, ['/srv/corppane/areas/trabalho']);
      const optPerfil = dlg.querySelector('select[name="perfil"]').querySelector('option');
      assert.equal(optPerfil.value, 'c10-ct_9515903a9565209eb698bd2d');
      assert.equal(optPerfil.textContent, 'Conta 951590 · assinatura · não conferido');
      dlg.close();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('Adicionar conta sinaliza CLI ausente na máquina com comando de instalação e evita POST 422 cego', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const posts = [];
    limparEstado();
    estado.eu = { pessoa: 'lucas', nome: 'Lucas', papel: 'administrador', tipo_ator: 'pessoa' };
    estado.nos = [{
      no: 'lucasguedes-me',
      nome: 'lucasguedes-me',
      dono: 'lucas',
      estado_conexao: 'conectado',
      ultimo_estado: {
        agentes: [
          { agente: 'codex', instalado: false },
          { agente: 'claude', instalado: true },
        ],
      },
    }];
    globalThis.fetch = async (url, init = {}) => {
      const u = String(url);
      const metodo = (init.method || 'GET').toUpperCase();
      if (metodo === 'POST' && u.endsWith('/api/v1/config/agentes/contas')) posts.push(u);
      const mk = (obj) => ({ ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
      if (u.includes('/api/v1/config/agentes/contas')) {
        return mk({
          ok: true,
          contas: [],
          agentes: [
            { provedor: 'codex', ligado: true, tipos_aceitos: ['login_assinatura', 'chave_api'], regra: 'so_propria' },
            { provedor: 'claude', ligado: true, tipos_aceitos: ['login_assinatura', 'chave_api'], regra: 'so_propria' },
          ],
          avisos_vigentes: { cobranca: 'v1', risco_time: 'r1' },
        });
      }
      if (u.includes('/api/v1/agentes/limites')) return mk({ contas: [] });
      if (u.includes('/api/v1/config/agentes/regras')) return mk({ regras: [] });
      if (u.includes('/api/v1/config/agentes/consumo')) return mk({ linhas: [], total: {} });
      return mk({ ok: true });
    };
    const raiz = document.createElement('div');
    document.body.append(raiz);
    const p = new PainelAgentes({
      aoMudar() {
        const nos = p.render();
        raiz.replaceChildren(...(Array.isArray(nos) ? nos : [nos]).filter(Boolean));
      },
    });
    try {
      p.aoMudar();
      await assentar(40);
      p.aoMudar();

      // Botão geral "Adicionar conta" deve pré-selecionar claude (única CLI instalada no nó).
      clicar(raiz.querySelector('[data-acao="adicionar-conta"]'));
      await assentar(10);
      const dlg = document.body.querySelectorAll('dialog[open]').slice(-1)[0];
      const selAg = dlg.querySelector('select[aria-label="Agente"]');
      assert.equal(selAg.value, 'claude', 'pré-seleciona agente cuja CLI está instalada no nó');
      const optCodex = [...selAg.querySelectorAll('option')].find((o) => o.value === 'codex');
      assert.match(optCodex.textContent, /CLI não instalada nesta máquina/);
      assert.equal(dlg.querySelector('[data-bloco="cli-ausente"]').hidden, true);

      // Trocar para codex exibe guia de instalação e impede POST cego que daria conta.provedor_desligado.
      selAg.value = 'codex';
      selAg.dispatch('change');
      const aviso = dlg.querySelector('[data-bloco="cli-ausente"]');
      assert.equal(aviso.hidden, false);
      assert.match(aviso.textContent, /@zed-industries\/codex-acp/);
      assert.ok(aviso.querySelector('[data-acao="copiar-cmd-cli"]'), 'botão copiar comando presente');

      clicar(dlg.querySelector('[data-acao="dialogo-ok"]'));
      await assentar(20);
      assert.equal(posts.length, 0, 'não dispara POST /contas quando CLI já está sabidamente ausente');
      assert.match(dlg.querySelector('[role="alert"]').textContent, /não está instalada/i);
      dlg.close();
    } finally {
      p.zerar();
      raiz.remove();
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('Atualizações desabilita Procurar agora e evita 503 quando verificacao_configurada === false', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const postsVerificar = [];
    limparEstado();
    estado.eu = { pessoa: 'lucas', nome: 'Lucas', papel: 'administrador', tipo_ator: 'pessoa' };
    globalThis.fetch = async (url, init = {}) => {
      const u = String(url);
      const metodo = (init.method || 'GET').toUpperCase();
      if (metodo === 'POST' && u.endsWith('/api/v1/config/atualizacoes/verificar')) postsVerificar.push(u);
      return {
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => ({
          ok: true,
          verificacao_configurada: false,
          modo_atualizacao: 'nao_configurada',
          instalada: '0.1.0',
          estado: { canal: 'estavel' },
        }),
      };
    };
    const raiz = document.createElement('div');
    document.body.append(raiz);
    const pa = new PainelAtualizacoes({
      aoMudar() {
        const nos = pa.render();
        raiz.replaceChildren(...(Array.isArray(nos) ? nos : [nos]).filter(Boolean));
      },
    });
    try {
      pa.aoMudar();
      await assentar(40);
      pa.aoMudar();
      const bt = raiz.querySelector('[data-acao="procurar-atualizacao"]');
      assert.ok(bt, 'botão Procurar agora presente');
      assert.equal(Boolean(bt.disabled), true, 'desabilitado sem configuração');
      await pa.verificar();
      assert.equal(postsVerificar.length, 0, 'não dispara POST /verificar que daria 503');
    } finally {
      pa.zerar();
      raiz.remove();
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });
});
