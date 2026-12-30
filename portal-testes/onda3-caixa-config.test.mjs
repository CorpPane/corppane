// Testes unitários e de integração DOM da Onda 3 (Caixa + Config):
// - Unificação do botão de áudio na Caixa (n3a-caixa.js)
// - Seletor completo de modelos no roteador (caixa-orq.js e n4t-config-a.js) + elEscolhas em Opções
// - Escritório ao vivo, Cotas mostrador, Caixa Quadro (5 raias, Continuar, Enviados)
// - Melhorias em /config/agentes (n4t-config-agentes.js)
// - Auditoria CSP C-8 / Trusted Types e teto de tamanho lazy (<= 60 KiB)

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';

import { instalarDomFalso } from './dom-falso.mjs';
import { WEB } from './medir.mjs';
import { estado, limparEstado, ouvir, sessaoParada } from '../crates/servico/web/ativos/js/estado.js';
import { VistaCaixa } from '../crates/servico/web/ativos/js/caixa.js';
import { VistaPorTi } from '../crates/servico/web/ativos/js/vistas.js';
import { envolverCaixa } from '../crates/servico/web/ativos/js/lazy/n3a-caixa.js';
import { normalizarOpcoesRoteador } from '../crates/servico/web/ativos/js/lazy/caixa-orq.js';
import { agentesAtivosEscritorio } from '../crates/servico/web/ativos/js/lazy/escritorio-vivo.js';
import { resumirCotasPainel } from '../crates/servico/web/ativos/js/lazy/cotas-mostrador.js';
import {
  RAIAS_QUADRO, sessaoPodeContinuar, classificarRaiaQuadro, agruparQuadro, montarListaEnviados,
  calcularEtapasPedido, rotuloModeloColega, resumoColegasTexto, rodapeVivoTexto,
} from '../crates/servico/web/ativos/js/lazy/caixa-quadro.js';
import { coletarModelosRoteador, PainelTrabalho, PainelDitado } from '../crates/servico/web/ativos/js/lazy/n4t-config-a.js';
import { PainelAgentes, textoErroAg } from '../crates/servico/web/ativos/js/lazy/n4t-config-agentes.js';
import { PainelConectores } from '../crates/servico/web/ativos/js/lazy/n4t-conexoes.js';

const clicar = (el) => el.dispatch('click');
const mudar = (el) => el.dispatch('change');
const assentar = (ms = 25) => new Promise((r) => setTimeout(r, ms));

describe('Onda 3 · Modelos do roteador (caixa-orq.js e n4t-config-a.js)', () => {
  test('normalizarOpcoesRoteador preserva A3 em null e mescla todos os modelos quando servidor envia catálogo', () => {
    const semServidor = normalizarOpcoesRoteador(null, [{ valor: 'codex/gpt-5.4', nome: 'Codex' }]);
    assert.deepEqual(
      semServidor.modelosRoteador.map((m) => m.valor),
      ['jev', 'antigravity/gemini-helium-low', 'haiku', 'sonnet', 'opus'],
    );
    assert.equal(
      semServidor.modelosRoteador.some((m) => m.valor.includes('/') && m.valor !== 'antigravity/gemini-helium-low'),
      false,
    );

    const comCatalogo = normalizarOpcoesRoteador({
      roteador: {
        opcoes: {
          modelos_roteador: [{ valor: 'jev', nome: 'JEV' }, { valor: 'haiku', nome: 'Haiku' }],
          modelos_tarefa: [
            { valor: 'haiku', nome: 'Haiku' },
            { valor: 'codex/gpt-5.4', nome: 'Codex · GPT-5.4' },
            { valor: 'grok/grok-4', nome: 'Grok 4' },
          ],
        },
      },
    }, [
      { valor: 'grok/grok-4', nome: 'Grok 4' },
      { valor: 'antigravity/gemini-2.5-pro', nome: 'Gemini 2.5 Pro' },
    ]);
    assert.deepEqual(
      comCatalogo.modelosRoteador.map((m) => m.valor),
      ['jev', 'haiku', 'codex/gpt-5.4', 'grok/grok-4', 'antigravity/gemini-2.5-pro'],
    );
  });

  test('coletarModelosRoteador une modelos_disponiveis, opcoes do roteador, modelos sondados nos nós e r.modelo customizado', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.orqEstado = {
        roteador: {
          opcoes: {
            modelos_roteador: [{ valor: 'jev', nome: 'JEV' }, { valor: 'haiku', nome: 'Claude Haiku' }],
            modelos_tarefa: [{ valor: 'codex/gpt-5.4', nome: 'Codex · GPT-5.4' }],
          },
        },
      };
      estado.nos = [{
        no: 'no-1',
        ultimo_estado: {
          agentes: [
            { agente: 'claude', modelos: ['opus', 'haiku'] },
            { agente: 'grok', modelos: ['grok-4', { valor: 'grok/grok-mini', nome: 'Grok Mini' }] },
          ],
        },
      }];
      const lista = coletarModelosRoteador({ modelo: 'custom/meu-modelo', modelos_disponiveis: ['haiku', 'sonnet'] });
      const valores = lista.map(([v]) => v);
      assert.deepEqual(valores, ['haiku', 'sonnet', 'jev', 'codex/gpt-5.4', 'opus', 'grok/grok-4', 'grok/grok-mini', 'custom/meu-modelo']);
      assert.equal(new Set(valores).size, valores.length, 'sem duplicatas');

      globalThis.fetch = async (url) => ({
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => (String(url).includes('/roteador')
          ? { ok: true, roteador: { modelo: 'custom/meu-modelo', modelos_disponiveis: ['haiku', 'sonnet'], incluir_fora_caixa: false, segundo_plano: true }, classe_modo: 'pergunta_sempre', recuperacao: { retomar_apos_min: 30, lembrete_fechamento: true, contingencia_cota: true }, limites_maquina: [], etag: 'r1' }
          : { ok: true, etag: 'vz1', stt: { modo: 'auto', provedor: 'local' }, tts: { modo: 'navegador', provedor: 'navegador' } }),
      });

      const painel = new PainelTrabalho({ aoMudar() {} });
      painel.render();
      await assentar();
      const nos = painel.render();
      const el = document.createElement('div');
      el.append(...nos);
      const opts = [...el.querySelector('select[aria-label="Modelo de triagem"]').querySelectorAll('option')].map((o) => o.value);
      assert.ok(opts.includes('codex/gpt-5.4'));
      assert.ok(opts.includes('grok/grok-4'));
      assert.ok(opts.includes('custom/meu-modelo'));

      // PainelDitado mantém fallback seguro se n4t-config-voz.js não existir no worktree
      const voz = new PainelDitado({ aoMudar() {} });
      voz.render();
      await assentar();
      const nosVoz = voz.render();
      assert.ok(Array.isArray(nosVoz) && nosVoz.length > 0, 'fallback do painel Voz funciona sem n4t-config-voz.js');
      voz.zerar();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });
});

describe('Onda 3 · Funções puras (escritorio-vivo, cotas-mostrador, caixa-quadro)', () => {
  test('agentesAtivosEscritorio filtra rodando e esperando_permissao e ordena Por ti primeiro', () => {
    const ativos = agentesAtivosEscritorio([
      { sessao: 's-livre', agente: 'claude', estado: 'livre', titulo: 'Parada' },
      { sessao: 's-rod', agente: 'codex', estado: 'rodando', titulo: 'Build', ultima_atividade: '2026-12-17T10:00:00Z', funcionario: { slug: 'backend', nome: 'Marina', cargo: 'Backend' } },
      { sessao: 's-perm', agente: 'claude', estado: 'esperando_permissao', titulo: 'Deploy', ultima_atividade: '2026-12-17T09:00:00Z', funcionario: { slug: 'infra', nome: 'Carlos', especialidade: 'Infraestrutura' } },
    ]);
    assert.deepEqual(ativos.map((a) => a.sessao), ['s-perm', 's-rod']);
    assert.equal(ativos[0].cargo, 'Infraestrutura');
    assert.equal(ativos[1].nome, 'Marina');
    assert.equal(ativos[1].tarefa, 'Build');
  });

  test('resumirCotasPainel consolida janelas 5h/semanal, sem_cota_total e troca automática', () => {
    const agora = Date.UTC(2026, 11, 17, 12, 0, 0);
    const r = resumirCotasPainel({
      contas: [
        {
          conta_id: 'ct-1',
          apelido: 'Claude Pro',
          provedor: 'claude',
          estado_conta: 'ativa',
          grupos: [{ grupo_cota: 'padrao', uso_5h_pct: 35.4, uso_semanal_pct: 70.8, volta_5h_em: Math.floor(agora / 1000) + 1800, livre: true }],
        },
        {
          conta_id: 'ct-2',
          apelido: 'Codex Reserva',
          provedor: 'codex',
          estado_conta: 'ativa',
          grupos: [{ grupo_cota: 'codex', uso_5h_pct: 100, uso_semanal_pct: 90, volta_5h_em: Math.floor(agora / 1000) + 3600, livre: false }],
        },
      ],
      resumo_por_grupo: [{ provedor: 'claude', grupo_cota: 'padrao', contas_livres: 1, contas_total: 1 }],
      esperas_ativas_qtd: 2,
      sem_cota_total: false,
    }, { troca_automatica: true, itens: [{ conta_id: 'ct-1', entra: true }, { conta_id: 'ct-2', entra: true }] }, agora);

    assert.equal(r.contas.length, 2);
    assert.equal(r.contas[0].uso5h, 35);
    assert.equal(r.contas[0].usoSem, 71);
    assert.equal(r.contas[0].livre, true);
    assert.equal(r.contas[1].livre, false);
    assert.equal(r.trocaAutomatica, true);
    assert.equal(r.elegiveisTroca, 2);
    assert.equal(r.esperasAtivas, 2);
  });

  test('caixa-quadro classifica 5 raias, detecta sessaoPodeContinuar e monta Enviados cronologicamente', () => {
    assert.deepEqual(RAIAS_QUADRO.map(([id]) => id), ['fila', 'rodando', 'porti', 'parou', 'concluidos']);

    assert.equal(sessaoPodeContinuar({ estado: 'erro' }), true);
    assert.equal(sessaoPodeContinuar({ estado: 'cancelada' }), true);
    assert.equal(sessaoPodeContinuar({ estado: 'interrompida' }), true);
    assert.equal(sessaoPodeContinuar({ estado: 'livre', interrompida: true }), true);
    assert.equal(sessaoPodeContinuar({ estado: 'fechada', falhou: true }), true);
    assert.equal(sessaoPodeContinuar({ estado: 'fechada', erro: 'timeout' }), true);
    assert.equal(sessaoPodeContinuar({ estado: 'fechada' }), false);
    assert.equal(sessaoPodeContinuar({ estado: 'rodando' }), false);
    assert.equal(sessaoPodeContinuar({ estado: 'dormindo', interrompida: true, orq: { situacao: 'concluida' } }), false);
    assert.equal(sessaoParada({ estado: 'dormindo', interrompida: true, orq: { situacao: 'concluida' } }), false);
    assert.equal(sessaoParada({ estado: 'erro', interrompida: true, orq: { situacao: 'concluida' } }), true);

    assert.equal(classificarRaiaQuadro({ estado: 'livre' }, 0), 'fila');
    assert.equal(classificarRaiaQuadro({ estado: 'rodando' }, 0), 'rodando');
    assert.equal(classificarRaiaQuadro({ estado: 'esperando_permissao' }, 0), 'porti');
    assert.equal(classificarRaiaQuadro({ estado: 'rodando' }, 2), 'porti');
    assert.equal(classificarRaiaQuadro({ estado: 'erro' }, 0), 'parou');
    assert.equal(classificarRaiaQuadro({ estado: 'fechada' }, 0), 'concluidos');
    // Sessões livres/dormindo concluídas ou esperando ok não caem em "Na fila"
    assert.equal(classificarRaiaQuadro({ estado: 'livre', orq: { situacao: 'concluida' } }, 0), 'concluidos');
    assert.equal(classificarRaiaQuadro({ estado: 'dormindo', orq: { situacao: 'concluida' } }, 0), 'concluidos');
    assert.equal(classificarRaiaQuadro({ estado: 'dormindo', interrompida: true, orq: { situacao: 'concluida' } }, 0), 'concluidos');
    assert.equal(classificarRaiaQuadro({ estado: 'livre', orq: { situacao: 'esperando', esperando_ok: true } }, 0), 'porti');
    assert.equal(classificarRaiaQuadro({ estado: 'dormindo', orq: { situacao: 'parou' } }, 0), 'parou');
    assert.equal(classificarRaiaQuadro({ estado: 'livre', fila: { parada: true, itens: [{ id: '1' }] } }, 0), 'parou');
    assert.equal(classificarRaiaQuadro({ estado: 'livre', fila: { parada: false, itens: [{ id: '1' }] } }, 0), 'fila');
    assert.equal(classificarRaiaQuadro({ estado: 'livre', equipe: { delegados: [{ estado: 'trabalhando' }] } }, 0), 'rodando');
    assert.equal(classificarRaiaQuadro({ estado: 'dormindo' }, 0), 'concluidos');
    assert.equal(classificarRaiaQuadro({ estado: 'dormindo', orq: { situacao: 'trabalhando' } }, 0), 'concluidos');
    assert.equal(classificarRaiaQuadro({ estado: 'livre', ultimo_turno_fim: { motivo: 'fim' } }, 0), 'concluidos');
    assert.equal(classificarRaiaQuadro({ estado: 'livre', ultimo_turno_fim: { motivo: 'fim' }, orq: { situacao: 'esperando', esperando_ok: false } }, 0), 'fila');

    const sessoes = [
      { sessao: 's-1', agente: 'claude', estado: 'rodando', titulo: 'Implementar quadro', ultima_atividade: '2026-12-17T10:00:00Z' },
      { sessao: 's-2', agente: 'codex', estado: 'erro', titulo: 'Corrigir build', ultima_atividade: '2026-12-17T09:00:00Z' },
    ];
    const tBase = Date.parse('2026-12-17T11:00:00Z');
    const orq = {
      itens: [
        { id: 10, texto: 'Pedido novo na fila', estado: 'pendente', quem: '@front-ui', criado_em: tBase },
        { id: 11, texto: 'Pedido com falha', estado: 'erro', quem: '@backend', erro: 'Sem conta', criado_em: tBase + 500_000 },
        { id: 12, texto: 'Pedido em retentativa', estado: 'decidido', quem: '@sem-censura', erro: 'Nenhuma conta elegível', criado_em: tBase + 600_000 },
      ],
    };
    const mapa = agruparQuadro(sessoes, orq, { quem: '', busca: '', pendentesFn: () => 0 });
    assert.equal(mapa.get('rodando').length, 1);
    assert.equal(mapa.get('parou').length, 2); // s-2 + item 11
    assert.equal(mapa.get('fila').length, 2); // item 10 + item 12

    const enviados = montarListaEnviados(orq, sessoes, []);
    assert.equal(enviados[0].itemId, 12);
    assert.equal(enviados[0].podeRotear, true);
    assert.equal(enviados[0].podeDescartar, true);
    assert.equal(enviados[1].itemId, 11);
    assert.equal(enviados[1].podeRotear, true);
    assert.equal(enviados[1].podeDescartar, true);
    assert.equal(enviados[2].itemId, 10);
    assert.equal(enviados[2].podeDescartar, false);
  });
});

describe('Onda 3 · Integração Caixa (áudio único, Opções, Escritório ao vivo, Cotas, Quadro/Continuar/Enviados)', () => {
  test('monta todos os widgets na Caixa, unifica botão de áudio, move elEscolhas para Opções e executa Continuar/Quadro/Enviados', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    const abertas = [];
    const navegacoes = [];
    const soltarOuvir1 = ouvir('abrir-sessao', (ev) => abertas.push(ev.sessao));
    const soltarOuvir2 = ouvir('navegar', (ev) => navegacoes.push(ev));

    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
      estado.nos = [{
        no: 'no-leo', maquina: 'vps-leo', dono: 'leo', estado_conexao: 'conectado', autorizados: [],
        ultimo_estado: { agentes: [{ agente: 'claude', instalado: true }], perfis: [], politica: { valida: true, pastas_permitidas: ['/srv/trabalho'] } },
      }];
      estado.sessoesSituacao = 'ok';
      estado.permissoesSituacao = 'ok';
      estado.sessoes.set('s-ativa', {
        sessao: 's-ativa', agente: 'claude', estado: 'rodando', titulo: 'Refatorar API',
        no: 'no-leo', pasta: '/srv/trabalho', ultima_atividade: '2026-12-17T12:00:00Z',
        funcionario: { slug: 'backend', nome: 'Marina Costa', cargo: 'Backend' },
      });
      estado.sessoes.set('s-erro', {
        sessao: 's-erro', agente: 'codex', estado: 'erro', titulo: 'Rodar migração',
        no: 'no-leo', pasta: '/srv/trabalho', ultima_atividade: '2026-12-17T11:00:00Z',
        conversa_id: 77,
      });

      let orqItens = [
        { id: 90, texto: 'Ajustar layout', estado: 'erro', erro: 'Timeout', quem: '@backend', funcionario_slug: 'backend', funcionario_nome: 'Marina Costa', conversa_id: 77, conversa_titulo: 'Rodar migração' },
        { id: 91, texto: 'Subir release', estado: 'pendente', quem: '@backend', funcionario_slug: 'backend', funcionario_nome: 'Marina Costa' },
      ];

      globalThis.fetch = async (url, init = {}) => {
        const u = String(url);
        const metodo = (init.method || 'GET').toUpperCase();
        const corpo = init.body ? JSON.parse(init.body) : null;
        chamadas.push({ metodo, url: u, corpo });
        const mk = (obj, status = 200) => ({ ok: status >= 200 && status < 300, status, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
        if (u === '/api/orq/equipe') return mk({ funcionarios: [{ id: 10, slug: 'backend', nome: 'Marina Costa', cargo: 'Backend', ativo: true }] });
        if (u.startsWith('/api/orq/estado')) return mk({ eu: { modelo: 'jev', permissao: 'auto' }, roteador: { ligado: true }, itens: orqItens });
        if (u === '/api/orq/desktop/resumo') return mk({ nos: [] });
        if (u === '/api/v1/config/agentes/contas') {
          return mk({
            contas: [{ conta_id: 'c1', apelido: 'Claude Pro', provedor: 'claude', estado_conta: 'ativa', padrao: true, pode: { usar: true } }],
            fila: { troca_automatica: true, itens: [{ conta_id: 'c1', entra: true }] },
          });
        }
        if (u === '/api/v1/agentes/limites') {
          return mk({
            ok: true,
            contas: [{
              conta_id: 'c1', apelido: 'Claude Pro', provedor: 'claude', estado_conta: 'ativa',
              grupos: [{ grupo_cota: 'padrao', uso_5h_pct: 40, uso_semanal_pct: 65, livre: true }],
            }],
            resumo_por_grupo: [{ provedor: 'claude', grupo_cota: 'padrao', contas_livres: 1, contas_total: 1 }],
            sem_cota_total: false,
          });
        }
        if (u === '/api/v1/sessoes/s-erro/fila/soltar' && metodo === 'POST') return mk({ ok: true });
        if (u === '/api/v1/sessoes/s-erro/mensagens' && metodo === 'POST') return mk({ ok: true });
        if (u === '/api/orq/itens/90/destinar' && metodo === 'POST') return mk({ ok: true });
        if (u === '/api/orq/itens/90/descartar' && metodo === 'POST') {
          orqItens = orqItens.filter((x) => x.id !== 90);
          return mk({ ok: true });
        }
        return mk({});
      };

      envolverCaixa();
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.render();
      await vc.n3aP;
      await assentar(40);

      // 1. Apenas UM botão de áudio na barra principal; btArquivoAudio acessível ao abrir painel de áudio
      assert.ok(vc.btDitar, 'btDitar presente');
      assert.equal(vc.btEnviarAudio, undefined, 'btEnviarAudio duplicado removido');
      assert.equal(vc.elCompor.querySelectorAll('[data-acao="enviar-audio"]').length, 0, 'enviar-audio fora da barra principal');
      clicar(vc.btDitar);
      await assentar(20);
      assert.equal(vc.elDitado.hidden, false, 'elDitado abriu');
      assert.ok(vc.elDitado.querySelector('[data-acao="enviar-audio"]'), 'botão compacto de enviar áudio dentro de elDitado');

      // 2. elEscolhas está dentro de painelOpcoes (oculto por padrão, visível ao clicar em Opções)
      assert.equal(vc.caixaOrq.elementos.elEscolhas.parentNode, vc.painelOpcoes, 'elEscolhas movido para dentro de painelOpcoes');
      assert.equal(vc.painelOpcoes.hidden, true, 'painelOpcoes fechado inicialmente');
      clicar(vc.btOpcoes);
      assert.equal(vc.painelOpcoes.hidden, false, 'painelOpcoes abre ao clicar Opções');
      vc.caixaOrq.elementos.selFunc.value = '10';
      mudar(vc.caixaOrq.elementos.selFunc);
      assert.equal(vc.btOpcoes.getAttribute('data-tem-opcoes'), '1');

      // 3. Escritório ao vivo não duplica "Trabalhando agora" na Caixa
      assert.equal(raiz.querySelector('[data-escritorio-vivo="1"]'), null, 'Escritório ao vivo não deve duplicar Trabalhando agora');
      const agoraCards = raiz.querySelectorAll('.agora-cartao');
      assert.equal(agoraCards.length, 1);
      assert.match(agoraCards[0].textContent, /Refatorar API/);
      clicar(agoraCards[0]);
      assert.ok(abertas.includes('s-ativa'), 'clique em Trabalhando agora abre conversa');

      // 4. Mostrador de cotas não aparece na Caixa
      assert.equal(raiz.querySelector('[data-cotas-mostrador="1"]'), null, 'Cotas de IA não deve aparecer na Caixa');

      // 5. Botão Continuar na Lista + Quadro 5 raias + filtro sincronizado + Enviados
      const liErroLista = vc.lista.querySelector('button[data-sessao="s-erro"]').closest('.pedido-env');
      const btContLista = liErroLista && liErroLista.querySelector('[data-acao="continuar-sessao"]');
      assert.ok(btContLista, 'botão Continuar aparece no card em erro na visão Lista');
      assert.equal(liErroLista.classList.contains('pedido-com-continuar'), true, 'card com Continuar recebe classe pedido-com-continuar');
      assert.equal(liErroLista.querySelector('.caixa-pedido-acoes').classList.contains('erro'), true, 'rodapé de ações espelha estado erro do card');

      // Muda para Quadro (5 raias)
      clicar(raiz.querySelector('[data-modo-caixa="quadro"]'));
      const raias = [...raiz.querySelectorAll('.quadro-raia')];
      assert.equal(raias.length, 5);
      assert.deepEqual(raias.map((r) => r.getAttribute('data-raia')), ['fila', 'rodando', 'porti', 'parou', 'concluidos']);
      const btContQuadro = raiz.querySelector('.quadro-raia[data-raia="parou"]').querySelector('[data-acao="continuar-sessao"]');
      assert.ok(btContQuadro, 'botão Continuar aparece na raia Parou ou erro do Quadro');

      // Filtro sincronizado
      vc.campoBusca.value = 'Refatorar';
      vc.campoBusca.dispatch('input');
      assert.equal(raiz.querySelector('.quadro-raia[data-raia="rodando"]').querySelectorAll('.quadro-card').length, 1);
      assert.equal(raiz.querySelector('.quadro-raia[data-raia="parou"]').querySelectorAll('.quadro-card').length, 0);
      vc.campoBusca.value = '';
      vc.campoBusca.dispatch('input');

      // Clica Continuar no Quadro -> soltarFila + POST /mensagens
      clicar(btContQuadro);
      await assentar(30);
      assert.ok(chamadas.some((c) => c.metodo === 'POST' && c.url === '/api/v1/sessoes/s-erro/fila/soltar'), 'chamou soltarFila');
      assert.ok(chamadas.some((c) => c.metodo === 'POST' && c.url === '/api/v1/sessoes/s-erro/mensagens'), 'enviou retomada em /mensagens');

      // Visão Enviados
      clicar(raiz.querySelector('[data-modo-caixa="enviados"]'));
      const envItens = raiz.querySelectorAll('.caixa-enviado');
      assert.ok(envItens.length >= 2, 'Enviados lista itens roteados');
      const btAbrir = raiz.querySelector('.caixa-enviado').querySelector('[data-acao="abrir-conversa"]');
      assert.ok(btAbrir);
      const btRotear = raiz.querySelector('.caixa-enviado').querySelector('[data-acao="rotear-de-novo"]');
      assert.ok(btRotear);
      clicar(btRotear);
      await assentar(20);
      assert.ok(chamadas.some((c) => c.metodo === 'POST' && c.url === '/api/orq/itens/90/destinar'));

      const btDescartar = raiz.querySelector('.caixa-enviado').querySelector('[data-acao="descartar-item"]');
      assert.ok(btDescartar);
      clicar(btDescartar);
      await assentar(25);
      assert.ok(chamadas.some((c) => c.metodo === 'POST' && c.url === '/api/orq/itens/90/descartar'));

      // Alternador compacto de filtros (mobile) + badge de filtros ativos + reset no zerar()
      const barraCaixa = raiz.querySelector('.caixa-barra');
      const btFiltros = raiz.querySelector('[data-acao="caixa-filtros-toggle"]');
      const contFiltros = btFiltros && btFiltros.querySelector('.caixa-filtros-bt-cont');
      assert.ok(btFiltros, 'botão compacto de filtros montado na .caixa-barra');
      assert.equal(btFiltros.getAttribute('aria-expanded'), 'false');
      assert.equal(barraCaixa.getAttribute('data-filtros-abertos'), null);
      assert.equal(contFiltros.hidden, true);
      clicar(btFiltros);
      assert.equal(btFiltros.getAttribute('aria-expanded'), 'true');
      assert.equal(barraCaixa.getAttribute('data-filtros-abertos'), '1');
      assert.equal(vc.caixaQuadro.filtrosAbertos(), true);
      vc.campoBusca.value = 'oauth';
      vc.campoBusca.dispatch('input');
      assert.equal(btFiltros.getAttribute('data-tem-filtro'), '1');
      assert.equal(contFiltros.hidden, false);
      assert.equal(contFiltros.textContent, '1');
      vc.campoBusca.value = '';
      vc.campoBusca.dispatch('input');
      assert.equal(btFiltros.getAttribute('data-tem-filtro'), null);
      assert.equal(contFiltros.hidden, true);

      // zerar limpa tudo
      vc.zerar();
      assert.equal(vc.caixaQuadro.modo(), 'lista');
      assert.equal(vc.caixaQuadro.filtrosAbertos(), false);
      assert.equal(barraCaixa.getAttribute('data-filtros-abertos'), null);
      assert.equal(btFiltros.getAttribute('aria-expanded'), 'false');
      assert.equal(raiz.querySelector('[data-cotas-mostrador="1"]'), null);
      assert.equal(vc.btOpcoes.getAttribute('data-tem-opcoes'), '0');
      raiz.remove();
    } finally {
      soltarOuvir1();
      soltarOuvir2();
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('cards da Lista no estilo do site: stepper, Abriu N colegas com retorno expansível, Ao lado, Parar pedido e Retentar em Por ti', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    const aberturas = [];
    globalThis.fetch = async (url, opts = {}) => {
      const u = String(url);
      const m = (opts.method || 'GET').toUpperCase();
      chamadas.push({ metodo: m, url: u, corpo: opts.body });
      if (u.startsWith('/api/orq/estado')) return { ok: true, status: 200, headers: new Headers(), json: async () => ({ itens: [], entregas: [], eu: {} }) };
      if (u.startsWith('/api/orq/equipe')) return { ok: true, status: 200, headers: new Headers(), json: async () => ({ funcionarios: [] }) };
      if (u.includes('/fila/soltar')) return { ok: true, status: 200, headers: new Headers(), json: async () => ({ ok: true, resultado: { situacao: 'andando', itens: 0 } }) };
      return { ok: true, status: 200, headers: new Headers(), json: async () => ({ ok: true, resultado: { situacao: 'entregue_agora' } }) };
    };
    const soltar = ouvir('abrir-sessao', (x) => aberturas.push(x));
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', papel: 'dono' };
      estado.areaAtiva = 'trabalho';
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
      estado.sessoesSituacao = 'ok';
      estado.permissoesSituacao = 'ok';
      estado.nos = [{ no: 'n1', nome: 'corppane', conectada: true }];

      const equipeBruta = {
        delegados: [
          { sessao: 'd1', slug: 'engenharia', nome: 'Engenharia', agente: 'claude', modelo: 'claude-opus-5-5', estado: 'trabalhando', assunto: 'Implementar retry idempotente', nivel: 1 },
          { sessao: 'd2', slug: 'front-ui', nome: 'Front', agente: 'antigravity', modelo: 'gemini-4-neon', estado: 'trabalhando', assunto: 'Polir mobile 360 px', nivel: 1 },
          { sessao: 'd3', slug: 'revisao', nome: 'Revisão', papel: 'revisor', tipo: 'revisao', agente: 'codex', modelo: 'gpt-5.4', estado: 'trabalhando', assunto: 'Auditar segurança cross-model', nivel: 1 },
          { sessao: 'd4', slug: 'analista', nome: 'Analista', agente: 'dsh', modelo: 'deepseek-r2', estado: 'concluido', assunto: 'Baseline de latência p99', agora_faz: 'Baseline salvo: p99 48 ms, zero regressão.', atualizado_em: '2026-12-29T20:00:00Z', nivel: 1 },
          { sessao: 'd5', slug: 'extra', nome: 'Extra', agente: 'claude', modelo: 'claude-sonnet-5-5', estado: 'concluido', assunto: 'Validar métricas', atualizado_em: '2026-12-29T19:00:00Z', nivel: 1 },
          { sessao: 'd0', slug: 'antigo', nome: 'Antigo', agente: 'claude', modelo: 'claude-sonnet-5-5', estado: 'parou', superada: true, assunto: 'Tentativa 1', nivel: 1 },
        ],
      };
      const sessaoChefe = {
        sessao: 's-chefe',
        no: 'n1',
        agente: 'claude',
        funcionario: { slug: 'chefe', nome: 'Chefe' },
        estado: 'rodando',
        titulo: 'Lançar novo checkout v2',
        pasta: '/srv/checkout/v2',
        ultima_atividade: new Date().toISOString(),
        equipe: equipeBruta,
      };
      estado.sessoes.set('s-chefe', sessaoChefe);

      assert.equal(rotuloModeloColega(equipeBruta.delegados[0]), 'Claude');
      assert.equal(rotuloModeloColega(equipeBruta.delegados[1]), 'Gemini');
      assert.equal(rotuloModeloColega(equipeBruta.delegados[2]), 'Codex');
      assert.equal(rotuloModeloColega(equipeBruta.delegados[3]), 'DeepSeek');
      assert.match(resumoColegasTexto({ trabalhando: 3, concluidos: 1 }), /3 trabalhando · 1 respondeu/);
      assert.match(rodapeVivoTexto(sessaoChefe, { delegados: equipeBruta.delegados.slice(0, 5), resumo: { trabalhando: 3, concluidos: 1 } }), /@chefe coordenando 3 subagentes ativos · último retorno de @analista/);

      const etapas = calcularEtapasPedido(sessaoChefe, { delegados: equipeBruta.delegados.slice(0, 5), resumo: { trabalhando: 3, concluidos: 1 } });
      assert.deepEqual(etapas.map((e) => e.id), ['caixa', 'roteado', 'execucao', 'revisao', 'subir']);
      assert.equal(etapas[1].rotulo, 'Roteado · @chefe');
      assert.equal(etapas[2].estado, 'ativo');
      assert.equal(etapas[3].estado, 'ativo');

      envolverCaixa();
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.render();
      await vc.n3aP;
      await assentar(30);

      const li = vc.lista.querySelector('button[data-sessao="s-chefe"]').closest('.pedido-env');
      assert.ok(li.classList.contains('cx-site-card'), 'card recebeu classe visual do site');
      assert.equal(li.querySelectorAll('.cx-fluxo-passo').length, 5, 'stepper tem 5 etapas');
      assert.equal(li.querySelector('.ma-pedido-faixa').querySelectorAll('.ma-chip').length, 3, 'mostra apenas os 3 colegas trabalhando na hora');
      assert.match(li.querySelector('.cx-colegas-cab').textContent, /Abriu 5 colegas/);
      const btMais = li.querySelector('[data-acao="pedido-equipe-mais"]');
      assert.equal(btMais && btMais.textContent.trim(), '+2 mais', 'botão +2 mais para os 2 colegas não trabalhando');

      // Expandir +2 mais revela concluídos (com retorno expansível) e Tentativas anteriores, e recolhe de volta para os trabalhando
      clicar(btMais);
      assert.equal(li.querySelector('.ma-pedido-faixa').querySelectorAll('.ma-chip').length, 6, 'expandido mostra 5 colegas + 1 tentativa anterior');
      const det = li.querySelector('details.cx-colega-resp');
      assert.ok(det && det.textContent.includes('Ver retorno de @analista') && det.textContent.includes('p99 48 ms'));
      assert.ok(li.querySelector('.ma-superadas-tit').textContent.includes('Tentativas anteriores'));
      clicar(li.querySelector('[data-acao="pedido-equipe-menos"]'));
      assert.equal(li.querySelector('.ma-pedido-faixa').querySelectorAll('.ma-chip').length, 3);

      // 8 colegas com 1 trabalhando: mostra só 1 trabalhando e botão "+7 mais"
      estado.sessoes.set('s-oito', {
        sessao: 's-oito',
        no: 'n1',
        agente: 'claude',
        estado: 'rodando',
        titulo: 'Lote com 8 colegas',
        ultima_atividade: new Date().toISOString(),
        equipe: {
          delegados: [
            { sessao: 'o1', slug: 'ativo', nome: 'Ativo', agente: 'claude', estado: 'trabalhando', nivel: 1 },
            ...Array.from({ length: 7 }, (_, i) => ({
              sessao: `o${i + 2}`, slug: `col-${i + 2}`, nome: `Col ${i + 2}`, agente: 'claude', estado: 'concluido', nivel: 1,
            })),
          ],
        },
      });
      // 3 colegas com 0 trabalhando: mostra 0 linhas inicialmente e "+3 mais"
      estado.sessoes.set('s-zero', {
        sessao: 's-zero',
        no: 'n1',
        agente: 'claude',
        estado: 'livre',
        titulo: 'Lote finalizado',
        ultima_atividade: new Date().toISOString(),
        equipe: {
          delegados: Array.from({ length: 3 }, (_, i) => ({
            sessao: `z${i + 1}`, slug: `fim-${i + 1}`, nome: `Fim ${i + 1}`, agente: 'claude', estado: 'concluido', nivel: 1,
          })),
        },
      });
      vc.render();
      await assentar(20);
      const liOito = vc.lista.querySelector('button[data-sessao="s-oito"]').closest('.pedido-env');
      assert.match(liOito.querySelector('.cx-colegas-cab').textContent, /Abriu 8 colegas/);
      assert.equal(liOito.querySelector('.ma-pedido-faixa').querySelectorAll('.ma-chip').length, 1, '8 colegas com 1 trabalhando mostra só 1');
      assert.equal(liOito.querySelector('[data-acao="pedido-equipe-mais"]').textContent.trim(), '+7 mais');
      clicar(liOito.querySelector('[data-acao="pedido-equipe-mais"]'));
      assert.equal(liOito.querySelector('.ma-pedido-faixa').querySelectorAll('.ma-chip').length, 8, 'expandir +7 mais mostra todos os 8');
      clicar(liOito.querySelector('[data-acao="pedido-equipe-menos"]'));
      assert.equal(liOito.querySelector('.ma-pedido-faixa').querySelectorAll('.ma-chip').length, 1);

      const liZero = vc.lista.querySelector('button[data-sessao="s-zero"]').closest('.pedido-env');
      assert.match(liZero.querySelector('.cx-colegas-cab').textContent, /Abriu 3 colegas/);
      assert.equal(liZero.querySelector('.ma-pedido-faixa').querySelectorAll('.ma-chip').length, 0, '0 trabalhando não mostra chips recolhido');
      assert.equal(liZero.querySelector('[data-acao="pedido-equipe-mais"]').textContent.trim(), '+3 mais');
      clicar(liZero.querySelector('[data-acao="pedido-equipe-mais"]'));
      assert.equal(liZero.querySelector('.ma-pedido-faixa').querySelectorAll('.ma-chip').length, 3);
      estado.sessoes.delete('s-oito');
      estado.sessoes.delete('s-zero');
      vc.render();
      await assentar(20);

      // Ao lado abre em painel dividido e Parar pedido chama /parar
      clicar(li.querySelector('[data-acao="abrir-ao-lado"]'));
      assert.ok(aberturas.some((a) => a.sessao === 's-chefe' && a.emAba === true && a.dividir === true));
      clicar(li.querySelector('[data-acao="parar-pedido"]'));
      await assentar(20);
      assert.ok(chamadas.some((c) => c.metodo === 'POST' && c.url === '/api/v1/sessoes/s-chefe/parar'));

      // Contador do modo Quadro aparece atualizado
      const contQuadro = raiz.querySelector('[data-quadro-cont="1"]');
      assert.ok(contQuadro && contQuadro.textContent === '1');

      // sessaoParada ignora interrompida obsoleta em rodando/fechada e Retentar em Por ti reenvia continuação quando fila vazia
      assert.equal(sessaoParada({ estado: 'rodando', interrompida: true }), false);
      assert.equal(sessaoParada({ estado: 'fechada', interrompida: true }), false);
      assert.equal(sessaoParada({ estado: 'livre', interrompida: true }), true);

      estado.sessoes.set('s-inter', { sessao: 's-inter', no: 'n1', agente: 'antigravity', estado: 'erro', interrompida: true, titulo: 'Interrompida' });
      const raizPt = document.createElement('section');
      document.body.append(raizPt);
      const vpt = new VistaPorTi(raizPt, { aoRecarregar() {} });
      vpt.subvista = 'paradas';
      vpt.render();
      const btRet = raizPt.querySelector('[data-retentar-sessao="s-inter"]');
      assert.ok(btRet, 'botão Retentar aparece em Por ti');
      clicar(btRet);
      await assentar(25);
      assert.ok(chamadas.some((c) => c.metodo === 'POST' && c.url === '/api/v1/sessoes/s-inter/fila/soltar'));
      assert.ok(chamadas.some((c) => c.metodo === 'POST' && c.url === '/api/v1/sessoes/s-inter/mensagens'));
      assert.equal(estado.sessoes.get('s-inter').interrompida, false);

      raiz.remove();
      raizPt.remove();
    } finally {
      soltar();
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });
});

describe('Onda 3 · Melhorias em /config/agentes (n4t-config-agentes.js)', () => {
  test('+ Adicionar conta por provedor/vazio, apelido opcional, Atualizar e-mail, assinatura padrão em codex e nome da máquina', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.nos = [{ no: 'no-1', nome: 'srv800068', dono: 'leo', estado_conexao: 'conectado' }];

      let contasMock = [
        {
          conta_id: 'ct-1',
          apelido: 'Claude 1',
          provedor: 'claude',
          tipo: 'login_assinatura',
          escopo_conta: 'pessoal',
          estado_conta: 'ativa',
          identificacao: '',
          identificacao_mascarada: 'l•••@g•••',
          pode: { manter: true, renomear: true, pausar: true, remover: true },
          etag: 'e1',
        },
      ];
      const agentesMock = [
        { provedor: 'claude', ligado: true, tipos_aceitos: ['login_assinatura', 'chave_api'], regra: 'so_propria' },
        { provedor: 'codex', ligado: true, tipos_aceitos: ['login_assinatura', 'chave_api'], regra: 'so_propria' },
      ];

      globalThis.fetch = async (url, init = {}) => {
        const u = String(url);
        const metodo = (init.method || 'GET').toUpperCase();
        const corpo = init.body ? JSON.parse(init.body) : null;
        chamadas.push({ metodo, url: u, corpo });
        const mk = (obj, status = 200) => ({ ok: status >= 200 && status < 300, status, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
        if (u.includes('/api/v1/config/agentes/contas') && metodo === 'GET') {
          return mk({
            ok: true,
            contas: contasMock,
            agentes: agentesMock,
            provedores_sem_prova_no_no: [{ provedor: 'codex', no_id: 'no-1' }],
            avisos_vigentes: { cobranca: 'v1', risco_time: 'r1' },
          });
        }
        if (u.includes('/api/v1/agentes/limites')) return mk({ contas: [] });
        if (u.includes('/api/v1/config/agentes/regras')) return mk({ regras: [] });
        if (u.includes('/api/v1/config/agentes/consumo')) return mk({ linhas: [], total: {} });
        if (u.endsWith('/conferir') && metodo === 'POST') return mk({ ok: true });
        if (u.endsWith('/provar') && metodo === 'POST') return mk({ ok: true });
        if (u.endsWith('/api/v1/config/agentes/contas') && metodo === 'POST') return mk({ ok: true, conta_id: 'ct-nova' }, 201);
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
      p.aoMudar();
      await assentar(40);
      p.aoMudar();

      // 1. Botão "+ Adicionar conta" no grupo de provedor e "Atualizar e-mail" em linhaEmail
      const btProv = raiz.querySelector('[data-grupo-provedor="claude"]').querySelector('[data-acao="adicionar-conta-provedor"]');
      assert.ok(btProv, 'botão + Adicionar conta presente no bloco do provedor');
      const btAtualizarEmail = raiz.querySelector('[data-acao="atualizar-email"]');
      assert.ok(btAtualizarEmail, 'botão Atualizar e-mail presente quando identificacao vazia e mascarada presente');
      clicar(btAtualizarEmail);
      await assentar(20);
      assert.ok(chamadas.some((c) => c.metodo === 'POST' && c.url.includes('/ct-1/conferir')), 'Atualizar e-mail chama /conferir');

      // 2. Estado vazio exibe botões rápidos por provedor
      contasMock = [];
      p.recarregar();
      await assentar(30);
      p.aoMudar();
      const btRapidoCodex = [...raiz.querySelectorAll('[data-acao="adicionar-conta-rapido"]')].find((b) => b.getAttribute('data-provedor') === 'codex');
      assert.ok(btRapidoCodex, 'estado vazio exibe botão rápido por provedor');

      // 3. Abrir fluxo com codex pré-seleciona assinatura (sem prova prévia), mostra nome da máquina e permite apelido vazio
      clicar(btRapidoCodex);
      await assentar(10);
      const dlg = document.body.querySelectorAll('dialog[open]').slice(-1)[0];
      assert.ok(dlg, 'diálogo aberto');
      const segTipoDlg = dlg.querySelector('[data-seg="tipo-conta"]');
      assert.equal(segTipoDlg.querySelector('[data-valor="login_assinatura"]').getAttribute('aria-checked'), 'true', 'codex pré-seleciona login_assinatura');
      assert.equal(dlg.querySelector('[data-bloco="aviso-prova"]'), null, 'sem bloco de prova prévia');
      const selMaq = dlg.querySelector('select[aria-label="Máquina"]');
      assert.ok(selMaq, 'seletor de máquina presente');
      assert.equal(selMaq.value, 'no-1');
      assert.equal(selMaq.querySelector('option').textContent, 'srv800068');
      const inpApelido = dlg.querySelector('input[aria-label="Apelido"]');
      assert.match(inpApelido.getAttribute('placeholder'), /Opcional/i);

      // Trocar manualmente para chave_api e enviar sem apelido nem checkbox de cobrança
      clicar(segTipoDlg.querySelector('[data-valor="chave_api"]'));
      assert.equal(dlg.querySelector('input[aria-label="Estou ciente da cobrança por uso"]'), null, 'sem checkbox de cobrança por uso');
      dlg.querySelector('input[type="password"]').value = 'sk-openai-teste-1234';
      clicar(dlg.querySelector('[data-acao="dialogo-ok"]'));
      await assentar(25);
      assert.equal(dlg.querySelector('[role="alert"]').textContent, '');
      const postConta = chamadas.find((c) => c.metodo === 'POST' && c.url.endsWith('/api/v1/config/agentes/contas'));
      assert.ok(postConta, 'POST /contas aceito sem apelido obrigatório');
      assert.equal('apelido' in postConta.corpo, false, 'apelido vazio não é enviado');
      assert.equal(postConta.corpo.tipo, 'chave_api');
      assert.equal(postConta.corpo.provedor, 'codex');

      p.zerar();
      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('textoErroAg distingue agente.nao_instalado (503) de servidor.indisponivel', () => {
    const errAg = textoErroAg({ status: 503, codigo: 'agente.nao_instalado', mensagem: 'CLI ausente' });
    assert.equal(errAg, 'O CLI deste agente não está instalado nesta máquina. (agente.nao_instalado)');
    assert.doesNotMatch(errAg, /núcleo está indisponível/i);

    const errSrv = textoErroAg({ status: 503, codigo: 'servidor.indisponivel' });
    assert.equal(errSrv, 'O núcleo está indisponível agora. Tente de novo em instantes. (servidor.indisponivel)');
  });
});

describe('Onda 3 · Config do projeto no Roteador e nível sem especialista nos Conectores', () => {
  test('PainelTrabalho exibe interruptor carregar_config_do_projeto (padrão desligado, nota M-55) e envia no PUT /api/v1/config/roteador', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    let estadoRoteador = {
      ok: true,
      roteador: { modelo: 'jev', incluir_fora_caixa: false, segundo_plano: true },
      classe_modo: 'pergunta_sempre',
      recuperacao: { retomar_apos_min: 30, lembrete_fechamento: true, contingencia_cota: true },
      limites_maquina: [],
      etag: 'r-1',
    };

    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      globalThis.fetch = async (url, init = {}) => {
        const u = String(url);
        const metodo = (init.method || 'GET').toUpperCase();
        const corpo = init.body ? JSON.parse(init.body) : null;
        chamadas.push({ metodo, url: u, corpo });
        return {
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          json: async () => (metodo === 'GET' ? estadoRoteador : { ok: true }),
        };
      };

      const raiz = document.createElement('div');
      document.body.append(raiz);
      const desenhar = () => {
        const nos = painel.render();
        raiz.replaceChildren(...(Array.isArray(nos) ? nos : [nos]).filter(Boolean));
      };
      const painel = new PainelTrabalho({ aoMudar: desenhar });
      desenhar();
      await assentar(30);
      desenhar();

      const swProj = raiz.querySelector('[data-switch="config-projeto"]');
      assert.ok(swProj, 'interruptor config-projeto presente no cartão Roteador');
      assert.equal(swProj.getAttribute('aria-checked'), 'false', 'começa desligado por padrão');
      assert.match(raiz.textContent, /M-55/);
      assert.match(raiz.textContent, /pastas confiáveis/);

      clicar(raiz.querySelector('[data-acao="salvar-roteador"]'));
      await assentar(25);
      const put1 = chamadas.filter((c) => c.metodo === 'PUT' && c.url.endsWith('/api/v1/config/roteador')).at(-1);
      assert.ok(put1, 'PUT /api/v1/config/roteador disparado');
      assert.equal(put1.corpo.roteador.carregar_config_do_projeto, false);

      clicar(raiz.querySelector('[data-switch="config-projeto"]'));
      await assentar(10);
      assert.equal(raiz.querySelector('[data-switch="config-projeto"]').getAttribute('aria-checked'), 'true');
      clicar(raiz.querySelector('[data-acao="salvar-roteador"]'));
      await assentar(25);
      const put2 = chamadas.filter((c) => c.metodo === 'PUT' && c.url.endsWith('/api/v1/config/roteador')).at(-1);
      assert.equal(put2.corpo.roteador.carregar_config_do_projeto, true);

      estadoRoteador = {
        ...estadoRoteador,
        roteador: { ...estadoRoteador.roteador, carregar_config_do_projeto: true },
        etag: 'r-2',
      };
      painel.zerar();
      desenhar();
      await assentar(30);
      desenhar();
      assert.equal(raiz.querySelector('[data-switch="config-projeto"]').getAttribute('aria-checked'), 'true', 'lê true do GET');

      painel.zerar();
      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('PainelConectores exibe seletor "Conversas gerais (sem especialista)" e envia nivel_sem_funcionario no PUT /permissoes', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    const conectoresMock = [
      {
        id: 'bot-afiliado',
        nome: 'Bot do Afiliado',
        estado: 'ligado',
        escopo: 'equipe',
        chave_nome: 'k1',
        etag: 'c-1',
        permissoes: { dev: 'leitura' },
        nivel_sem_funcionario: null,
      },
      {
        id: 'github',
        nome: 'GitHub',
        estado: 'ligado',
        escopo: 'equipe',
        chave_nome: 'k2',
        etag: 'c-2',
        permissoes: { dev: 'leitura_escrita' },
        nivel_sem_funcionario: '',
      },
    ];

    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      globalThis.fetch = async (url, init = {}) => {
        const u = String(url);
        const metodo = (init.method || 'GET').toUpperCase();
        const corpo = init.body ? JSON.parse(init.body) : null;
        chamadas.push({ metodo, url: u, corpo });
        const mk = (obj) => ({ ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
        if (u === '/api/v1/conexoes/conectores') {
          return mk({ ok: true, conectores: conectoresMock, funcionarios: [{ slug: 'dev', nome: 'Dev' }] });
        }
        if (u === '/api/v1/conexoes/conectores/usos') return mk({ ok: true, usos: [] });
        if (u === '/api/v1/conexoes/conectores/pedidos') return mk({ ok: true, pedidos: [] });
        return mk({ ok: true });
      };

      const raiz = document.createElement('div');
      document.body.append(raiz);
      const painel = new PainelConectores({
        aoMudar() {
          const nos = painel.render();
          raiz.replaceChildren(...(Array.isArray(nos) ? nos : [nos]).filter(Boolean));
        },
      });
      painel.aoMudar();
      await assentar(30);
      painel.aoMudar();

      // Conector 1: nivel_sem_funcionario null -> 'nao', envia 'nao' ao salvar sem alterar
      const tr1 = raiz.querySelector('tr[data-conector="bot-afiliado"]');
      const bt1 = tr1 && tr1.querySelector('[data-acao="quem-usa-conector"]');
      assert.ok(bt1, 'botão Quem usa presente');
      clicar(bt1);
      await assentar(10);
      const dlg1 = document.body.querySelectorAll('dialog[open]').at(-1);
      assert.ok(dlg1, 'diálogo Quem usa aberto');
      const sel1 = dlg1.querySelector('select[aria-label="Conversas gerais (sem especialista)"]');
      assert.ok(sel1, 'seletor Conversas gerais (sem especialista) presente');
      assert.deepEqual([...sel1.querySelectorAll('option')].map((o) => o.value), ['nao', 'leitura', 'pede_aprovacao', 'leitura_escrita']);
      assert.equal(sel1.value, 'nao', 'null tratado como nao');
      assert.match(dlg1.textContent, /Bot do Afiliado/);

      clicar(dlg1.querySelector('[data-acao="dialogo-ok"]'));
      await assentar(25);
      const put1 = chamadas.find((c) => c.metodo === 'PUT' && c.url === '/api/v1/conexoes/conectores/bot-afiliado/permissoes');
      assert.ok(put1, 'PUT permissoes enviado para bot-afiliado');
      assert.equal(put1.corpo.nivel_sem_funcionario, 'nao');
      assert.deepEqual(put1.corpo.permissoes, { dev: 'leitura' });

      // Conector 2: string vazia -> 'nao'; trocar para 'pede_aprovacao' e salvar
      const tr2 = raiz.querySelector('tr[data-conector="github"]');
      const bt2 = tr2 && tr2.querySelector('[data-acao="quem-usa-conector"]');
      clicar(bt2);
      await assentar(10);
      const dlg2 = document.body.querySelectorAll('dialog[open]').at(-1);
      const sel2 = dlg2.querySelector('select[aria-label="Conversas gerais (sem especialista)"]');
      assert.equal(sel2.value, 'nao', 'string vazia tratada como nao');
      sel2.value = 'pede_aprovacao';
      mudar(sel2);
      clicar(dlg2.querySelector('[data-acao="dialogo-ok"]'));
      await assentar(25);
      const put2 = chamadas.find((c) => c.metodo === 'PUT' && c.url === '/api/v1/conexoes/conectores/github/permissoes');
      assert.ok(put2, 'PUT permissoes enviado para github');
      assert.equal(put2.corpo.nivel_sem_funcionario, 'pede_aprovacao');

      painel.zerar();
      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });
});

describe('Onda 3 · Auditoria CSP C-8 e orçamento de tamanho', () => {
  const arquivosJs = [
    'lazy/n3a-caixa.js',
    'lazy/caixa-orq.js',
    'lazy/escritorio-vivo.js',
    'lazy/cotas-mostrador.js',
    'lazy/caixa-quadro.js',
    'lazy/n4t-config-a.js',
    'lazy/n4t-config-agentes.js',
    'lazy/n4t-conexoes.js',
    'lazy/nos.js',
  ];
  const arquivosCss = [
    'css/lazy/escritorio-vivo.css',
    'css/lazy/cotas-mostrador.css',
    'css/lazy/caixa-quadro.css',
  ];

  for (const rel of arquivosJs) {
    test(`${rel}: zero innerHTML/.style/eval/console e <= 60 KiB gzip`, () => {
      const p = join(WEB, 'ativos', 'js', rel);
      const src = readFileSync(p, 'utf8');
      assert.doesNotMatch(src, /\.innerHTML|outerHTML|insertAdjacentHTML|\.style\b(?!sheet)|\beval\(|new Function\(|console\./);
      assert.ok(gzipSync(src).length <= 60 * 1024, `${rel} gzip <= 60 KiB`);
      if (['lazy/escritorio-vivo.js', 'lazy/cotas-mostrador.js', 'lazy/caixa-quadro.js'].includes(rel)) {
        assert.ok(statSync(p).size <= 60 * 1024, `${rel} bruto <= 60 KiB`);
      }
    });
  }

  for (const rel of arquivosCss) {
    test(`${rel}: sem transition: all e <= 60 KiB gzip`, () => {
      const p = join(WEB, 'ativos', rel);
      const src = readFileSync(p, 'utf8');
      assert.doesNotMatch(src, /transition:\s*all/);
      if (rel === 'css/lazy/caixa-quadro.css') {
        assert.doesNotMatch(src, /border-top:\s*1px\s+dashed/);
      }
      assert.ok(gzipSync(src).length <= 60 * 1024, `${rel} gzip <= 60 KiB`);
    });
  }
});

describe('Onda 3 · N-F07: +N em curso abre Conversas com filtro ativas', () => {
  test('Sidebar (+N em curso), VistaConversas.definirSubvista e main.js ativarVistaNaAba', async () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      const { Sidebar } = await import('../crates/servico/web/ativos/js/sidebar.js');
      const { VistaConversas } = await import('../crates/servico/web/ativos/js/vistas.js');

      for (const id of ['rail', 'rail-veu', 'bt-mob-menu', 'bt-rail-recolher', 'bt-area', 'area-cor', 'area-nome', 'area-sinal', 'menu-area', 'rail-vivo-sec', 'rail-vivo-cont', 'rail-vivo-lista', 'rail-apps-sec', 'rail-apps-lista']) {
        const tag = id === 'rail' ? 'aside' : id.startsWith('bt-') ? 'button' : 'div';
        const el = document.createElement(tag);
        el.id = id;
        document.body.append(el);
      }

      for (let i = 1; i <= 6; i++) {
        estado.sessoes.set(`s-v${i}`, { sessao: `s-v${i}`, estado: 'rodando', titulo: `T${i}`, ultima_atividade: new Date(1765900000000 + i * 1000).toISOString() });
      }
      const navegados = [];
      const sb = new Sidebar({ aoNavegar: (v, sub) => navegados.push([v, sub]) });
      sb.renderVivo();
      const btMais = document.getElementById('rail-vivo-lista').querySelector('.rail-mais-apps');
      assert.ok(btMais && btMais.textContent.includes('+2 em curso'));
      clicar(btMais);
      assert.deepEqual(navegados, [['conversas', 'ativas']]);

      const rConv = document.createElement('section');
      document.body.append(rConv);
      const vc = new VistaConversas(rConv, { aoRecarregar() {}, aoNova() {} });
      vc.definirSubvista('ativas');
      assert.equal(vc.filtro, 'ativas');
      assert.equal(estado.subvista.conversas, 'ativas');
      assert.equal(rConv.querySelector('[data-filtro="ativas"]').getAttribute('aria-selected'), 'true');
      assert.equal(rConv.querySelector('[data-filtro="todas"]').getAttribute('aria-selected'), 'false');

      vc.definirSubvista('desconhecida');
      assert.equal(vc.filtro, 'todas', 'fallback seguro para todas');

      const mainSrc = readFileSync(join(WEB, 'ativos', 'js', 'main.js'), 'utf8');
      assert.match(mainSrc, /vistas\.conversas\.definirSubvista\(aba\.subvista\);\s*aba\.subvista = null;/);
    } finally {
      limparEstado();
      des();
    }
  });
});

describe('Distribuição · Gestão de Áreas em Conexões › Máquinas (nos.js)', () => {
  test('botão Áreas aparece para o dono e abre o diálogo listando GET /api/v1/nos/{no}/areas', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', arquivada: false }];
      estado.nos = [{
        no: 'no-1',
        nome: 'srv800068',
        dono: 'leo',
        estado_conexao: 'conectado',
        ultimo_estado: { politica: { pastas_permitidas: ['/srv/areas/trabalho'] }, agentes: [] },
      }];
      estado.nosSituacao = 'ok';
      globalThis.fetch = async (url, init = {}) => {
        chamadas.push({ url: String(url), metodo: init.method || 'GET' });
        const payload = String(url) === '/api/v1/nos/no-1/areas'
          ? { ok: true, no: 'no-1', areas: [{ area: 'trabalho', raiz_no: '/srv/areas/trabalho', teto_sessoes: null }] }
          : { ok: true };
        return {
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          json: async () => payload,
        };
      };

      const { VistaNos } = await import('../crates/servico/web/ativos/js/lazy/nos.js');
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vn = new VistaNos(raiz, { aoNovaSessao() {} });
      vn.render();

      const btAreas = raiz.querySelector('[data-acao="areas-no"]');
      assert.ok(btAreas, 'botão Áreas deve aparecer para o dono');
      clicar(btAreas);
      await assentar(20);

      assert.ok(chamadas.some((c) => c.metodo === 'GET' && c.url === '/api/v1/nos/no-1/areas'), 'chamou GET /api/v1/nos/no-1/areas');
      const lista = document.querySelector('[data-lista-areas-no="no-1"]');
      assert.ok(lista, 'diálogo de Áreas aberto');
      assert.match(lista.textContent, /trabalho/);
      assert.match(lista.textContent, /\/srv\/areas\/trabalho/);
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });
});
