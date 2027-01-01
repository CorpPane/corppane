// Testes unitários e de integração DOM da paridade da Caixa do CorpPane com o Orquestrador.
// Rodar via a fila de testes: node /srv/exemplo/areas/trabalho/scripts/a fila de testes.mjs -- node --test portal-testes/caixa-paridade.test.mjs

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { gzipSync } from 'node:zlib';

import { instalarDomFalso } from './dom-falso.mjs';
import { WEB } from './medir.mjs';
import { estado, limparEstado, emitir } from '../crates/servico/web/ativos/js/estado.js';
import { VistaCaixa } from '../crates/servico/web/ativos/js/caixa.js';
import { textoBusca } from '../crates/servico/web/ativos/js/vistas.js';
import { participantePrincipal } from '../crates/servico/web/ativos/js/multiAgente.js';
import { envolverCaixa } from '../crates/servico/web/ativos/js/lazy/n3a-caixa.js';
import { Paleta, criarControlesQuando, paraCampoLocal, formatarHoraAgendada, proximoDiaCivil, fusoPadrao } from '../crates/servico/web/ativos/js/lazy/n3a-compositor.js';

const clicar = (el) => el.dispatch('click');
const mudar = (el) => el.dispatch('change');
import {
  suportaCaixaRoteada,
  extrairArrobaInicial,
  agenteDoModelo,
  normalizarOpcoesRoteador,
  opcoesEsforcoParaModelo,
  normalizarFuncionarioCaixa,
  rotuloPadraoModelo,
  rotuloPadraoEsforco,
  resumoAjustesRoteador,
  estadoEntregaServidor,
  opcoesContasParaAgente,
  montarCorpoItem,
  montarCorpoAgendado,
} from '../crates/servico/web/ativos/js/lazy/caixa-orq.js';

describe('Paridade Caixa · funções puras', () => {
  test('suportaCaixaRoteada mantém modo direto no simulado N1b nu e ativa com equipe/roteador', () => {
    assert.equal(suportaCaixaRoteada(null, []), false);
    assert.equal(suportaCaixaRoteada({ eu: { email: 'a@b', usuario: 'ana', nome: 'Ana' } }, []), false);
    assert.equal(suportaCaixaRoteada(null, [{ id: 1, slug: 'front-ui', ativo: true }]), true);
    assert.equal(suportaCaixaRoteada(null, [{ id: 1, slug: 'inativo', ativo: false }]), false);
    assert.equal(suportaCaixaRoteada({ roteador: { ligado: true } }, []), true);
    assert.equal(suportaCaixaRoteada({ eu: { modelo: 'jev' } }, []), true);
  });

  test('extrairArrobaInicial captura apenas @slug no início do pedido', () => {
    assert.equal(extrairArrobaInicial('@front-ui ajusta a Caixa'), 'front-ui');
    assert.equal(extrairArrobaInicial('   @Dev_Infra'), 'dev_infra');
    assert.equal(extrairArrobaInicial('falar com @front-ui depois'), '');
    assert.equal(extrairArrobaInicial('email@dominio.com oi'), '');
  });

  test('A3 · MODELOS_ROTEADOR_PADRAO inclui antigravity/gemini-helium-low', () => {
    const padrao = normalizarOpcoesRoteador(null);
    assert.deepEqual(padrao.modelosRoteador.map((m) => m.valor), ['jev', 'antigravity/gemini-helium-low', 'haiku', 'sonnet', 'opus']);
    const comServidor = normalizarOpcoesRoteador({
      roteador: { opcoes: { modelos_roteador: [{ valor: 'jev', nome: 'JEV' }, { valor: 'codex/gpt-5.4', nome: 'Codex' }] } },
    });
    assert.deepEqual(comServidor.modelosRoteador.map((m) => m.valor), ['jev', 'codex/gpt-5.4']);
  });

  test('M3 · proximoDiaCivil avança exatamente 1 dia civil mesmo na virada DST (23h)', () => {
    // 2026-03-08 é o spring-forward em America/New_York (dia de 23h).
    // 2026-03-07 23:30 EST = 2026-03-08T04:30:00Z; somar 86400s pularia direto para 2026-03-09 00:30 EDT!
    const vesperaDst = Date.UTC(2026, 2, 8, 4, 30, 0);
    assert.equal(paraCampoLocal(vesperaDst, 'America/New_York'), '2026-03-07T23:30');
    assert.equal(proximoDiaCivil(vesperaDst, 'America/New_York'), '2026-03-08');
    // Virada de mês/ano
    const fimAno = Date.UTC(2026, 11, 31, 23, 0, 0);
    assert.equal(proximoDiaCivil(fimAno, 'America/Sao_Paulo'), '2027-01-01');
  });

  test('M4 · montarCorpoAgendado em modo direto não envia campos ignorados por EntradaCriarAgendado', () => {
    const ms = Date.UTC(2026, 11, 20, 12, 0, 0);
    const ag = montarCorpoAgendado({
      texto: 'Lembrete direto',
      quando: { quandoMs: ms, fuso: 'America/Sao_Paulo', repetir: 0, dias: '' },
      modoDireto: true,
      area: 'trabalho',
    });
    assert.equal('no' in ag, false);
    assert.equal('agente' in ag, false);
    assert.equal('pasta' in ag, false);
    assert.equal('perfil' in ag, false);
    assert.equal('conta_id' in ag, false);
    assert.equal(ag.quando, ms);
    assert.equal(ag.area, 'trabalho');
  });

  test('agenteDoModelo e opcoesEsforcoParaModelo filtram esforço por motor', () => {
    const ops = normalizarOpcoesRoteador(null);
    assert.equal(agenteDoModelo(''), '');
    assert.equal(agenteDoModelo('opus'), 'claude');
    assert.equal(agenteDoModelo('codex/gpt-5.4'), 'codex');
    assert.deepEqual(opcoesEsforcoParaModelo(ops, 'opus').map((x) => x.valor), ['low', 'medium', 'high']);
    assert.deepEqual(opcoesEsforcoParaModelo(ops, 'codex/gpt-5.4').map((x) => x.valor), ['low', 'medium', 'high', 'xhigh']);
    assert.deepEqual(opcoesEsforcoParaModelo(ops, '').map((x) => x.valor), ['low', 'medium', 'high', 'xhigh']);
  });

  test('rótulos dinâmicos de padrão de Modelo e Esforço acompanham funcionário e modo', () => {
    const f = normalizarFuncionarioCaixa({ id: 7, slug: '@front-ui', nome: 'Frontend', modelo_efetivo: { modelo: 'opus', esforco: 'high' } });
    assert.equal(f.slug, 'front-ui');
    assert.equal(f.idNum, 7);
    assert.equal(rotuloPadraoModelo({ funcionario: f, temEquipe: true, modoDireto: false }), 'Função · opus (@front-ui)');
    assert.equal(rotuloPadraoModelo({ funcionario: null, temEquipe: true, modoDireto: false }), 'Da função (equipe)');
    assert.equal(rotuloPadraoModelo({ funcionario: null, temEquipe: false, modoDireto: false }), 'Padrão da conta');
    assert.equal(rotuloPadraoModelo({ funcionario: f, temEquipe: true, modoDireto: true }), 'Padrão do agente');

    assert.equal(rotuloPadraoEsforco({ modeloAtual: 'sonnet', funcionario: f, temEquipe: true, modoDireto: false }), 'Padrão do modelo');
    assert.equal(rotuloPadraoEsforco({ modeloAtual: '', funcionario: f, temEquipe: true, modoDireto: false }), 'Função · high (@front-ui)');
  });

  test('resumoAjustesRoteador reflete estado real (ligado/parado, JEV vs modelo, entrega e permissões)', () => {
    const ops = normalizarOpcoesRoteador(null);
    const r1 = resumoAjustesRoteador({
      eu: { modelo: 'jev', esforco: 'low', considerar_abertas: false, entrega_servidor: true, permissao: 'auto' },
      roteador: { ligado: true },
    }, ops);
    assert.equal(r1.ligado, true);
    assert.equal(r1.texto, 'Roteador: JEV · Auto');
    assert.match(r1.detalhe, /^Roteador · JEV · só as do orquestrador · entrega sem a janela · permissões Automático$/);

    const r2 = resumoAjustesRoteador({
      eu: { modelo: 'sonnet', esforco: 'high', considerar_abertas: true, entrega_servidor: false, permissao: 'manual' },
      roteador: { ligado: false, motivo: 'serviço reiniciando' },
    }, ops);
    assert.equal(r2.ligado, false);
    assert.equal(r2.motivo, 'serviço reiniciando');
    assert.match(r2.texto, /^Roteador parado: JEV\/Sonnet · /);
    assert.match(r2.detalhe, /^Roteador parado · JEV, na dúvida Claude Sonnet · Alto · todas as conversas · entrega desligada · permissões Perguntar sempre$/);
  });

  test('estadoEntregaServidor trava o interruptor ligado e, desligado, avisa e só deixa ligar', () => {
    // O portal não entrega pela janela e o servidor pula quem está com entrega_servidor = 0: desligar pela tela
    // deixaria todo pedido roteado parado em "decidido" (achado 7 da revisão R1 do backend).
    for (const eu of [undefined, null, {}, { entrega_servidor: true }]) {
      const e = estadoEntregaServidor(eu);
      assert.equal(e.ligada, true);
      assert.equal(e.travada, true);
      assert.equal(e.rotulo, 'Entregar sem precisar desta janela (sempre ligado)');
      assert.match(e.dica, /quem entrega é o servidor/);
      assert.equal(e.aviso, '');
    }
    const desligada = estadoEntregaServidor({ entrega_servidor: false });
    assert.equal(desligada.ligada, false);
    assert.equal(desligada.travada, false);
    assert.equal(desligada.rotulo, 'Entregar sem precisar desta janela');
    assert.equal(desligada.dica, '');
    assert.match(desligada.aviso, /^Entrega pelo servidor desligada: .*Marque "Entregar sem precisar desta janela"/);
  });

  test('opcoesContasParaAgente rotula contas disponíveis, padrão e indisponíveis', () => {
    const ops = opcoesContasParaAgente([
      { conta_id: 'c1', apelido: 'Claude Pro Leo', provedor: 'claude', estado_conta: 'pronta', padrao: true, pausada: false, pode: { usar: true } },
      { conta_id: 'c2', apelido: 'Claude Backup', provedor: 'claude', estado_conta: 'verificacao_pendente', pausada: false, pode: { usar: true } },
      { conta_id: 'c3', apelido: 'Codex Pausada', provedor: 'codex', estado_conta: 'pronta', pausada: true, pode: { usar: true } },
    ], 'claude');
    assert.equal(ops.length, 2);
    assert.equal(ops[0].disponivel, true);
    assert.match(ops[0].rotulo, /Claude Pro Leo.*padrão/);
    assert.equal(ops[1].disponivel, false);
    assert.match(ops[1].rotulo, /verificação pendente/);
  });

  test('montarCorpoItem e montarCorpoAgendado respeitam contrato Rust (epoch ms e forcar_modelo)', () => {
    const item = montarCorpoItem({
      texto: 'Ajustar Caixa',
      funcionarioId: 12,
      modeloTarefa: 'opus',
      esforcoTarefa: 'high',
      forcarModelo: true,
      onde: 'no:no-ana',
      pasta: '/srv/trabalho',
      contaId: 'c1',
      anexosIds: ['up-1'],
      area: 'trabalho',
      origemEntrada: 'ditado',
      auxiliadoPorDitado: false,
    });
    assert.deepEqual(item, {
      texto: 'Ajustar Caixa',
      funcionario_id: 12,
      modelo_tarefa: 'opus',
      esforco_tarefa: 'high',
      forcar_modelo: true,
      area: 'trabalho',
      no_id: 'no-ana',
      pasta: '/srv/trabalho',
      conta_id: 'c1',
      anexos_ids: ['up-1'],
      origem_entrada: 'ditado',
    });

    // sem modelo nem esforço, forcar_modelo não sai
    const itemSemForcar = montarCorpoItem({ texto: 'Oi', forcarModelo: true, onde: 'pc:5' });
    assert.equal('forcar_modelo' in itemSemForcar, false);
    assert.equal(itemSemForcar.no_id, 'pc:5');

    // agendado envia `quando` como inteiro epoch ms
    const ms = Date.UTC(2026, 11, 20, 12, 0, 0);
    const ag = montarCorpoAgendado({
      texto: 'Checar métricas',
      quando: { quandoMs: ms, fuso: 'America/Sao_Paulo', repetir: 1440, dias: '12345' },
      funcionarioId: 12,
      modeloTarefa: 'sonnet',
      esforcoTarefa: 'medium',
      modoDireto: false,
      area: 'trabalho',
    });
    assert.equal(typeof ag.quando, 'number');
    assert.equal(Number.isInteger(ag.quando), true);
    assert.equal(ag.quando, ms);
    assert.equal(ag.repetir, 1440);
    assert.equal(ag.dias, '12345');
    assert.equal(ag.funcionario_id, 12);
    assert.equal(ag.de_agente, false);
  });
});

describe('Paridade Caixa · controles compartilhados e paleta @', () => {
  test('criarControlesQuando gera epoch ms, atalhos, repetir e dias da semana (12345)', () => {
    const des = instalarDomFalso();
    try {
      const fuso = 'America/Sao_Paulo';
      const ctrl = criarControlesQuando({ fuso });
      assert.equal(ctrl.grupoDias.hidden, true);
      // clica atalho "1 h"
      const bt1h = ctrl.el.querySelector('[data-atalho="1 h"]');
      clicar(bt1h);
      const l1 = ctrl.ler();
      assert.ok(l1 && Number.isInteger(l1.quandoMs) && l1.quandoMs > Date.now());
      assert.equal(l1.repetir, 0);
      assert.equal(l1.dias, '');
      // muda repetir para Todo dia (1440) -> dias aparecem
      ctrl.selRep.value = '1440';
      mudar(ctrl.selRep);
      assert.equal(ctrl.grupoDias.hidden, false);
      // desmarca domingo (0) e sábado (6) -> "12345"
      clicar(ctrl.el.querySelector('[data-dia="0"]'));
      clicar(ctrl.el.querySelector('[data-dia="6"]'));
      const l2 = ctrl.ler();
      assert.equal(l2.repetir, 1440);
      assert.equal(l2.dias, '12345');
      // atalho "amanhã 9h" sempre marca 09:00 no fuso da empresa (independente do fuso do host)
      clicar(ctrl.el.querySelector('[data-atalho="amanhã 9h"]'));
      assert.match(ctrl.campo.value, /^\d{4}-\d{2}-\d{2}T09:00$/);
      const lAmanha = ctrl.ler();
      assert.equal(formatarHoraAgendada(lAmanha.quandoMs, Date.now(), fuso), 'amanhã 09:00');
      // paraCampoLocal produz formato datetime-local válido
      assert.match(paraCampoLocal(Date.UTC(2026, 11, 20, 12, 0), fuso), /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$/);
    } finally {
      des();
    }
  });

  test('Paleta @ usa fallback /api/orq/equipe quando /api/v1/equipe/agentes vem vazio', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    try {
      limparEstado();
      estado.areaAtiva = 'trabalho';
      globalThis.fetch = async (url) => {
        const u = String(url);
        const mk = (obj) => ({ ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
        if (u === '/api/v1/equipe/agentes') return mk({ agentes: [] });
        if (u === '/api/orq/equipe') return mk({ funcionarios: [{ id: 2, slug: 'front-ui', nome: 'Especialista Frontend', ativo: true }, { id: 3, slug: 'off', nome: 'Inativo', ativo: false }] });
        return mk({});
      };
      const ta = document.createElement('textarea');
      ta.value = '@fr';
      ta.selectionStart = 3;
      const menu = document.createElement('ul');
      const pal = new Paleta(ta, menu, { comandos: () => [], prefixoId: 't' });
      const grupos = await pal.gruposArroba('fr');
      const colegas = grupos.find((g) => g.id === 'colegas');
      assert.equal(colegas.itens.length, 1);
      assert.equal(colegas.itens[0].rotulo, '@front-ui');
      assert.equal(colegas.itens[0].descricao, 'Especialista Frontend');
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });
});

describe('Paridade Caixa · integração VistaCaixa + caixa-orq', () => {
  test('render() monta Ditar sem foco, ativa modo roteado, envia POST /api/orq/itens com Forçar e limpa no zerar()', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    try {
      limparEstado();
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      estado.nos = [
        {
          no: 'no-leo', maquina: 'vps-leo', dono: 'leo', estado_conexao: 'conectado', autorizados: [],
          ultimo_estado: {
            agentes: [{ agente: 'claude', instalado: true }],
            perfis: [{ nome: 'pessoal', agente: 'claude', tipo: 'assinatura', estado: 'valido' }],
            politica: { valida: true, pastas_permitidas: ['/srv/trabalho'] },
          },
        },
        { no: 'no-outro', maquina: 'vps-outro', dono: 'bia', estado_conexao: 'conectado', autorizados: [], ultimo_estado: null },
      ];
      globalThis.fetch = async (url, init = {}) => {
        const u = String(url);
        const metodo = (init.method || 'GET').toUpperCase();
        const corpo = init.body ? JSON.parse(init.body) : null;
        chamadas.push({ metodo, url: u, corpo });
        const mk = (obj, status = 200) => ({ ok: status >= 200 && status < 300, status, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
        if (u === '/api/orq/equipe') {
          return mk({
            funcionarios: [
              { id: 10, slug: 'front-ui', nome: 'Frontend UI', modelo_efetivo: { modelo: 'opus', esforco: 'high' }, ativo: true },
            ],
          });
        }
        if (u.startsWith('/api/orq/estado')) {
          return mk({
            eu: { modelo: 'jev', esforco: 'low', modelo_tarefa: '', esforco_tarefa: '', considerar_abertas: false, entrega_servidor: true, auto_retomar: true, gancho_turno: true, permissao: 'auto' },
            roteador: { ligado: true, opcoes: null },
            itens: [{ id: 50, texto: 'Item pendente de teste', estado: 'erro', quem: '@front-ui', erro: 'falha transitória', motivo: 'erro' }],
          });
        }
        if (u === '/api/orq/desktop/resumo') {
          return mk({ nos: [{ id: 3, nome: 'PC-Leo', slug: 'pc-leo', estado: 'online', online: true }] });
        }
        if (u === '/api/v1/config/agentes/contas') {
          return mk({ contas: [{ conta_id: 'cnt-1', apelido: 'Claude Principal', provedor: 'claude', estado_conta: 'pronta', padrao: true, pausada: false, pode: { usar: true } }] });
        }
        if (u === '/api/orq/configurar') return mk(corpo || {});
        if (u === '/api/orq/itens') return mk({ id: 51, estado: 'pendente', roteador_vivo: true }, 201);
        if (u === '/api/v1/agenda/agendados') return mk({ agendado: { id: 'ag-1', quando: corpo.quando } }, 201);
        return mk({});
      };

      envolverCaixa();
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.caixaDesfazerMs = 0;
      vc.render();
      await vc.n3aP;
      // aguarda microtasks do carregamento inicial
      await new Promise((r) => setTimeout(r, 20));

      assert.ok(vc.btDitar, 'botão Ditar montado no render sem foco prévio');
      assert.equal(vc.caixaOrq.emModoRoteado(), true, 'modo roteado ativo automaticamente');
      // S-22 preservado em selNo e selOnde
      const opsNo = [...vc.selNo.querySelectorAll('option')].map((o) => o.value);
      assert.deepEqual(opsNo, ['no-leo']);
      const opsOnde = [...vc.caixaOrq.elementos.selOnde.querySelectorAll('option')].map((o) => o.value);
      assert.deepEqual(opsOnde, ['', 'no:no-leo', 'pc:3']);
      // Conta oculta Perfil legado
      assert.equal(vc.caixaOrq.elementos.parConta.hidden, false);
      assert.equal(vc.selPerfil.parentNode.hidden, true);
      // Entrega pelo servidor ligada: interruptor marcado e travado, sem aviso, e auto_retomar liberado
      assert.equal(vc.caixaOrq.elementos.chkEntrega.checked, true);
      assert.equal(vc.caixaOrq.elementos.chkEntrega.disabled, true, 'interruptor de entrega travado quando ligado');
      assert.equal(vc.caixaOrq.elementos.wrapEntrega.getAttribute('data-travado'), '1');
      assert.match(vc.caixaOrq.elementos.rotEntrega.textContent, /\(sempre ligado\)$/);
      assert.equal(vc.caixaOrq.elementos.notaEntrega.hidden, true);
      assert.equal(vc.caixaOrq.elementos.chkAutoRetomar.disabled, false);
      // Faixa de itens roteados renderizada
      assert.equal(vc.caixaOrq.elementos.secItens.hidden, false);
      assert.equal(vc.caixaOrq.elementos.listaItens.querySelectorAll('[data-orq-item="50"]').length, 1);

      // Seleciona @front-ui, modelo opus + Forçar e manda
      vc.caixaOrq.elementos.selFunc.value = '10';
      mudar(vc.caixaOrq.elementos.selFunc);
      assert.equal(vc.caixaOrq.elementos.avFunc.hidden, false, 'avatar preview aparece para @front-ui');
      assert.equal(vc.caixaOrq.elementos.wrapForcar.hidden, true, 'Forçar oculto sem modelo/esforço');

      vc.caixaOrq.elementos.selModeloTarefa.value = 'opus';
      mudar(vc.caixaOrq.elementos.selModeloTarefa);
      assert.equal(vc.caixaOrq.elementos.wrapForcar.hidden, false, 'Forçar aparece ao escolher modelo');
      vc.caixaOrq.elementos.chkForcar.checked = true;
      mudar(vc.caixaOrq.elementos.chkForcar);
      vc.campoTexto.value = 'Revisar responsividade mobile';
      await vc.mandar();

      const postItem = chamadas.find((c) => c.metodo === 'POST' && c.url === '/api/orq/itens');
      assert.ok(postItem, 'enviou POST /api/orq/itens');
      assert.equal(postItem.corpo.funcionario_id, 10);
      assert.equal(postItem.corpo.modelo_tarefa, 'opus');
      assert.equal(postItem.corpo.forcar_modelo, true);
      // M2: pasta auto-preenchida pelo nó no modo direto (/srv/trabalho) NÃO vaza no modo roteado
      assert.equal('pasta' in postItem.corpo, false, 'pasta auto-preenchida não vaza em POST /api/orq/itens');
      assert.equal(vc.caixaOrq.elementos.chkForcar.checked, false, 'Forçar reseta após envio');
      assert.equal(vc.campoTexto.value, '', 'texto limpo após envio');

      // M2: pasta digitada explicitamente em campoPastaRoteada sai no payload e limpa após envio
      vc.caixaOrq.elementos.campoPastaRoteada.value = '/srv/custom';
      vc.campoTexto.value = 'Rodar na pasta explícita';
      await vc.mandar();
      const postItem2 = chamadas.filter((c) => c.metodo === 'POST' && c.url === '/api/orq/itens')[1];
      assert.equal(postItem2.corpo.pasta, '/srv/custom');
      assert.equal(vc.caixaOrq.elementos.campoPastaRoteada.value, '');

      // A1: emitir('orq-estado') sem payload NÃO zera st.orqEstado (mantém Ajustes, Fila e modo roteado)
      emitir('orq-estado');
      assert.equal(vc.caixaOrq.emModoRoteado(), true, 'A1: modo roteado sobrevive a orq-estado sem payload');
      assert.equal(vc.caixaOrq.elementos.elAjustes.hidden, false, 'A1: Ajustes permanece visível');
      assert.equal(vc.caixaOrq.elementos.secItens.hidden, false, 'A1: Fila do roteador permanece visível');

      // B1: avatar usa 16x16 (xs) e não recria canvas a cada tecla após @front-ui
      vc.caixaOrq.elementos.selFunc.value = '';
      mudar(vc.caixaOrq.elementos.selFunc);
      vc.campoTexto.value = '@front-ui a';
      vc.campoTexto.dispatch('input');
      const canvas1 = vc.caixaOrq.elementos.avFunc.querySelector('canvas');
      assert.ok(canvas1, 'B1: avatar renderizado ao digitar @front-ui');
      assert.equal(canvas1.width, 16, 'B1: avatar usa tamanho xs (16px)');
      vc.campoTexto.value = '@front-ui ajusta tudo';
      vc.campoTexto.dispatch('input');
      const canvas2 = vc.caixaOrq.elementos.avFunc.querySelector('canvas');
      assert.strictEqual(canvas2, canvas1, 'B1: canvas memoizado sem recriar a cada tecla');
      vc.campoTexto.value = '';
      vc.campoTexto.dispatch('input');

      // Agendar inline envia integer epoch ms + repetir + dias e bloqueia anexo
      clicar(vc.btAgendar);
      await vc.n3aP;
      assert.equal(vc.caixaOrq.elementos.elQuando.hidden, false);
      clicar(vc.caixaOrq.elementos.elQuando.querySelector('[data-atalho="1 h"]'));
      const selRep = vc.caixaOrq.elementos.elQuando.querySelector('select[name="repetir"]');
      selRep.value = '1440';
      mudar(selRep);
      clicar(vc.caixaOrq.elementos.elQuando.querySelector('[data-dia="0"]'));
      clicar(vc.caixaOrq.elementos.elQuando.querySelector('[data-dia="6"]'));
      // B3: bloqueia texto agendado > 8000 chars antes do fetch
      vc.campoTexto.value = 'a'.repeat(8001);
      await vc.mandar();
      assert.match(vc.alertaComp.textContent, /8\.000 caracteres/);
      assert.equal(chamadas.filter((c) => c.url === '/api/v1/agenda/agendados').length, 0);

      vc.campoTexto.value = 'Rodar revisão diária';
      await vc.mandar();

      const postAg = chamadas.find((c) => c.metodo === 'POST' && c.url === '/api/v1/agenda/agendados');
      assert.ok(postAg, 'enviou POST /api/v1/agenda/agendados');
      assert.equal(Number.isInteger(postAg.corpo.quando), true);
      assert.equal(postAg.corpo.repetir, 1440);
      assert.equal(postAg.corpo.dias, '12345');

      // W-95 (A4): popula cache de Paleta, avisoCompartilhado e foca selFunc antes de zerar()
      vc.paleta.skills = [{ nome: 'skill-a' }];
      vc.paleta.prompts = [{ nome: 'prompt-a' }];
      vc.paleta.citaveis = { arqs: [{ caminho: 'segredo.txt' }], equipe: [{ id: 'front-ui', nome: 'Frontend' }] };
      vc.paleta.citaveisArea = 'trabalho';
      const notaComp = document.createElement('div');
      vc.avisoCompartilhado = notaComp;
      vc.elCompor.append(notaComp);
      vc.caixaOrq.elementos.selFunc.focus();
      assert.equal(document.activeElement, vc.caixaOrq.elementos.selFunc);
      estado.eu = null;
      vc.zerar();
      assert.equal(vc.caixaOrq.elementos.elAjustes.hidden, true);
      assert.equal(vc.caixaOrq.elementos.secItens.hidden, true);
      assert.equal(vc.caixaOrq.elementos.elQuando.hidden, true);
      assert.equal(vc.caixaOrq.elementos.txtAgendou.textContent, '');
      assert.equal(vc.caixaOrq.elementos.notaPermissao.textContent, '');
      assert.equal(vc.caixaOrq.elementos.notaEntrega.textContent, '');
      assert.equal(vc.paleta.skills, null, 'A4: cache de skills da Paleta limpo');
      assert.equal(vc.paleta.prompts, null, 'A4: cache de prompts da Paleta limpo');
      assert.equal(vc.paleta.citaveis, null, 'A4: cache de citáveis da Paleta limpo');
      assert.equal(vc.avisoCompartilhado, null, 'A4: avisoCompartilhado removido no zerar');
      assert.equal(vc.caixaOrq.elementos.selFunc.textContent.includes('front-ui'), false, 'A4: selFunc focado não vaza funcionário após zerar');
      assert.equal(vc.caixaOrq.elementos.selOnde.textContent.includes('PC-Leo'), false, 'A4: selOnde não vaza PC após zerar');
      assert.equal(vc.caixaOrq.elementos.selConta.children.length, 0, 'A4: selConta esvaziado após zerar');
      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('A2, M1, M3, M4, M5, B2, B3 · regressões da revisão R1 (#5397)', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    try {
      // M5 (L-01 + so_apps): vista oculta em #vistas-deposito e conta so_apps não disparam GET algum
      limparEstado();
      const chamadasBloq = [];
      globalThis.fetch = async (url) => {
        chamadasBloq.push(String(url));
        return { ok: true, status: 200, headers: new Headers({ 'content-type': 'application/json' }), json: async () => ({}) };
      };
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      const dep = document.createElement('div');
      dep.hidden = true;
      const raizOculta = document.createElement('div');
      dep.append(raizOculta);
      document.body.append(dep);
      envolverCaixa();
      const vcOculta = new VistaCaixa(raizOculta, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vcOculta.render();
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(chamadasBloq.length, 0, 'M5: caixa oculta no depósito não dispara fetch');
      dep.remove();

      // conta so_apps mesmo visível não busca dados da Caixa
      estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'membro', escopo_acesso: 'so_apps', tipo_ator: 'pessoa' };
      const raizSoApps = document.createElement('div');
      document.body.append(raizSoApps);
      const vcSoApps = new VistaCaixa(raizSoApps, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vcSoApps.render();
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(chamadasBloq.length, 0, 'M5: conta so_apps não dispara fetch na Caixa');
      raizSoApps.remove();

      // Cenário vivo para A2, M1, M3, M4, B2, B3
      limparEstado();
      const chamadas = [];
      let falharConfig = false;
      let falharAgendar = 0;
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'membro', arquivada: false }];
      estado.nos = [{
        no: 'no-leo', maquina: 'vps-leo', dono: 'leo', estado_conexao: 'conectado', autorizados: [],
        ultimo_estado: {
          agentes: [{ agente: 'claude', instalado: true }],
          perfis: [], // A2: nenhum perfil legado no nó!
          politica: { valida: true, pastas_permitidas: ['/srv/trabalho'] },
        },
      }];
      const agora = Date.now();
      globalThis.fetch = async (url, init = {}) => {
        const u = String(url);
        const metodo = (init.method || 'GET').toUpperCase();
        const corpo = init.body ? JSON.parse(init.body) : null;
        const headers = init.headers || {};
        const idem = typeof headers.get === 'function' ? headers.get('Idempotency-Key') : (headers['Idempotency-Key'] || headers['idempotency-key']);
        chamadas.push({ metodo, url: u, corpo, idem });
        const mk = (obj, status = 200) => ({ ok: status >= 200 && status < 300, status, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
        if (u === '/api/orq/equipe') {
          return mk({ funcionarios: [{ id: 10, slug: 'front-ui', nome: 'Frontend', ativo: true }] });
        }
        if (u.startsWith('/api/orq/estado')) {
          return mk({
            fuso: 'America/Manaus',
            eu: { modelo: 'jev', esforco: 'low', modelo_tarefa: 'sonnet', esforco_tarefa: 'medium', permissao: 'auto' },
            roteador: { ligado: true },
            itens: [
              { id: 70, texto: 'Já decidido', estado: 'decidido' },
              { id: 71, texto: 'Com erro', estado: 'erro' },
            ],
          });
        }
        if (u === '/api/orq/desktop/resumo') {
          // B3: 60s > 45s -> deve aparecer como (fila), não (online)
          return mk({ nos: [{ id: 9, nome: 'PC-Velho', slug: 'pc-velho', estado: 'ativo', ultimo_visto_em: agora - 60_000 }] });
        }
        if (u === '/api/v1/config/agentes/contas') {
          return mk({ contas: [{ conta_id: 'cnt-1', apelido: 'Claude Auto', provedor: 'claude', estado_conta: 'pronta', padrao: true, pausada: false, pode: { usar: true } }] });
        }
        if (u === '/api/orq/configurar' && falharConfig) {
          return mk({ erro: { codigo: 'erro.teste', mensagem: 'Serviço indisponível' } }, 503);
        }
        if (u === '/api/v1/agenda/agendados' && falharAgendar > 0) {
          falharAgendar--;
          throw new TypeError('Failed to fetch');
        }
        if (u === '/api/v1/agenda/agendados') return mk({ agendado: { id: 'ag-9' } }, 201);
        if (u === '/api/v1/sessoes') return mk({ sessao: 's-auto-1', modo: { classe: 'pergunta_sempre' } }, 201);
        return mk({});
      };

      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.caixaDesfazerMs = 0;
      vc.render();
      await vc.n3aP;
      await new Promise((r) => setTimeout(r, 25));

      // M3: fuso da empresa vindo de estado.orqEstado.fuso
      assert.equal(fusoPadrao(), 'America/Manaus');
      assert.match(vc.caixaOrq.elementos.titQuando.textContent, /America\/Manaus/);

      // B3: PC visto há 60s (> 45s) aparece como (fila)
      const optPc = [...vc.caixaOrq.elementos.selOnde.querySelectorAll('option')].find((o) => o.value === 'pc:9');
      assert.ok(optPc && optPc.textContent.includes('(fila)'), `B3: PC 60s deve estar em (fila), veio: ${optPc && optPc.textContent}`);

      // M1: botão "Rotear de novo" NÃO aparece em `decidido` (id 70), mas aparece em `erro` (id 71)
      assert.equal(vc.caixaOrq.elementos.listaItens.querySelector('[data-item="70"]'), null, 'M1: decidido não mostra Rotear de novo');
      assert.ok(vc.caixaOrq.elementos.listaItens.querySelector('[data-item="71"]'), 'M1: erro mostra Rotear de novo');

      // M1: área somente_leitura oculta botão "Rotear de novo"
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: true, arquivada: false }];
      vc.caixaOrq.sincronizar();
      assert.equal(vc.caixaOrq.elementos.listaItens.querySelector('[data-item="71"]'), null, 'M1: somente_leitura não mostra Rotear de novo');
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
      vc.caixaOrq.sincronizar();

      // B2: falha ao trocar Modelo na barra com <details> fechado exibe erro em alertaComp e reverte select
      falharConfig = true;
      vc.caixaOrq.elementos.elAjustes.open = false;
      vc.caixaOrq.elementos.selModeloTarefa.value = 'opus';
      mudar(vc.caixaOrq.elementos.selModeloTarefa);
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(vc.caixaOrq.elementos.selModeloTarefa.value, 'sonnet', 'B2: reverte select de modelo após erro');
      assert.equal(vc.alertaComp.hidden, false, 'B2: alertaComp visível fora do details fechado');
      assert.match(vc.alertaComp.textContent, /Não deu para salvar ajuste:/, 'B2: erro visível na barra fora do details fechado');
      falharConfig = false;

      // A2: modo direto com contas EP10-09 e "Padrão automático" (selConta === '') sem perfil legado envia POST /api/v1/sessoes sem `perfil` nem `conta_id`
      vc.selAgente.value = 'claude';
      mudar(vc.selAgente);
      vc.caixaOrq.elementos.selFunc.value = '__direto__';
      mudar(vc.caixaOrq.elementos.selFunc);
      assert.equal(vc.caixaOrq.elementos.parConta.hidden, false);
      assert.equal(vc.selPerfil.parentNode.hidden, true);
      assert.equal(vc.caixaOrq.elementos.selConta.value, '');
      vc.campoTexto.value = 'Abrir direto automático';
      await vc.mandar();
      assert.equal(vc.alertaComp.textContent, '', 'A2: sem erro de perfil oculto no modo direto');
      const postSess = chamadas.find((c) => c.metodo === 'POST' && c.url === '/api/v1/sessoes');
      assert.ok(postSess, 'A2: enviou POST /api/v1/sessoes direto sem cair no bloqueio de perfil legado');
      assert.equal('perfil' in postSess.corpo, false, 'A2: omitiu perfil oculto');
      assert.equal('conta_id' in postSess.corpo, false, 'A2: omitiu conta_id no Padrão automático');

      // M4: nota de modo direto no Agendar + mesma Idempotency-Key ao retentar após erro de rede
      clicar(vc.btAgendar);
      assert.equal(vc.caixaOrq.elementos.notaQuandoDireto.hidden, false, 'M4: mostra aviso de limite em modo direto');
      clicar(vc.caixaOrq.elementos.elQuando.querySelector('[data-atalho="1 h"]'));
      vc.campoTexto.value = 'Retentar agendamento idempotente';
      falharAgendar = 1;
      await vc.mandar(); // 1ª tentativa falha por rede
      await vc.mandar(); // 2ª tentativa com mesmo payload deve reutilizar a mesma Idempotency-Key
      const ags = chamadas.filter((c) => c.metodo === 'POST' && c.url === '/api/v1/agenda/agendados');
      assert.equal(ags.length, 2);
      assert.ok(ags[0].idem && ags[0].idem === ags[1].idem, 'M4: mesma Idempotency-Key na retentativa de agendamento');

      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('R2 residuais (1A/2M/1B): abort a.ctrl em limparTudo, ditado.descartar(true), fuso via /config/empresa e rollback xhigh do Codex', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const revogados = [];
    const revokeOrig = URL.revokeObjectURL;
    try {
      URL.revokeObjectURL = (u) => revogados.push(u);
      limparEstado();
      let falharConfig = false;
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
      estado.nos = [{
        no: 'no-leo', maquina: 'vps-leo', dono: 'leo', estado_conexao: 'conectado', autorizados: [],
        ultimo_estado: { agentes: [{ agente: 'claude', instalado: true }], perfis: [], politica: { valida: true, pastas_permitidas: ['/srv/trabalho'] } },
      }];
      globalThis.fetch = async (url, init = {}) => {
        const u = String(url);
        const mk = (obj, status = 200) => ({ ok: status >= 200 && status < 300, status, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
        if (u === '/api/orq/equipe') return mk({ funcionarios: [{ id: 10, slug: 'front-ui', nome: 'Frontend', ativo: true }] });
        if (u.startsWith('/api/orq/estado')) {
          // Sem campo `fuso` em EstadoTela (como no Rust real hoje), mas com codex/gpt-5.4 + xhigh
          return mk({
            eu: { modelo: 'jev', esforco: 'low', modelo_tarefa: 'codex/gpt-5.4', esforco_tarefa: 'xhigh', permissao: 'auto' },
            roteador: { ligado: true },
            itens: [],
          });
        }
        if (u === '/api/v1/config/empresa') return mk({ fuso: 'America/Recife' });
        if (u === '/api/orq/desktop/resumo') return mk({ nos: [] });
        if (u === '/api/v1/config/agentes/contas') return mk({ contas: [] });
        if (u === '/api/orq/configurar' && falharConfig) return mk({ erro: { codigo: 'erro.teste', mensagem: 'Falha' } }, 503);
        return mk(init.body ? JSON.parse(init.body) : {});
      };

      envolverCaixa();
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.caixaDesfazerMs = 0;
      vc.render();
      await vc.n3aP;
      await new Promise((r) => setTimeout(r, 25));

      // R2-3 (M3): fuso vindo de /api/v1/config/empresa quando /api/orq/estado não envia `fuso`
      assert.equal(fusoPadrao(), 'America/Recife');
      assert.match(vc.caixaOrq.elementos.titQuando.textContent, /America\/Recife/);

      // R2-4 (B2): rollback ao trocar de codex/gpt-5.4 + xhigh para opus com falha mantém xhigh
      assert.equal(vc.caixaOrq.elementos.selModeloTarefa.value, 'codex/gpt-5.4');
      assert.equal(vc.caixaOrq.elementos.selEsforcoTarefa.value, 'xhigh');
      falharConfig = true;
      vc.caixaOrq.elementos.selModeloTarefa.value = 'opus';
      mudar(vc.caixaOrq.elementos.selModeloTarefa);
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(vc.caixaOrq.elementos.selModeloTarefa.value, 'codex/gpt-5.4', 'R2-4: reverte modelo para codex/gpt-5.4');
      assert.equal(vc.caixaOrq.elementos.selEsforcoTarefa.value, 'xhigh', 'R2-4: preserva esforço exclusivo xhigh após recriar opções do Codex');

      // R2-1 (Alto A4): upload ativo com `ctrl` (AbortController) é abortado no zerar() e blob revogado
      const ctrlUpload = new AbortController();
      vc.anexosN3a.push({ nome: 'grande.pdf', tamanho: 1024, estado: 'subindo', ctrl: ctrlUpload, previa: 'blob:teste-r2' });
      // R2-2 (Médio A4): ditado em estado `transcrevendo` (ativo() === false) recebe descartar(true) no zerar()
      let descartarArg = null;
      vc.ditado = { estado: 'transcrevendo', ativo: () => false, descartar: async (sil) => { descartarArg = sil; } };

      limparEstado();
      vc.zerar();
      assert.equal(ctrlUpload.signal.aborted, true, 'R2-1: AbortController a.ctrl abortado no zerar()');
      assert.equal(vc.anexosN3a.length, 0, 'R2-1: anexosN3a esvaziado');
      assert.ok(revogados.includes('blob:teste-r2'), 'R2-1: prévia blob revogada');
      assert.equal(descartarArg, true, 'R2-2: ditado.descartar(true) chamado mesmo com ativo() === false');
      assert.notEqual(fusoPadrao(), 'America/Recife', 'R2-3: cache de fuso da empresa limpo em estado-limpo');

      raiz.remove();
    } finally {
      URL.revokeObjectURL = revokeOrig;
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('Entrega pelo servidor: chega desligada com aviso, só liga pela tela, trava depois de ligar e desfaz se o salvar falhar', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const configs = [];
    try {
      limparEstado();
      let falharConfig = true;
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      estado.nos = [{
        no: 'no-leo', maquina: 'vps-leo', dono: 'leo', estado_conexao: 'conectado', autorizados: [],
        ultimo_estado: { agentes: [{ agente: 'claude', instalado: true }], perfis: [], politica: { valida: true, pastas_permitidas: ['/srv/trabalho'] } },
      }];
      globalThis.fetch = async (url, init = {}) => {
        const u = String(url);
        const corpo = init.body ? JSON.parse(init.body) : null;
        const mk = (obj, status = 200) => ({ ok: status >= 200 && status < 300, status, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
        if (u === '/api/orq/equipe') return mk({ funcionarios: [{ id: 10, slug: 'front-ui', nome: 'Frontend', ativo: true }] });
        if (u.startsWith('/api/orq/estado')) {
          // entrega_servidor = false só chega por API (cliente externo) ou do legado; auto_retomar ligado de antes
          return mk({
            eu: { modelo: 'jev', esforco: 'low', considerar_abertas: false, entrega_servidor: false, auto_retomar: true, gancho_turno: false, permissao: 'auto' },
            roteador: { ligado: true },
            itens: [],
          });
        }
        if (u === '/api/orq/desktop/resumo') return mk({ nos: [] });
        if (u === '/api/v1/config/agentes/contas') return mk({ contas: [] });
        if (u === '/api/orq/configurar') {
          configs.push(corpo);
          if (falharConfig) return mk({ erro: { codigo: 'erro.teste', mensagem: 'Falha' } }, 503);
          return mk(corpo || {});
        }
        return mk({});
      };

      envolverCaixa();
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.caixaDesfazerMs = 0;
      vc.render();
      await vc.n3aP;
      await new Promise((r) => setTimeout(r, 25));
      const el = vc.caixaOrq.elementos;

      // Chega desligada: desmarcado, liberado pra ligar, aviso visível, resumo honesto e auto_retomar sem efeito
      assert.equal(el.chkEntrega.checked, false);
      assert.equal(el.chkEntrega.disabled, false, 'desligada: o interruptor fica liberado pra ligar');
      assert.equal(el.wrapEntrega.getAttribute('data-travado'), '0');
      assert.equal(el.rotEntrega.textContent, 'Entregar sem precisar desta janela');
      assert.equal(el.notaEntrega.hidden, false);
      assert.match(el.notaEntrega.textContent, /^Entrega pelo servidor desligada/);
      assert.equal(el.notaEntrega.getAttribute('data-nota'), 'entrega');
      assert.equal(el.chkAutoRetomar.disabled, true, 'desligada: auto_retomar fica sem efeito');
      assert.match(el.elAjustes.querySelector('.caixa-ajustes-resumo').textContent, /^Roteador: JEV · /);
      assert.match(el.elAjustes.querySelector('.caixa-ajustes-detalhe').textContent, /· entrega desligada ·/);

      // Ligar com o salvar falhando: desfaz (desmarcado e liberado), mostra o erro e devolve o foco ao interruptor
      el.chkEntrega.focus();
      el.chkEntrega.checked = true;
      mudar(el.chkEntrega);
      assert.equal(el.chkEntrega.disabled, true, 'otimista: trava assim que liga');
      assert.equal(document.activeElement, el.chkAutoRetomar, 'foco segue pra opção liberada em vez de cair no body');
      await new Promise((r) => setTimeout(r, 20));
      assert.deepEqual(configs, [{ entrega_servidor: true }]);
      assert.equal(el.chkEntrega.checked, false, 'falha ao salvar: volta a desmarcado');
      assert.equal(el.chkEntrega.disabled, false);
      assert.equal(el.notaEntrega.hidden, false);
      assert.equal(el.chkAutoRetomar.disabled, true);
      assert.equal(document.activeElement, el.chkEntrega, 'falha ao salvar: foco volta ao interruptor');
      assert.match(el.elAjustes.querySelector('div.alerta[role="alert"]').textContent, /Não deu para salvar ajuste/);

      // Ligar com o salvar dando certo: marca, trava, some o aviso, libera auto_retomar e o resumo acompanha
      falharConfig = false;
      el.chkEntrega.checked = true;
      mudar(el.chkEntrega);
      await new Promise((r) => setTimeout(r, 20));
      assert.deepEqual(configs, [{ entrega_servidor: true }, { entrega_servidor: true }]);
      assert.equal(el.chkEntrega.checked, true);
      assert.equal(el.chkEntrega.disabled, true, 'ligada: trava');
      assert.equal(el.wrapEntrega.getAttribute('data-travado'), '1');
      assert.match(el.rotEntrega.textContent, /\(sempre ligado\)$/);
      assert.equal(el.notaEntrega.hidden, true);
      assert.equal(el.notaEntrega.textContent, '');
      assert.equal(el.chkAutoRetomar.disabled, false);
      assert.match(el.elAjustes.querySelector('.caixa-ajustes-detalhe').textContent, /· entrega sem a janela ·/);

      // Evento forçado de desmarcar (o disabled nativo já barra o clique): a tela não manda entrega_servidor = false
      el.chkEntrega.checked = false;
      mudar(el.chkEntrega);
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(configs.length, 2, 'desligar pela tela não chama /api/orq/configurar');
      assert.equal(el.chkEntrega.checked, true, 'desmarcar forçado volta a marcado');
      assert.equal(el.chkEntrega.disabled, true);

      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('Itens em erro: botão Descartar por item e Descartar com erro em lote postam para /descartar', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    try {
      limparEstado();
      let itens = [
        { id: 101, estado: 'erro', texto: 'Primeiro erro', erro: 'Falha no nó' },
        { id: 102, estado: 'erro', texto: 'Segundo erro', erro: 'Sem conta' },
        { id: 103, estado: 'pendente', texto: 'Na fila' },
      ];
      const descartados = [];
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
      estado.nos = [{
        no: 'no-leo', maquina: 'vps-leo', dono: 'leo', estado_conexao: 'conectado', autorizados: [],
        ultimo_estado: { agentes: [{ agente: 'claude', instalado: true }], perfis: [], politica: { valida: true, pastas_permitidas: ['/srv/trabalho'] } },
      }];
      globalThis.fetch = async (url, init = {}) => {
        const u = String(url);
        const mk = (obj, status = 200) => ({ ok: status >= 200 && status < 300, status, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
        if (u === '/api/orq/equipe') return mk({ funcionarios: [{ id: 10, slug: 'front-ui', nome: 'Frontend', ativo: true }] });
        if (u.startsWith('/api/orq/estado')) {
          return mk({
            eu: { modelo: 'jev', esforco: 'low', permissao: 'auto' },
            roteador: { ligado: true },
            itens,
          });
        }
        if (u === '/api/orq/desktop/resumo' || u === '/api/v1/config/empresa') return mk({});
        if (u === '/api/v1/config/agentes/contas') return mk({ contas: [] });
        const mDesc = /^\/api\/orq\/itens\/(\d+)\/descartar$/.exec(u);
        if (mDesc && (init.method || 'GET').toUpperCase() === 'POST') {
          const id = Number(mDesc[1]);
          descartados.push(id);
          itens = itens.filter((it) => it.id !== id);
          return mk({ ok: true });
        }
        return mk({});
      };

      envolverCaixa();
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.caixaDesfazerMs = 0;
      vc.render();
      await vc.n3aP;
      await new Promise((r) => setTimeout(r, 25));

      const lista = vc.caixaOrq.elementos.listaItens;
      const btLote = vc.caixaOrq.elementos.btDescartarErros;
      assert.equal(btLote.hidden, false);
      assert.equal(btLote.textContent, 'Descartar com erro (2)');
      const item101 = lista.querySelector('[data-orq-item="101"]');
      const item102 = lista.querySelector('[data-orq-item="102"]');
      const item103 = lista.querySelector('[data-orq-item="103"]');
      assert.ok(item101.querySelector('[data-acao="descartar-item"]'));
      assert.ok(item102.querySelector('[data-acao="descartar-item"]'));
      assert.equal(item103.querySelector('[data-acao="descartar-item"]'), null, 'pendente não exibe Descartar');

      // Descartar um item individualmente esconde o lote quando resta apenas 1 erro.
      clicar(item101.querySelector('[data-acao="descartar-item"]'));
      await new Promise((r) => setTimeout(r, 25));
      assert.deepEqual(descartados, [101]);
      assert.equal(lista.querySelector('[data-orq-item="101"]'), null);
      assert.equal(btLote.hidden, true);

      // Recarregar com 2 erros e usar Descartar com erro (2) em lote.
      itens.push({ id: 104, estado: 'erro', texto: 'Terceiro erro', erro: 'Timeout' });
      await vc.caixaOrq.carregarDados(true);
      assert.equal(btLote.hidden, false);
      assert.equal(btLote.textContent, 'Descartar com erro (2)');
      clicar(btLote);
      await new Promise((r) => setTimeout(r, 35));
      assert.deepEqual(descartados, [101, 102, 104]);
      assert.equal(lista.querySelectorAll('[data-acao="descartar-item"]').length, 0);
      assert.equal(btLote.hidden, true);

      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('Rotear de novo: aparece em decidido com erro e recarrega a lista após 409 obsoleto', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    try {
      limparEstado();
      let itens = [
        { id: 201, estado: 'decidido', texto: 'Em retentativa com erro', erro: 'Nenhuma conta elegível' },
      ];
      let chamadasEstado = 0;
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
      estado.nos = [{
        no: 'no-leo', maquina: 'vps-leo', dono: 'leo', estado_conexao: 'conectado', autorizados: [],
        ultimo_estado: { agentes: [{ agente: 'deepseek', instalado: true }], perfis: [], politica: { valida: true, pastas_permitidas: ['/srv/trabalho'] } },
      }];
      globalThis.fetch = async (url, init = {}) => {
        const u = String(url);
        const mk = (obj, status = 200) => ({ ok: status >= 200 && status < 300, status, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
        if (u === '/api/orq/equipe') return mk({ funcionarios: [{ id: 22, slug: 'sem-censura', nome: 'Sem Censura', ativo: true }] });
        if (u.startsWith('/api/orq/estado')) {
          chamadasEstado += 1;
          return mk({
            eu: { modelo: 'jev', esforco: 'low', permissao: 'auto' },
            roteador: { ligado: true },
            itens,
          });
        }
        if (u === '/api/orq/desktop/resumo' || u === '/api/v1/config/empresa') return mk({});
        if (u === '/api/v1/config/agentes/contas') return mk({ contas: [] });
        if (u === '/api/orq/itens/201/destinar' && (init.method || 'GET').toUpperCase() === 'POST') {
          itens = [{ id: 201, estado: 'entregue', texto: 'Em retentativa com erro', erro: '' }];
          return mk({ erro: { mensagem: 'Esse pedido já foi entregue ou cancelado e não dá pra rotear de novo.' } }, 409);
        }
        return mk({});
      };

      envolverCaixa();
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.caixaDesfazerMs = 0;
      vc.render();
      await vc.n3aP;
      await new Promise((r) => setTimeout(r, 25));

      const lista = vc.caixaOrq.elementos.listaItens;
      const item201 = lista.querySelector('[data-orq-item="201"]');
      assert.ok(item201, 'item decidido com erro aparece na fila');
      const btRotear = item201.querySelector('[data-acao="rotear-de-novo"]');
      const btDescartar = item201.querySelector('[data-acao="descartar-item"]');
      assert.ok(btRotear, 'decidido com erro oferece Rotear de novo');
      assert.ok(btDescartar, 'decidido com erro oferece Descartar');

      const antes = chamadasEstado;
      clicar(btRotear);
      await new Promise((r) => setTimeout(r, 35));
      assert.ok(chamadasEstado > antes, '409 em Rotear de novo recarrega /api/orq/estado');
      assert.equal(lista.querySelector('[data-orq-item="201"]'), null, 'cartão obsoleto sai da fila após recarga');

      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('Cards de tarefa em /caixa e itens roteados exibem nome + @slug do especialista e mantêm motor visível', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    try {
      limparEstado();
      const agora = new Date().toISOString();
      const sMarina = {
        sessao: 's-marina',
        titulo: 'Implementar API',
        agente: 'claude',
        modelo: 'claude-opus-4-7',
        no: 'no-leo',
        pasta: '/srv/trabalho',
        estado: 'rodando',
        ultima_atividade: agora,
        funcionario: { slug: 'backend', nome: 'Marina Costa', cargo: 'Engenheira Backend', especialidade: 'codigo' },
      };
      const sChefe = {
        sessao: 's-chefe',
        titulo: 'Coordenar frente',
        agente: 'codex',
        modelo: 'codex/gpt-5.4',
        no: 'no-leo',
        pasta: '/srv/trabalho',
        estado: 'rodando',
        ultima_atividade: agora,
        funcionario: { slug: 'chefe', nome: 'Chefe', cargo: 'Coordenador geral' },
      };
      const sSem = {
        sessao: 's-sem',
        titulo: 'Conversa direta',
        agente: 'claude',
        modelo: 'claude-sonnet-4-6',
        no: 'no-leo',
        pasta: '/srv/trabalho',
        estado: 'rodando',
        ultima_atividade: agora,
        funcionario: null,
      };
      const sMulti = {
        sessao: 's-multi',
        titulo: 'Frente com revisor',
        agente: 'claude',
        modelo: 'claude-opus-4-7',
        no: 'no-leo',
        pasta: '/srv/trabalho',
        estado: 'rodando',
        ultima_atividade: agora,
        funcionario: { slug: 'backend', nome: 'Marina Costa' },
        equipe: { delegados: [{ slug: 'qa', nome: 'QA', estado: 'trabalhando', papel: 'revisor', nivel: 1 }] },
      };
      estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.areaAtiva = 'trabalho';
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false }];
      estado.nos = [{
        no: 'no-leo', maquina: 'vps-leo', dono: 'leo', estado_conexao: 'conectado', autorizados: [],
        ultimo_estado: { agentes: [{ agente: 'claude', instalado: true }], perfis: [], politica: { valida: true, pastas_permitidas: ['/srv/trabalho'] } },
      }];
      estado.sessoesSituacao = 'ok';
      estado.sessoes.set('s-marina', sMarina);
      estado.sessoes.set('s-chefe', sChefe);
      estado.sessoes.set('s-sem', sSem);
      estado.sessoes.set('s-multi', sMulti);

      globalThis.fetch = async (url) => {
        const u = String(url);
        const mk = (obj, status = 200) => ({ ok: status >= 200 && status < 300, status, headers: new Headers({ 'content-type': 'application/json' }), json: async () => obj });
        if (u === '/api/orq/equipe') return mk({ funcionarios: [{ id: 1, slug: 'backend', nome: 'Marina Costa', ativo: true }, { id: 2, slug: 'chefe', nome: 'Chefe', ativo: true }] });
        if (u.startsWith('/api/orq/estado')) {
          return mk({
            eu: { modelo: 'jev', esforco: 'low', permissao: 'auto' },
            roteador: { ligado: true },
            itens: [
              { id: 201, estado: 'erro', texto: 'Erro backend', erro: 'Timeout', quem: '@backend', funcionario_slug: 'backend', funcionario_nome: 'Marina Costa' },
              { id: 202, estado: 'erro', texto: 'Erro chefe', erro: 'Sem conta', quem: '@chefe', funcionario_slug: 'chefe', funcionario_nome: 'Chefe' },
            ],
          });
        }
        if (u === '/api/orq/desktop/resumo' || u === '/api/v1/config/empresa') return mk({});
        if (u === '/api/v1/config/agentes/contas') return mk({ contas: [] });
        return mk({});
      };

      envolverCaixa();
      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.caixaDesfazerMs = 0;
      vc.render();
      await vc.n3aP;
      await new Promise((r) => setTimeout(r, 25));

      const cardMarina = vc.agoraFaixa.querySelector('.agora-cartao[data-sessao="s-marina"]');
      assert.equal(cardMarina.querySelector('.agora-topo').querySelector('.esp-nome').textContent, 'Marina Costa');
      assert.equal(cardMarina.querySelector('.agora-topo').querySelector('.esp-slug').textContent, '@backend');
      assert.equal(cardMarina.querySelector('.agora-meta').querySelector('.agente-nome').textContent, 'Opus 4.7');

      const cardChefe = vc.agoraFaixa.querySelector('.agora-cartao[data-sessao="s-chefe"]');
      assert.equal(cardChefe.querySelector('.agora-topo').querySelector('.esp-nome').textContent, 'Chefe');
      assert.equal(cardChefe.querySelector('.agora-topo').querySelector('.esp-slug'), null, 'nome == slug não duplica @slug');

      const cardSem = vc.agoraFaixa.querySelector('.agora-cartao[data-sessao="s-sem"]');
      assert.equal(cardSem.querySelector('.agora-topo').querySelector('.esp-id'), null);
      assert.equal(cardSem.querySelector('.agora-topo').querySelector('.agente-nome').textContent, 'Sonnet 4.6');

      const cardMulti = vc.agoraFaixa.querySelector('.agora-cartao.agora-multi[data-sessao="s-multi"]');
      assert.equal(cardMulti.querySelector('.agora-meta').querySelector('.esp-nome').textContent, 'Marina Costa');
      const princ = participantePrincipal(sMulti);
      assert.equal(princ.slug, 'backend');
      assert.equal(princ.nome, 'Marina Costa');

      const pedMarina = vc.lista.querySelector('.pedido[data-sessao="s-marina"]');
      assert.equal(pedMarina.querySelector('.esp-id').hidden, false);
      assert.equal(pedMarina.querySelector('.esp-nome').textContent, 'Marina Costa');
      assert.equal(pedMarina.querySelector('.esp-slug').textContent, '@backend');
      assert.equal(pedMarina.querySelector('.agente-nome').textContent, 'Opus 4.7');

      const pedSem = vc.lista.querySelector('.pedido[data-sessao="s-sem"]');
      assert.equal(pedSem.querySelector('.esp-id').hidden, true);

      assert.ok(textoBusca(sMarina).includes('marina costa'));
      assert.ok(textoBusca(sMarina).includes('backend'));

      const item201 = vc.caixaOrq.elementos.listaItens.querySelector('[data-orq-item="201"]');
      assert.equal(item201.querySelector('.caixa-item-esp').querySelector('.esp-nome').textContent, 'Marina Costa');
      assert.equal(item201.querySelector('.caixa-item-esp').querySelector('.esp-slug').textContent, '@backend');
      const item202 = vc.caixaOrq.elementos.listaItens.querySelector('[data-orq-item="202"]');
      assert.equal(item202.querySelector('.caixa-item-esp').querySelector('.esp-nome').textContent, 'Chefe');
      assert.equal(item202.querySelector('.caixa-item-esp').querySelector('.esp-slug'), null);

      raiz.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });
});

describe('Auditoria estática · caixa-orq (C-8, orçamento lazy, mobile)', () => {
  const js = readFileSync(join(WEB, 'ativos', 'js', 'lazy', 'caixa-orq.js'), 'utf8');
  const css = readFileSync(join(WEB, 'ativos', 'css', 'lazy', 'caixa-orq.css'), 'utf8');

  test('caixa-orq.js: sem innerHTML, .style, eval, console nem CDN; <= 60 KiB gzip', () => {
    assert.doesNotMatch(js, /\.innerHTML|outerHTML|insertAdjacentHTML|\.style\b(?!sheet)|\beval\(|new Function\(|console\./);
    assert.doesNotMatch(js, /https?:\/\/(?!www\.w3\.org)/);
    assert.ok(gzipSync(js).length <= 60 * 1024);
  });

  test('caixa-orq.css: sem transition: all; mobile 16px e toque >= 40px; <= 60 KiB gzip', () => {
    assert.doesNotMatch(css, /transition:\s*all/);
    assert.match(css, /font-size:\s*16px/);
    assert.match(css, /min-height:\s*4[04]px/);
    assert.match(css, /prefers-reduced-motion:\s*reduce/);
    assert.ok(gzipSync(css).length <= 60 * 1024);
  });
});
describe('regressão busca na Caixa (acentos, fila do roteador, trabalhando agora e quadro)', () => {
  test('normalizarBusca e textoBusca casam sem acento e incluem texto de itens do roteador vinculados', async () => {
    const { normalizarBusca, textoBusca } = await import('../crates/servico/web/ativos/js/vistas.js');
    const { estado } = await import('../crates/servico/web/ativos/js/estado.js');
    const prevOrq = estado.orqEstado;
    try {
      estado.orqEstado = {
        itens: [
          { id: 105288, sessao: 's-pampers', conversa_id: 104449, texto: 'Fralda Pampers Confort Sec G preço ótimo', quem: '@atendente-ofertas', erro: 'passou do prazo' },
        ],
      };
      assert.equal(normalizarBusca('Histórico de Preços · Código'), 'historico de precos · codigo');
      const s = { sessao: 's-pampers', conversa_id: 104449, titulo: 'Ofertas', agente: 'antigravity', pasta: '/srv/trabalho' };
      const idx = textoBusca(s);
      assert.ok(idx.includes('pampers'), 'textoBusca deve indexar o texto do item vinculado');
      assert.ok(idx.includes('preco otimo'), 'textoBusca deve normalizar acentos');
      assert.ok(idx.includes('atendente-ofertas'), 'textoBusca deve indexar @quem do item');
    } finally {
      estado.orqEstado = prevOrq;
    }
  });
});
