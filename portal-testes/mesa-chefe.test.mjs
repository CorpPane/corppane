// Testes unitários do Modo Mesa do Chefe (motor puro + controlador + acoplamento lazy 0 B Faixa 1).
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

import { instalarDomFalso } from './dom-falso.mjs';
import { medirPacote, medirModulosLazy, auditar } from './medir.mjs';

instalarDomFalso();

const { estado, emitir } = await import('../crates/servico/web/ativos/js/estado.js');
const {
  ESCOPOS_MESA,
  normalizarFala,
  limparTextoParaFala,
  coletarFilaMesa,
  montarRoteiroFalado,
  montarResumoEncerramento,
  interpretarFalaChefe,
} = await import('../crates/servico/web/ativos/js/lazy/mesa-chefe-motor.js');
const {
  ControladorMesaChefe,
  calcularRmsTempo,
  ligarMesaChefe,
  fecharMesaChefe,
} = await import('../crates/servico/web/ativos/js/lazy/mesa-chefe.js');
const {
  tocarViaApiOuNavegador,
  pararNarrador,
  definirVolumeNarrador,
  obterVolumeNarrador,
  definirVelocidadeNarrador,
} = await import('../crates/servico/web/ativos/js/lazy/n3a-narrador.js');

function prepararEstadoLogado() {
  estado.eu = { pessoa: 'leo', nome: 'Leonardo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
  estado.areaAtiva = 'trabalho';
  estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: 'administrador' }];
  estado.sessoes = new Map();
  estado.orqEstado = { duvidas: [], conversas: [], entregas: [] };
}

test('limparTextoParaFala remove blocos de código, links crus, caminhos longos e hashes hex', () => {
  const bruto = [
    '## Resumo final',
    'Ajustei [o botão](/var/lib/corppane/crates/servico/web/ativos/js/main.js) no commit `053b43f2a1b2c3d4`.',
    '```js\nconsole.log("nao ler");\n```',
    'Veja https://exemplo.com/a/b/c e `/var/app/areas/trabalho/scripts/teste.mjs`.',
  ].join('\n');
  const limpo = limparTextoParaFala(bruto);
  assert.doesNotMatch(limpo, /console\.log/);
  assert.doesNotMatch(limpo, /053b43f2a1b2c3d4/);
  assert.doesNotMatch(limpo, /https?:\/\//);
  assert.doesNotMatch(limpo, /\/var\/app\/areas/);
  assert.match(limpo, /Resumo final/);
  assert.match(limpo, /o botão/);
  assert.match(limpo, /teste\.mjs/);
});

test('coletarFilaMesa deduplica dúvidas v1/orq, ordena dúvidas antes de concluídos e respeita escopos', () => {
  const duvidasV1 = [
    {
      id: 10,
      titulo: 'Escolher provedor',
      pergunta: 'Qual provedor ativar?',
      opcoes: [{ id: 'op1', rotulo: 'ElevenLabs' }, { id: 'op2', rotulo: 'OpenAI' }],
      resumo: 'sha-s24-10',
      conversa_id: 500,
      funcionario: 'dev-infra',
      criada_em: 1700000002000,
    },
  ];
  const orqEstado = {
    duvidas: [
      { id: 10, pergunta: 'Duplicada no legado', conversa_id: 500, criada_em: 1700000002000 },
      { id: 11, pergunta: 'Dúvida só no orq?', conversa_id: 501, criada_em: 1700000001000 },
    ],
    conversas: [
      { id: 500, sessao: 'ses-500', titulo: 'Voz', funcionario: 'dev-infra', situacao: 'esperando' },
      { id: 502, sessao: 'ses-502', titulo: 'Relatório SEO', funcionario: 'pesquisador', situacao: 'concluida', conferir: true, resumo: 'Relatório semanal finalizado sem erros.', atualizado_em: 1700000005000 },
      { id: 503, sessao: 'ses-503', titulo: 'Ajuste layout', funcionario: 'front-ui', situacao: 'esperando', esperando_ok: true, espera: 'Confirmar espaçamento no celular', atualizado_em: 1700000004000 },
    ],
    entregas: [
      { id: 90, estado: 'pronta', produto: 'corppane', muda: 'Nova tela', conversa_id: 504 },
    ],
  };
  const enviosV1 = [{ id: 'env-1', titulo: 'Mandar email', situacao: 'pendente' }];
  const funcionarios = [
    { slug: 'dev-infra', nome: 'Engenheiro Infra', cargo: 'SO & Latência' },
    { slug: 'pesquisador', nome: 'Pesquisador', cargo: 'Radar' },
    { slug: 'front-ui', nome: 'Front UI', cargo: 'Interface' },
  ];

  // 1) Escopo padrão: Dúvidas + Concluídos (sem esperando_ok nem Subir/Envios na fila, mas com contagem)
  const r1 = coletarFilaMesa({ duvidasV1, orqEstado, enviosV1, funcionarios, escopo: ESCOPOS_MESA.DUVIDAS_CONCLUIDOS });
  assert.equal(r1.itens.length, 3);
  assert.equal(r1.itens[0].chave, 'duvida:10');
  assert.equal(r1.itens[0].origemApi, 'v1');
  assert.equal(r1.itens[0].resumoS24, 'sha-s24-10');
  assert.equal(r1.itens[0].nome, 'Engenheiro Infra');
  assert.equal(r1.itens[1].chave, 'duvida:11');
  assert.equal(r1.itens[2].chave, 'concluido:502');
  assert.equal(r1.contagens.subir, 1);
  assert.equal(r1.contagens.envios, 1);

  // 2) Escopo com esperando_ok
  const r2 = coletarFilaMesa({ duvidasV1, orqEstado, enviosV1, funcionarios, escopo: ESCOPOS_MESA.COM_ESPERANDO_OK });
  assert.equal(r2.itens.length, 4);
  assert.ok(r2.itens.some((x) => x.chave === 'esperando:503'));

  // 3) Escopo tudo_porti: inclui avisos somente-clique de Subir e Envios
  const r3 = coletarFilaMesa({ duvidasV1, orqEstado, enviosV1, funcionarios, escopo: ESCOPOS_MESA.TUDO_PORTI });
  assert.equal(r3.itens.length, 6);
  const sub = r3.itens.find((x) => x.chave === 'aviso_subir:90');
  assert.equal(sub.somenteClique, true);
});

test('montarRoteiroFalado e montarResumoEncerramento geram frases naturais', () => {
  const roteiroDuv = montarRoteiroFalado({
    tipo: 'duvida',
    nome: 'Front UI',
    titulo: 'Botão mobile',
    corpo: 'Deixo o botão no topo ou no rodapé?',
    opcoes: [{ id: 'a', rotulo: 'No topo', indice: 1 }, { id: 'b', rotulo: 'No rodapé', indice: 2 }],
  });
  assert.match(roteiroDuv, /Front UI tem uma dúvida/);
  assert.match(roteiroDuv, /opção 1, No topo/);
  assert.match(roteiroDuv, /opção 2, No rodapé/);

  const roteiroConc = montarRoteiroFalado({
    tipo: 'concluido',
    nome: 'Pesquisador',
    titulo: 'Auditoria SEO',
    corpo: 'Todas as 15 páginas estão indexáveis.',
  });
  assert.match(roteiroConc, /Pesquisador concluiu Auditoria SEO/);

  const fim = montarResumoEncerramento({ subir: 2, envios: 1 });
  assert.match(fim, /2 entregas prontas na aba Subir/);
  assert.match(fim, /1 envio externo aguardando clique/);
});

test('interpretarFalaChefe classifica comandos, opções, conferido, chat, Caixa e bloqueio de clique', () => {
  const itemDuv = {
    tipo: 'duvida',
    nome: 'Infra',
    opcoes: [
      { id: 'op-1', rotulo: 'Sim', indice: 1 },
      { id: 'op-2', rotulo: 'Não agora', indice: 2 },
    ],
  };
  const itemConc = { tipo: 'concluido', nome: 'Pesquisador', opcoes: [] };
  const itemSubir = { tipo: 'aviso_subir', nome: 'Aba Subir', somenteClique: true, opcoes: [] };

  assert.equal(normalizarFala('Próximo!'), 'proximo');
  assert.equal(interpretarFalaChefe('Repetir', itemDuv).acao, 'repetir');
  assert.equal(interpretarFalaChefe('próximo', itemDuv).acao, 'pular');
  assert.equal(interpretarFalaChefe('Pausar', itemDuv).acao, 'pausar');

  // Prefixo Caixa mesmo com dúvida aberta
  const cx = interpretarFalaChefe('caixa: verificar o preço do servidor', itemDuv);
  assert.equal(cx.acao, 'caixa');
  assert.equal(cx.texto, 'verificar o preço do servidor');

  // Sem item aberto: vai pra Caixa
  const livre = interpretarFalaChefe('Cria uma rotina pra checar cupons às 8h', null);
  assert.equal(livre.acao, 'caixa');

  // Opções em dúvida: número, ordinal e rótulo curto
  const opNum = interpretarFalaChefe('opção 2', itemDuv);
  assert.equal(opNum.acao, 'responder_duvida_opcao');
  assert.equal(opNum.opcaoId, 'op-2');

  const opOrd = interpretarFalaChefe('a primeira', itemDuv);
  assert.equal(opOrd.acao, 'responder_duvida_opcao');
  assert.equal(opOrd.opcaoId, 'op-1');

  const opRot = interpretarFalaChefe('Sim!', itemDuv);
  assert.equal(opRot.acao, 'responder_duvida_opcao');
  assert.equal(opRot.opcaoId, 'op-1');

  // Texto livre em dúvida
  const duvTxt = interpretarFalaChefe('Usa o servidor de São Paulo com 2 GB', itemDuv);
  assert.equal(duvTxt.acao, 'responder_duvida_texto');

  // Trabalho concluído: confirmação curta vs resposta pro chat
  assert.equal(interpretarFalaChefe('Conferido, valeu!', itemConc).acao, 'responder_chat');
  assert.equal(interpretarFalaChefe('Conferido', itemConc).acao, 'conferir');
  assert.equal(interpretarFalaChefe('Ok', itemConc).acao, 'conferir');
  assert.equal(interpretarFalaChefe('Ficou bom, mas aumenta a fonte no celular', itemConc).acao, 'responder_chat');

  // Item somente-clique nunca aprova por voz
  assert.equal(interpretarFalaChefe('Pode subir agora', itemSubir).acao, 'bloqueado_clique');
});

test('calcularRmsTempo mede silêncio e voz corretamente', () => {
  const silencio = new Uint8Array(64).fill(128);
  assert.equal(calcularRmsTempo(silencio), 0);
  const sinal = new Uint8Array(64).map((_, i) => (i % 2 === 0 ? 160 : 96));
  assert.ok(calcularRmsTempo(sinal) > 0.2);
});

test('ControladorMesaChefe executa briefing, cancelamento em 3 s, troca pra Caixa e despacho real', async () => {
  prepararEstadoLogado();
  const falas = [];
  const despachos = [];

  const ctrl = new ControladorMesaChefe({
    doc: globalThis.document,
    g: globalThis,
    confirmarMs: 60,
    respiroPosTtsMs: 10,
    carregarDadosFn: async () => ({
      duvidasV1: [
        {
          id: 77,
          titulo: 'Modo de cache',
          pergunta: 'Ativar cache global?',
          opcoes: [{ id: 'sim', rotulo: 'Ativar' }, { id: 'nao', rotulo: 'Manter desligado' }],
          resumo: 'r-77',
          conversa_id: 900,
          criada_em: 1700000009000,
        },
      ],
      orqEstado: {
        duvidas: [],
        conversas: [
          {
            id: 901,
            sessao: 'ses-901',
            titulo: 'Script de backup',
            funcionario: 'dev-infra',
            situacao: 'concluida',
            conferir: true,
            resumo: 'Backup diário validado em 3 bancos.',
            atualizado_em: 1700000008000,
          },
        ],
        entregas: [{ id: 1, estado: 'pronta', produto: 'corppane', muda: 'Ajuste' }],
      },
      sessoes: new Map(),
      funcionarios: [{ slug: 'dev-infra', nome: 'Infra' }],
      enviosV1: [],
    }),
    falarFn: async (texto, { aoFim }) => {
      falas.push(texto);
      // Simula fala concluída sem abrir mic real (maosLivres desligado nesse passo)
      if (aoFim) aoFim();
    },
    despacharFn: async (interp, item) => {
      despachos.push({ acao: interp.acao, texto: interp.texto, opcaoId: interp.opcaoId, itemChave: item ? item.chave : null });
      return `OK ${interp.acao}`;
    },
  });
  ctrl.maosLivres = false;

  ctrl.abrir();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(ctrl.itens.length, 2);
  assert.equal(ctrl.itemAtual().chave, 'duvida:77');

  await ctrl.iniciarBriefing();
  assert.equal(falas.length, 1);
  assert.match(falas[0], /Ativar cache global/);

  // 1) Fala resposta -> abre confirmação -> cancelar aborta envio
  ctrl.processarTextoRecebido('opção 1');
  assert.equal(ctrl.fase, 'confirmando');
  assert.equal(ctrl.confirmacao.interpretacao.acao, 'responder_duvida_opcao');
  ctrl.cancelarConfirmacao();
  assert.equal(ctrl.confirmacao, null);
  assert.equal(despachos.length, 0);

  // 2) Troca destino pra Caixa durante a confirmação
  ctrl.processarTextoRecebido('Checar latência do banco');
  assert.equal(ctrl.confirmacao.interpretacao.acao, 'responder_duvida_texto');
  ctrl.trocarDestinoParaCaixa();
  assert.equal(ctrl.confirmacao.interpretacao.acao, 'caixa');
  await ctrl.confirmarAgora();
  assert.equal(despachos.length, 1);
  assert.equal(despachos[0].acao, 'caixa');
  // Item da dúvida permanece na fila porque foi mandado pra Caixa
  assert.equal(ctrl.itemAtual().chave, 'duvida:77');

  // 3) Responde a dúvida com auto-confirmação após 60 ms
  ctrl.processarTextoRecebido('opção 1');
  await new Promise((r) => setTimeout(r, 110));
  assert.equal(despachos.length, 2);
  assert.equal(despachos[1].acao, 'responder_duvida_opcao');
  assert.equal(despachos[1].opcaoId, 'sim');
  assert.equal(ctrl.itemAtual().chave, 'concluido:901');

  // 4) Marca o concluído como conferido
  ctrl.processarTextoRecebido('conferido');
  await ctrl.confirmarAgora();
  assert.equal(despachos.length, 3);
  assert.equal(despachos[2].acao, 'conferir');
  assert.equal(ctrl.itens.length, 0);

  // 5) Limpeza ao sair
  emitir('estado-limpo');
  assert.equal(ctrl.aberto, false);
  assert.equal(globalThis.document.getElementById('mesa-chefe-palco'), null);
});

test('ligarMesaChefe injeta botão na barra lateral e no topo mobile sem engordar Faixa 1', () => {
  prepararEstadoLogado();
  const nav = globalThis.document.createElement('nav');
  nav.className = 'rail-orq';
  const abaPorti = globalThis.document.createElement('button');
  abaPorti.id = 'aba-porti';
  nav.append(abaPorti);

  const mobTopo = globalThis.document.createElement('header');
  mobTopo.className = 'mob-topo';
  const mobAbas = globalThis.document.createElement('button');
  mobAbas.id = 'bt-mob-abas';
  mobTopo.append(mobAbas);

  globalThis.document.body.replaceChildren(nav, mobTopo);
  estado.orqEstado = {
    duvidas: [{ id: 1, pergunta: 'Teste?' }],
    conversas: [{ id: 2, titulo: 'Feito', conferir: true, resumo: 'Tudo pronto' }],
    entregas: [],
  };

  assert.equal(ligarMesaChefe(globalThis.document), true);
  const btRail = globalThis.document.getElementById('aba-mesa-chefe');
  const btMob = globalThis.document.getElementById('bt-mob-mesa-chefe');
  assert.ok(btRail, 'botão na barra lateral criado');
  assert.ok(btMob, 'botão no topo mobile criado');
  assert.equal(globalThis.document.getElementById('contador-mesa-chefe').textContent, '2');
  assert.equal(globalThis.document.getElementById('contador-mesa-chefe').hidden, false);
  fecharMesaChefe();
});

test('orçamento lazy (<= 60 KiB) e auditoria TW-16/PS-C4 com 0 violações', () => {
  const lazy = medirModulosLazy();
  for (const nome of ['ativos/js/lazy/mesa-chefe-motor.js', 'ativos/js/lazy/mesa-chefe.js', 'ativos/css/lazy/mesa-chefe.css']) {
    const item = lazy.arquivos.find((a) => a.arquivo === nome);
    assert.ok(item, `módulo ${nome} encontrado`);
    assert.equal(item.dentro, true, `${nome} dentro de 60 KiB (${item.gzipKiB.toFixed(2)} KiB)`);
  }
  const aud = auditar();
  assert.equal(aud.violacoes.length, 0, `0 violações TW-16/PS-C4: ${JSON.stringify(aud.violacoes)}`);
  const inicial = medirPacote();
  assert.equal(inicial.dentro, true, `Faixa 1 dentro do orçamento (${inicial.gzipKiB.toFixed(2)} KiB)`);
});

test('CSS inicial (config.css) e lazy (mesa-chefe.css) ancoram .mc-mob-bt .mob-badge à direita sem corte no mobile', () => {
  const configCss = readFileSync(fileURLToPath(new URL('../crates/servico/web/ativos/css/lazy/config.css', import.meta.url)), 'utf8');
  const mesaCss = readFileSync(fileURLToPath(new URL('../crates/servico/web/ativos/css/lazy/mesa-chefe.css', import.meta.url)), 'utf8');
  for (const [nome, css] of [['config.css', configCss], ['mesa-chefe.css', mesaCss]]) {
    assert.match(css, /\.mc-mob-bt\s*\{[^}]*position:\s*relative/, `${nome}: .mc-mob-bt precisa de position: relative`);
    assert.match(css, /\.mc-mob-bt\s+\.mob-badge\s*\{[^}]*right:\s*-4px/, `${nome}: .mc-mob-bt .mob-badge ancorado à direita`);
    assert.match(css, /@media\s*\(max-width:\s*720px\),\s*\(pointer:\s*coarse\)\s*\{[\s\S]*?\.mc-mob-bt\s+\.mob-badge\s*\{[^}]*top:\s*2px;\s*right:\s*2px;/, `${nome}: ajuste mobile top: 2px; right: 2px; evita corte no topo`);
  }
});

test('coletarFilaMesa resolve agente pelo funcionario_id e sessoes em vez do provedor/modelo (@antigravity)', () => {
  const duvidasV1 = [
    {
      id: 40,
      titulo: 'Ajuste deploy',
      pergunta: 'Subir worker agora?',
      agente: 'antigravity',
      conversa_id: 700,
      sessao: 'ses-700',
      criada_em: 1700000010000,
    },
    {
      id: 41,
      titulo: 'Chat avulso sem especialista',
      pergunta: 'Continuar?',
      agente: 'antigravity',
      conversa_id: 702,
      criada_em: 1700000008000,
    },
  ];
  const orqEstado = {
    funcionarios: [
      { id: 7, slug: 'dev-infra', nome: 'Engenheiro Infra', cargo: 'SO & Latência' },
      { id: 8, slug: 'front-ui', nome: 'Front UI', cargo: 'Interface' },
    ],
    conversas: [
      { id: 700, sessao: 'ses-700', funcionario_id: 7, agente: 'antigravity', modelo: 'gemini-3-pro', titulo: 'Deploy' },
      { id: 701, sessao: 'ses-701', funcionario_id: 8, agente: 'antigravity', modelo: 'claude-sonnet-4', titulo: 'Card da Caixa', conferir: true, resumo: 'Ajustado.', atualizado_em: 1700000015000 },
      { id: 702, sessao: 'ses-702', agente: 'antigravity', titulo: 'Avulso' },
    ],
    duvidas: [],
    entregas: [],
  };
  const sessoes = new Map([
    ['ses-701', { sessao: 'ses-701', agente: 'antigravity', funcionario: { id: 8, slug: 'front-ui', nome: 'Front UI' } }],
  ]);

  const { itens } = coletarFilaMesa({ duvidasV1, orqEstado, sessoes });
  const duvInfra = itens.find((x) => x.chave === 'duvida:40');
  const concFront = itens.find((x) => x.chave === 'concluido:701');
  const duvAvulsa = itens.find((x) => x.chave === 'duvida:41');

  assert.equal(duvInfra.funcionarioSlug, 'dev-infra');
  assert.equal(duvInfra.slug, 'dev-infra');
  assert.equal(duvInfra.etiqueta, '@dev-infra');
  assert.equal(duvInfra.nome, 'Engenheiro Infra');
  assert.equal(duvInfra.agente, 'antigravity');
  assert.match(duvInfra.modeloCurto, /3 pro|pro/i);

  assert.equal(concFront.funcionarioSlug, 'front-ui');
  assert.equal(concFront.slug, 'front-ui');
  assert.equal(concFront.etiqueta, '@front-ui');
  assert.equal(concFront.nome, 'Front UI');

  assert.equal(duvAvulsa.funcionarioSlug, '');
  assert.equal(duvAvulsa.etiqueta, 'Antigravity');
  assert.notEqual(duvAvulsa.etiqueta, '@antigravity');
});

test('interpretarFalaChefe reconhece comandos de volume, mudo, final da fila, anterior e descartar', () => {
  const duv = { tipo: 'duvida', nome: 'Engenheiro Infra', etiqueta: '@dev-infra', opcoes: [] };
  assert.equal(interpretarFalaChefe('mover para o final da fila', duv).acao, 'final_fila');
  assert.equal(interpretarFalaChefe('final da fila', duv).acao, 'final_fila');
  assert.equal(interpretarFalaChefe('anterior', duv).acao, 'anterior');
  assert.equal(interpretarFalaChefe('aumentar volume', duv).acao, 'volume_delta');
  assert.ok(interpretarFalaChefe('aumentar volume', duv).delta > 0);
  assert.ok(interpretarFalaChefe('baixar volume', duv).delta < 0);
  assert.equal(interpretarFalaChefe('mutar', duv).acao, 'mutar');
  assert.equal(interpretarFalaChefe('desmutar', duv).acao, 'desmutar');
  const vPct = interpretarFalaChefe('volume 45%', duv);
  assert.equal(vPct.acao, 'volume_definir');
  assert.equal(vPct.volume, 0.45);
  assert.equal(interpretarFalaChefe('descartar dúvida', duv).acao, 'descartar_duvida');
});

test('n3a-narrador aplica volume ao vivo no GainNode e velocidade ao vivo no playbackRate', async () => {
  let gainVal = 1;
  let rateVal = 1;
  const gainNode = {
    gain: {
      get value() { return gainVal; },
      set value(v) { gainVal = v; },
      setValueAtTime(v) { gainVal = v; },
    },
    connect() {},
  };
  const srcNode = {
    buffer: null,
    playbackRate: {
      get value() { return rateVal; },
      set value(v) { rateVal = v; },
    },
    connect() {},
    start() {},
    stop() {},
  };
  class FakeAudioContext {
    constructor() { this.currentTime = 0; this.destination = {}; }
    createGain() { return gainNode; }
    createBufferSource() { return srcNode; }
    async decodeAudioData() { return { duration: 1 }; }
    close() {}
  }
  const fakeG = {
    AudioContext: FakeAudioContext,
    fetch: async () => ({
      ok: true,
      status: 200,
      headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'audio/mpeg' : '') },
      arrayBuffer: async () => new ArrayBuffer(8),
    }),
  };

  definirVolumeNarrador(0.6);
  assert.equal(obterVolumeNarrador(), 0.6);
  const res = await tocarViaApiOuNavegador('Olá chefe', { velocidade: 1, volume: 0.6, g: fakeG });
  assert.equal(res.modo, 'api');
  assert.equal(gainVal, 0.6);

  // Altera volume e velocidade ao vivo durante a reprodução
  definirVolumeNarrador(0.25);
  assert.equal(gainVal, 0.25);
  definirVelocidadeNarrador(1.5);
  assert.equal(rateVal, 1.5);

  pararNarrador();
  definirVolumeNarrador(1);
  definirVelocidadeNarrador(1);
});

test('ControladorMesaChefe move tarefa para o final da fila (atravessando grupos), prioriza no topo, ajusta volume/mudo e descarta dúvida', async () => {
  prepararEstadoLogado();
  const volumesFalados = [];
  const despachos = [];

  const ctrl = new ControladorMesaChefe({
    doc: globalThis.document,
    g: globalThis,
    ignorarPrefs: true,
    isolarOrdem: true,
    confirmarMs: 40,
    carregarDadosFn: async () => ({
      duvidasV1: [
        { id: 1, titulo: 'Dúvida 1', pergunta: 'P1?', agente: 'antigravity', conversa_id: 101, criada_em: 1700000020000 },
        { id: 2, titulo: 'Dúvida 2', pergunta: 'P2?', agente: 'antigravity', conversa_id: 102, criada_em: 1700000010000 },
      ],
      orqEstado: {
        funcionarios: [
          { id: 1, slug: 'dev-infra', nome: 'Engenheiro Infra' },
          { id: 2, slug: 'front-ui', nome: 'Front UI' },
          { id: 3, slug: 'pesquisador', nome: 'Pesquisador' },
        ],
        conversas: [
          { id: 101, sessao: 's-101', funcionario_id: 1, agente: 'antigravity', titulo: 'Infra' },
          { id: 102, sessao: 's-102', funcionario_id: 2, agente: 'antigravity', titulo: 'Front' },
          { id: 103, sessao: 's-103', funcionario_id: 3, agente: 'antigravity', titulo: 'SEO', conferir: true, resumo: 'Pronto', atualizado_em: 1700000030000 },
        ],
        duvidas: [],
        entregas: [],
      },
      sessoes: new Map(),
      funcionarios: [],
      enviosV1: [],
    }),
    falarFn: async (_texto, { volume, aoFim }) => {
      volumesFalados.push(volume);
      if (aoFim) aoFim();
    },
    despacharFn: async (interp, item) => {
      despachos.push({ acao: interp.acao, chave: item ? item.chave : null });
      return `OK ${interp.acao}`;
    },
  });
  ctrl.maosLivres = false;

  ctrl.abrir();
  await new Promise((r) => setTimeout(r, 20));

  // Ordem inicial: duvida:1 (@dev-infra), duvida:2 (@front-ui), concluido:103 (@pesquisador)
  assert.deepEqual(ctrl.itens.map((x) => x.chave), ['duvida:1', 'duvida:2', 'concluido:103']);
  assert.equal(ctrl.itens[0].etiqueta, '@dev-infra');

  // Move duvida:1 para o FINAL ABSOLUTO da fila (vai para depois do concluido:103)
  ctrl.moverParaFinalDaFila('duvida:1', { falarProximo: false });
  assert.deepEqual(ctrl.itens.map((x) => x.chave), ['duvida:2', 'concluido:103', 'duvida:1']);
  assert.equal(ctrl.itemAtual().chave, 'duvida:2');
  assert.equal(ctrl.itens[2].adiado, true);

  // Recarga silenciosa (SSE) NÃO faz duvida:1 voltar para antes do concluido:103
  await ctrl.carregarFila({ iniciar: false, silencioso: true });
  assert.deepEqual(ctrl.itens.map((x) => x.chave), ['duvida:2', 'concluido:103', 'duvida:1']);

  // Move duvida:2 também para o final -> ordem FIFO no fim: duvida:1 antes de duvida:2
  ctrl.moverParaFinalDaFila('duvida:2', { falarProximo: false });
  assert.deepEqual(ctrl.itens.map((x) => x.chave), ['concluido:103', 'duvida:1', 'duvida:2']);
  assert.equal(ctrl.itemAtual().chave, 'concluido:103');

  // Prioriza duvida:1 para o topo da fila
  ctrl.moverParaTopoDaFila('duvida:1', { falar: false });
  assert.deepEqual(ctrl.itens.map((x) => x.chave), ['duvida:1', 'concluido:103', 'duvida:2']);
  assert.equal(ctrl.itemAtual().chave, 'duvida:1');
  assert.equal(ctrl.itens[0].adiado, false);

  // Anterior navega sem reordenar
  ctrl.irParaAnterior({ falar: false });
  assert.equal(ctrl.itemAtual().chave, 'duvida:2');
  assert.deepEqual(ctrl.itens.map((x) => x.chave), ['duvida:1', 'concluido:103', 'duvida:2']);

  // Volume por comando de voz + mudo + falar com volume reduzido
  ctrl.processarTextoRecebido('volume 35%');
  assert.equal(ctrl.volumeEfetivo(), 0.35);
  await ctrl.iniciarBriefing();
  assert.equal(volumesFalados[volumesFalados.length - 1], 0.35);

  ctrl.alternarMudo();
  assert.equal(ctrl.volumeEfetivo(), 0);
  ctrl.alternarMudo();
  assert.equal(ctrl.volumeEfetivo(), 0.35);

  // Filtro por tipo
  ctrl.definirFiltroTipo('concluido');
  assert.deepEqual(ctrl.itens.map((x) => x.chave), ['concluido:103']);
  ctrl.definirFiltroTipo('todos');
  assert.equal(ctrl.itens.length, 3);

  // Descartar dúvida por voz passa pela confirmação e despacha
  ctrl.selecionarItem('duvida:1', { falar: false });
  ctrl.processarTextoRecebido('descartar');
  assert.equal(ctrl.confirmacao.interpretacao.acao, 'descartar_duvida');
  await ctrl.confirmarAgora();
  assert.equal(despachos[0].acao, 'descartar_duvida');
  assert.equal(despachos[0].chave, 'duvida:1');
  assert.ok(!ctrl.itens.some((x) => x.chave === 'duvida:1'));

  ctrl.fechar({ silencioso: true });
});
