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
    'Veja https://exemplo.com/a/b/c e `/srv/ratoeira/areas/trabalho/scripts/teste.mjs`.',
  ].join('\n');
  const limpo = limparTextoParaFala(bruto);
  assert.doesNotMatch(limpo, /console\.log/);
  assert.doesNotMatch(limpo, /053b43f2a1b2c3d4/);
  assert.doesNotMatch(limpo, /https?:\/\//);
  assert.doesNotMatch(limpo, /\/srv\/ratoeira/);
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
