// Testes unitários: campo inline de credencial/chave direto no cartão da Dúvida.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { h } from '../crates/servico/web/ativos/js/dom.js';
import { estado, ouvir, limparEstado } from '../crates/servico/web/ativos/js/estado.js';
import {
  combinarPedidosComDuvida,
  detectarCredencialNoTexto,
  detectarModoUsoSugerido,
  extrairAlvosSugeridos,
  filtrarItensProton,
  sincronizarChavesNaDuvida,
  guardarPedidoChaveNaDuvida,
  criarChaveNaDuvida,
  limparCacheDuvidaChaves,
} from '../crates/servico/web/ativos/js/lazy/n3a-duvida-chaves.js';
import { vincularArquivosNaDuvida } from '../crates/servico/web/ativos/js/lazy/n3a-conversa.js';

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
      conversa_id: 0,
      origem: 'suporte-nota-plantao',
      titulo: 'Suporte · notas.dev · ...',
      pergunta: '... escreveu ao suporte do notas.dev: «Oi! Isso mesmo: com o notas.dev, o seu sistema emite nota fiscal pela nossa API. A documentação está em https://notas.dev/docs» Clique em «Mandar o rascunho como está» para enviar agora.',
      contexto: 'Rascunho:\n<<<\nPra começar a integrar sem certificado e sem cartão, crie a conta e gere uma chave de teste em https://notas.dev/app/chaves. Ela simula a emissão de NFS-e.\n>>>',
    };
    assert.equal(detectarCredencialNoTexto(falsoPositivo2), null);
  });

  test('Proton Pass aceita valor secreto cru (sem exigir pass://) em pedido e criação direta', async () => {
    const cofreProton = COFRES_INFO.lista[1];
    const chamadas = [];
    const chamarMock = async (caminho, opts = {}) => {
      chamadas.push({ caminho, corpo: opts.corpo });
      return { dados: { ok: true, chave: { id: 'chv_p1', nome: 'TESTE_PROTON', sufixo_mascarado: 'pass://…/secret' } } };
    };
    const rPed = await guardarPedidoChaveNaDuvida(PEDIDO_STRIPE, {
      valor: 'sk_test_segredo_direto_proton_1234',
      cofre: cofreProton,
      chamarImpl: chamarMock,
      obterDesafioImpl: async () => 'des_proton_1',
    });
    assert.equal(rPed.ok, true);
    assert.equal(chamadas[0].corpo.cofre_id, 'cfr_proton');
    assert.equal(chamadas[0].corpo.valor, 'sk_test_segredo_direto_proton_1234');

    const rMan = await criarChaveNaDuvida({
      nome: 'VISOR_LEITURA',
      valor: 'tok_visor_cru_5678',
      cofre: cofreProton,
      chamarImpl: chamarMock,
      obterDesafioImpl: async () => 'des_proton_2',
    });
    assert.equal(rMan.ok, true);
    assert.equal(chamadas[1].corpo.cofre_id, 'cfr_proton');
    assert.equal(chamadas[1].corpo.valor, 'tok_visor_cru_5678');
  });

  test('vincularArquivosNaDuvida torna clicáveis arquivos (#103073) e imagens (#103079) sem quebrar URLs/e-mails', () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      estado.areaAtiva = 'trabalho';
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho', caminho: '/srv/corppane/areas/trabalho' }];

      const abertos = [];
      const desligar = ouvir('arquivo:abrir', (ev) => abertos.push(ev));

      // #103073: texto da Cobasi citando operacao/hp-cobasi-aviso-20261227/aviso.md e e-mail dpo@petzcobasi.com.br
      const el103073 = h('div.duv-pergunta',
        h('p', 'Iria para dpo@petzcobasi.com.br. O texto do e-mail está pronto em operacao/hp-cobasi-aviso-20261227/aviso.md. Se quiser outra assinatura, escreve na resposta.'));
      const n1 = vincularArquivosNaDuvida(el103073);
      assert.equal(n1, 1);
      const chipMd = el103073.querySelector('.n3a-arq-chip[data-caminho="operacao/hp-cobasi-aviso-20261227/aviso.md"]');
      assert.ok(chipMd, 'aviso.md vira chip clicável');
      const btAbrirMd = chipMd.querySelector('.n3a-arq-bt-abrir');
      btAbrirMd.dispatch('click');
      assert.equal(abertos.length, 1);
      assert.equal(abertos[0].caminho, 'operacao/hp-cobasi-aviso-20261227/aviso.md');
      assert.equal(abertos[0].modo, 'previa');

      // #103079: imagem folha.jpg + link t.me que não deve virar chip
      const el103079 = h('div.duv-pergunta',
        h('p', 'Subo na Meta os 2 criativos (t.me/NerdOfertasChat/7802767)? As 4 artes: conteudo/anuncios/capacete-asx-20261227/folha.jpg'));
      const n2 = vincularArquivosNaDuvida(el103079);
      assert.equal(n2, 1);
      const imgWrap = el103079.querySelector('.n3a-img-chat');
      const img = el103079.querySelector('img.n3a-img-arq');
      assert.ok(imgWrap && img, 'folha.jpg ganha prévia de imagem clicável');
      assert.match(img.getAttribute('src') || '', /folha\.jpg/);
      el103079.querySelector('.n3a-img-abrir').dispatch('click');
      assert.equal(abertos.length, 2);
      assert.equal(abertos[1].caminho, 'conteudo/anuncios/capacete-asx-20261227/folha.jpg');

      // #103545: vídeo .mp4 (relativo e caminho Windows de nó pareado) renderiza player <video> inline
      estado.areas = [{
        id: 'trabalho',
        nome: 'Trabalho',
        caminho: '/srv/corppane/areas/trabalho',
        raizes_nos: ['/workspaces/Nerd-ofertas-SO'],
      }];
      const el103545 = h('div.duv-pergunta',
        h('p', 'MP4: E:\\Nerd-ofertas-SO\\conteudo\\videos\\nerd-mcp-falando\\nerd-mcp-falando-9x16.mp4 e prévia E:\\Nerd-ofertas-SO\\playground\\mcp-nerd-falando-previa\\index.html (ignora C:\\Windows\\System32\\cmd.exe)'));
      const n3 = vincularArquivosNaDuvida(el103545);
      assert.equal(n3, 2, 'MP4 e index.html da área viram mídia/chip; C:\\Windows fica fora');
      const vidWrap = el103545.querySelector('.n3a-vid-chat');
      const vid = el103545.querySelector('video.n3a-vid-arq');
      assert.ok(vidWrap && vid, 'MP4 renderiza <video controls> inline dentro da dúvida');
      assert.match(vid.getAttribute('src') || '', /conteudo%2Fvideos%2Fnerd-mcp-falando%2Fnerd-mcp-falando-9x16\.mp4/);
      assert.equal(el103545.querySelectorAll('.n3a-arq-chip').length, 2);

      desligar();
    } finally {
      limparEstado();
      des();
    }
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

      assert.equal(chamadas.length, 1, 'guarda + alvos em 1 única requisição');
      assert.equal(chamadas[0].caminho, `/api/v1/conexoes/chaves/pedidos/${PEDIDO_STRIPE.id}/guardar`);
      assert.equal(chamadas[0].corpo.cofre_id, 'cfr_pessoal');
      assert.equal(chamadas[0].corpo.valor, 'sk_test_ficticio_unitario_9999');
      assert.deepEqual(chamadas[0].corpo.alvos, ['https://api.stripe.com']);
      assert.equal(desafios.length, 1, 'apenas 1 confirmação de Passkey');
      assert.equal(desafios[0].acao, 'conexoes.chaves.pedidos.guardar');
      assert.deepEqual(desafios[0].alvo.alvos, ['https://api.stripe.com']);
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

      assert.equal(chamadas.length, 1, 'cria + aplica alvos em 1 única requisição');
      assert.equal(chamadas[0].caminho, '/api/v1/conexoes/chaves');
      assert.equal(chamadas[0].corpo.nome, 'NOTA_STRIPE_TEST_SECRET_KEY');
      assert.deepEqual(chamadas[0].corpo.alvos, ['https://api.stripe.com']);
    } finally {
      limparEstado();
      limparCacheDuvidaChaves();
      des();
    }
  });

  test('pedido de senha (#103254 Natura): auto-detecta modo senha + alvo, filtra Proton Pass e vincula pass://', async () => {
    assert.equal(detectarModoUsoSugerido('Tipo Senha, com alvo https://login.natura.net', 'NATURA_CONSULTORIA_SENHA'), 'senha');
    assert.equal(detectarModoUsoSugerido('Modo processo / CLI com orq-chave', 'GH_TOKEN'), 'processo');
    assert.equal(detectarModoUsoSugerido('Chave API Stripe', 'STRIPE_KEY'), 'intermediado');

    const itensProton = [
      { cofre: 'Personal', titulo: 'github.com', tipo: 'login', urls: ['https://github.com'], campos: ['password', 'username'] },
      { cofre: 'Personal', titulo: 'login.natura.net', tipo: 'login', urls: [], campos: ['password', 'username', 'totp'] },
      { cofre: 'Personal', titulo: 'www.natura.com.br', tipo: 'login', urls: [], campos: ['password', 'username'] },
    ];
    assert.equal(filtrarItensProton(itensProton, 'natura').length, 2);
    assert.equal(filtrarItensProton(itensProton, 'login.natura.net').length, 1);

    const des = instalarDomFalso();
    try {
      limparEstado();
      limparCacheDuvidaChaves();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };

      const duvidaNatura = {
        id: 103254,
        conversa_id: 105506,
        estado: 'aberta',
        pergunta: 'O pedido da senha da Natura já está na tela de chaves com o nome NATURA_CONSULTORIA_SENHA.\n• tipo: Senha\n• alvo: https://login.natura.net',
      };
      const pedidoNatura = {
        id: 'pch_natura_103254',
        sessao_id: 'conversa:105506',
        nome: 'NATURA_CONSULTORIA_SENHA',
        servico: 'Natura · Consultoria de Beleza (login.natura.net)',
        pra: 'Entrar no painel da consultora sem a senha passar pelo agente.',
        onde: 'Tipo Senha, com alvo https://login.natura.net.',
        app_slug: null,
        estado: 'pendente',
      };
      const cofresProtonPref = {
        preferidoId: 'cfr_proton',
        lista: [
          { id: 'cfr_proton', nome: 'Proton Pass', provedor: 'proton_pass', escopo: 'time' },
          { id: 'cfr_pessoal', nome: 'Cofre local', provedor: 'local_hkdf', escopo: 'pessoal' },
        ],
      };

      const art = h('article.cartao.permissao.duvida', { 'data-duvida': '103254' },
        h('div.duv-pergunta', duvidaNatura.pergunta));
      document.body.append(art);

      const chamadas = [];
      const chamarMock = async (caminho, opts = {}) => {
        chamadas.push({ caminho, metodo: opts.metodo || 'GET', corpo: opts.corpo });
        if (caminho.startsWith('/api/v1/conexoes/cofres/cfr_proton/itens')) {
          return { dados: { ok: true, itens: itensProton, total: itensProton.length } };
        }
        if (caminho.endsWith('/guardar')) {
          return {
            dados: {
              ok: true,
              chave: {
                id: 'chv_natura_1',
                nome: 'NATURA_CONSULTORIA_SENHA',
                escopo: 'time',
                sufixo_mascarado: 'pass://…/password',
              },
            },
          };
        }
        return { dados: { ok: true } };
      };
      const desafios = [];
      const obterDesafioMock = async (tipo, spec) => {
        desafios.push({ tipo, acao: spec.acao_codigo, alvo: spec.alvo });
        return 'des_natura_ok';
      };

      const n = await sincronizarChavesNaDuvida(art, duvidaNatura, {
        pedidosPendentes: [pedidoNatura],
        cofresInfo: cofresProtonPref,
        chamarImpl: chamarMock,
        obterDesafioImpl: obterDesafioMock,
        permitirDesconectado: true,
      });
      assert.equal(n, 1);

      const selModo = art.querySelector('[data-campo="duvida-chave-modo"]');
      const inpAlvos = art.querySelector('[data-campo="duvida-chave-alvos"]');
      const btBuscar = art.querySelector('[data-acao="duvida-chave-proton-buscar"]');
      assert.equal(selModo.value, 'senha', 'auto-detectou modo senha');
      assert.equal(inpAlvos.value, 'https://login.natura.net', 'extraiu alvo https://login.natura.net');
      assert.ok(btBuscar, 'botão Buscar no Proton Pass disponível');

      btBuscar.dispatch('click');
      await new Promise((r) => setTimeout(r, 20));
      // 2º clique imediato reutiliza cache local (não dispara nova busca lenta).
      btBuscar.dispatch('click');
      await new Promise((r) => setTimeout(r, 15));
      assert.equal(
        chamadas.filter((c) => c.caminho.startsWith('/api/v1/conexoes/cofres/cfr_proton/itens')).length,
        1,
        'cache cliente evitou chamada duplicada no Proton Pass',
      );
      // Botão Atualizar força ?atualizar=1.
      const btAtualizar = art.querySelector('[data-acao="duvida-chave-proton-atualizar"]');
      assert.ok(btAtualizar, 'botão Atualizar lista Proton Pass presente');
      btAtualizar.dispatch('click');
      await new Promise((r) => setTimeout(r, 20));
      assert.ok(
        chamadas.some((c) => c.caminho === '/api/v1/conexoes/cofres/cfr_proton/itens?atualizar=1'),
        'Atualizar pediu ?atualizar=1 ao servidor',
      );

      const inpFiltro = art.querySelector('[data-campo="duvida-chave-proton-filtro"]');
      const btUsar = art.querySelector('[data-acao="duvida-chave-proton-usar"]');
      assert.equal(inpFiltro.value, 'login.natura.net', 'pré-filtrou pelo host do alvo');
      btUsar.dispatch('click');

      const inpUsuario = art.querySelector('[data-campo-declarado="usuario"]');
      const inpValor = art.querySelector('[data-campo-declarado="senha"]');
      const inpTotp = art.querySelector('[data-campo-declarado="totp"]');
      assert.equal(inpUsuario.value, 'pass://Personal/login.natura.net/username');
      assert.equal(inpValor.value, 'pass://Personal/login.natura.net/password');
      assert.equal(inpTotp.value, 'pass://Personal/login.natura.net/totp');

      art.querySelector('[data-acao="duvida-chave-guardar"]').dispatch('click');
      await new Promise((r) => setTimeout(r, 20));

      const postGuardar = chamadas.find((c) => c.caminho.endsWith('/guardar'));
      assert.ok(postGuardar);
      assert.equal(desafios.length, 1, '1 única Passkey para salvar todos os campos + tipo + alvos');
      assert.equal(desafios[0].tipo, 'admin_nivel3', 'cofre de time exige admin_nivel3 (evita 403 CM-27)');
      assert.equal(postGuardar.corpo.valor, 'pass://Personal/login.natura.net/password');
      assert.deepEqual(postGuardar.corpo.campos, {
        usuario: 'pass://Personal/login.natura.net/username',
        senha: 'pass://Personal/login.natura.net/password',
        totp: 'pass://Personal/login.natura.net/totp',
      });
      assert.equal(postGuardar.corpo.tipo, 'senha');
      assert.equal(postGuardar.corpo.uso, 'intermediado');
      assert.deepEqual(postGuardar.corpo.alvos, ['https://login.natura.net']);
    } finally {
      limparEstado();
      limparCacheDuvidaChaves();
      des();
    }
  });

  test('pedido com campos declarados personalizados pela conversa renderiza cada campo e envia tudo cifrado em 1 passkey', async () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      limparCacheDuvidaChaves();
      estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };

      const duvidaDecl = {
        id: 103300,
        conversa_id: 105600,
        estado: 'aberta',
        pergunta: 'Preciso do login do portal da consultora.',
      };
      const pedidoDecl = {
        id: 'pch_decl_custom',
        sessao_id: 'conversa:105600',
        nome: 'PORTAL_CONSULTORA_LOGIN',
        servico: 'Consultoria Natura',
        pra: 'Entrar e conferir cupons',
        onde: 'https://login.natura.net',
        tipo: 'senha',
        uso: 'intermediado',
        alvos: ['https://login.natura.net'],
        campos: [
          { chave: 'codigo_consultora', rotulo: 'Código da consultora', tipo: 'texto', obrigatorio: true, secreto: false },
          { chave: 'senha', rotulo: 'Senha do portal', tipo: 'senha', obrigatorio: true, secreto: true },
        ],
        app_slug: null,
        estado: 'pendente',
      };

      const art = h('article.cartao.permissao.duvida', { 'data-duvida': '103300' },
        h('div.duv-pergunta', duvidaDecl.pergunta));
      document.body.append(art);

      const chamadas = [];
      const chamarMock = async (caminho, opts = {}) => {
        chamadas.push({ caminho, metodo: opts.metodo || 'GET', corpo: opts.corpo });
        return { dados: { ok: true, chave: { id: 'chv_decl_1', nome: 'PORTAL_CONSULTORA_LOGIN', sufixo_mascarado: '••••4321' } } };
      };
      await sincronizarChavesNaDuvida(art, duvidaDecl, {
        pedidosPendentes: [pedidoDecl],
        cofresInfo: COFRES_INFO,
        chamarImpl: chamarMock,
        obterDesafioImpl: async () => 'des_decl_1',
        permitirDesconectado: true,
      });

      const inpCod = art.querySelector('[data-campo-declarado="codigo_consultora"]');
      const inpSen = art.querySelector('[data-campo-declarado="senha"]');
      assert.ok(inpCod && inpSen, 'campos declarados pela conversa renderizados');
      assert.equal(inpCod.getAttribute('type'), 'text');
      assert.equal(inpSen.getAttribute('type'), 'password');

      inpCod.value = '12345678';
      inpSen.value = 'MinhaSenhaForte4321';
      art.querySelector('[data-acao="duvida-chave-guardar"]').dispatch('click');
      await new Promise((r) => setTimeout(r, 20));

      assert.equal(chamadas.length, 1);
      assert.deepEqual(chamadas[0].corpo.campos, {
        codigo_consultora: '12345678',
        senha: 'MinhaSenhaForte4321',
      });
      assert.equal(chamadas[0].corpo.tipo, 'senha');
      assert.deepEqual(chamadas[0].corpo.alvos, ['https://login.natura.net']);
    } finally {
      limparEstado();
      limparCacheDuvidaChaves();
      des();
    }
  });
});
