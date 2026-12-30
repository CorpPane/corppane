// Suíte unitária e de contrato HTTP: Tela /ideias, Drawer estilo Muse e Brainstorming.
// Rodar: node --test portal-testes/ideias.test.mjs

import { test, describe, before, after, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

import { instalarDomFalso } from './dom-falso.mjs';
import { criarServidor } from './servidor-simulado/servidor.mjs';

const RAIZ = new URL('../crates/servico/web/ativos/', import.meta.url);
const js = (rel) => new URL(`js/${rel}`, RAIZ);
const assentar = async (n = 8) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 0)); };
const clicar = (el) => {
  assert.ok(el, 'elemento clicável não encontrado');
  el.dispatch('click', { currentTarget: el, preventDefault() {}, stopPropagation() {} });
};

const ICONES_15 = [
  'alvo', 'caixa-entrada', 'calendario', 'cifrao', 'doc', 'equipe', 'escudo',
  'grafico', 'lua', 'lupa', 'mala', 'microfone', 'raio', 'relogio', 'sacola',
];

function fetchFalso(mapa) {
  const pedidos = [];
  const f = async (url, opc = {}) => {
    const u = new URL(String(url), 'http://x');
    const metodo = (opc.method || 'GET').toUpperCase();
    let corpo = null;
    try { corpo = opc.body ? JSON.parse(opc.body) : null; } catch { corpo = opc.body; }
    pedidos.push({ metodo, caminho: u.pathname, busca: u.searchParams, corpo, cab: opc.headers || {} });
    const k = `${metodo} ${u.pathname}`;
    let r = mapa[k];
    if (typeof r === 'function') r = r(u, corpo, opc.headers || {});
    if (r === undefined) {
      return new Response(JSON.stringify({ ok: false, erro: { codigo: 'rota.inexistente', mensagem: 'Rota não encontrada.' } }), {
        status: 404,
        headers: { 'content-type': 'application/json' },
      });
    }
    if (r && r.__status) {
      return new Response(JSON.stringify({ ok: false, erro: r.erro || { codigo: 'erro', mensagem: 'Erro.' } }), {
        status: r.__status,
        headers: { 'content-type': 'application/json' },
      });
    }
    return new Response(JSON.stringify({ ok: true, ...r }), {
      status: r && r.__okStatus ? r.__okStatus : 200,
      headers: { 'content-type': 'application/json' },
    });
  };
  f.pedidos = pedidos;
  return f;
}

const RESPOSTA_IDEIAS_BASE = {
  versao_catalogo: '2026.12.27',
  area: 'trabalho',
  categorias: [
    { id: 'briefing-gestao', esfera: 'empresa', nome: 'Briefing & Gestão', ordem: 1 },
    { id: 'vendas-clientes', esfera: 'empresa', nome: 'Vendas, Clientes & Comercial', ordem: 4 },
    { id: 'financas-pessoais', esfera: 'pessoal', nome: 'Finanças Pessoais', ordem: 8 },
  ],
  contadores: { para_voce: 1, empresa: 2, pessoal: 1, instaladas: 0 },
  ultima_rodada: null,
  itens: [
    {
      id: 'fab_plano',
      slug: 'plano-do-dia-caixa-e-agenda',
      esfera: 'empresa',
      origem: 'fabrica',
      categoria: 'briefing-gestao',
      tipo: 'rotina',
      icone: 'calendario',
      titulo: 'Transformo sua caixa de entrada e agenda em um plano claro para o dia.',
      descricao: 'Leitura matinal dos seus e-mails e tarefas com top 3 prioridades.',
      incluido: [
        { tipo: 'analise', titulo: 'Analisar', descricao: 'Lê e-mails e agenda das últimas 24h.' },
        { tipo: 'tarefa', titulo: 'Tarefa', descricao: 'Monta top 3 do dia sem enviar nada.' },
        { tipo: 'tarefa_recorrente', titulo: 'Tarefa recorrente', descricao: 'Roda dias úteis às 07:30.' },
      ],
      como_funciona: 'Entrega um briefing matinal pronto para você revisar.',
      corpo_prompt: 'Leia meus e-mails e monte o plano do dia.',
      variaveis: [],
      frequencia_sugerida: { rotulo: 'Dias úteis às 07:30', cron: '30 7 * * 1-5', intervalo_minutos: 1440 },
      requisitos: ['email', 'calendario'],
      requisitos_status: [{ chave: 'email', satisfeito: true }, { chave: 'calendario', satisfeito: false }],
      estado_efetivo: 'disponivel',
      instalada: false,
      vinculos: [],
      editavel: false,
      removivel: false,
      etag: 'e1',
    },
    {
      id: 'fab_dossie',
      slug: 'dossie-rapido-de-prospect',
      esfera: 'empresa',
      origem: 'fabrica',
      categoria: 'vendas-clientes',
      tipo: 'pedido',
      icone: 'lupa',
      titulo: 'Preparo um dossiê completo antes de falar com um cliente.',
      descricao: 'Pesquisa pública sobre a empresa e perguntas de abertura.',
      incluido: [{ tipo: 'pesquisa', titulo: 'Pesquisar', descricao: 'Busca notícias e perfil da empresa.' }],
      como_funciona: 'Gera uma ficha de 1 página pronta para a reunião.',
      corpo_prompt: 'Monte um dossiê completo sobre {{empresa_ou_lead}} antes da ligação.',
      variaveis: ['empresa_ou_lead'],
      frequencia_sugerida: null,
      requisitos: [],
      requisitos_status: [],
      estado_efetivo: 'disponivel',
      instalada: false,
      vinculos: [],
      editavel: false,
      removivel: false,
      etag: 'e2',
    },
    {
      id: 'fab_fatura',
      slug: 'raio-x-fatura-cartao-pessoal',
      esfera: 'pessoal',
      origem: 'fabrica',
      categoria: 'financas-pessoais',
      tipo: 'pedido',
      icone: 'cifrao',
      titulo: 'Analiso sua fatura e aponto onde o dinheiro está vazando.',
      descricao: 'Agrupa cobranças repetidas e aumentos silenciosos.',
      incluido: [],
      como_funciona: '',
      corpo_prompt: 'Analise minha fatura {{arquivo_fatura}} e liste cobranças recorrentes.',
      variaveis: ['arquivo_fatura'],
      frequencia_sugerida: null,
      requisitos: [],
      requisitos_status: [],
      estado_efetivo: 'disponivel',
      instalada: false,
      vinculos: [],
      editavel: false,
      removivel: false,
      etag: 'e3',
    },
    {
      id: 'brn_m73',
      slug: 'sugestao-com-oculto',
      esfera: 'empresa',
      origem: 'brainstorming',
      categoria: 'briefing-gestao',
      tipo: 'pedido',
      icone: 'raio',
      titulo: 'Posso revisar custos\u202E ocultos toda segunda.',
      descricao: 'Detecta picos de consumo na área ativa.',
      incluido: [{ tipo: 'monitoramento', titulo: 'Monitorar', descricao: 'Checa gasto diário\u200B sem alterar limites.' }],
      como_funciona: 'Resume desvios para sua avaliação.',
      corpo_prompt: 'Compare o consumo dos últimos 7 dias.',
      variaveis: [],
      frequencia_sugerida: null,
      requisitos: [],
      requisitos_status: [],
      motivo_personalizacao: 'Baseado nas rotinas\u202E ativas desta área.',
      estado_efetivo: 'disponivel',
      instalada: false,
      vinculos: [],
      editavel: true,
      removivel: true,
      etag: 'e4',
    },
  ],
};

let E;
let Ideias;
let desinstalar;
let fetchOrig;

before(async () => {
  desinstalar = instalarDomFalso();
  fetchOrig = globalThis.fetch;
  E = await import(js('estado.js'));
  Ideias = await import(js('lazy/ideias.js'));
});

after(() => {
  globalThis.fetch = fetchOrig;
  desinstalar();
});

function logar(escopo = 'completo', papel = 'administrador', areaPapel = 'dono') {
  E.limparEstado();
  E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel, tipo_ator: 'pessoa', escopo_acesso: escopo, capacidades: {} };
  E.estado.areaAtiva = 'trabalho';
  E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', papel: areaPapel, somente_leitura: areaPapel === 'somente_leitura', arquivada: false }];
  for (const d of document.querySelectorAll('dialog')) d.remove();
}

describe('Ideias · ícones, categorias e utilitários puros', () => {
  test('os 15 ícones oficiais + centelha + check montam SVG local sem style inline', () => {
    for (const k of [...ICONES_15, 'centelha', 'check']) {
      assert.ok(Object.hasOwn(Ideias.ICONES_IDEIA, k), `ícone ausente: ${k}`);
      const svg = Ideias.criarIconeIdeia(k);
      assert.equal(svg.tagName, 'SVG');
      assert.equal(svg.getAttribute('aria-hidden'), 'true');
      assert.equal(svg.getAttribute('style'), null);
      assert.ok(svg.childNodes.length >= 1, `ícone vazio: ${k}`);
    }
    const fallback = Ideias.criarIconeIdeia('desconhecido_xyz');
    assert.equal(fallback.tagName, 'SVG');
  });

  test('as 10 categorias congeladas e os 5 tons semânticos estão mapeados', () => {
    assert.equal(Ideias.CATEGORIAS_PADRAO.length, 10);
    const tons = new Set(Ideias.CATEGORIAS_PADRAO.map((c) => Ideias.tomDaCategoria(c.id)));
    for (const t of ['marca', 'ok', 'vez', 'neutro']) assert.ok(tons.has(t), `tom ausente: ${t}`);
  });

  test('extrairVariaveis, substituirVariaveis e sintetizarIncluido funcionam com e sem blocos', () => {
    assert.deepEqual(
      Ideias.extrairVariaveis('Analise {{cliente}} e {{periodo}} sobre {{cliente}}.', ['extra']),
      ['extra', 'cliente', 'periodo'],
    );
    assert.equal(
      Ideias.substituirVariaveis('Olá {{nome}} em {{cidade}}.', { nome: 'Leo', cidade: '' }),
      'Olá Leo em {{cidade}}.',
    );
    const sint = Ideias.sintetizarIncluido({ tipo: 'rotina', incluido: [], frequencia_sugerida: { rotulo: 'Todo dia às 08:00' } });
    assert.equal(sint.length, 1);
    assert.equal(sint[0].tipo, 'tarefa_recorrente');
  });
});

describe('Ideias · VistaIdeias, Drawer Muse, M-73, A4/S-24 e isolamento', () => {
  beforeEach(() => logar());

  test('renderiza 3 abas, agrupa por categoria, filtra por busca/tipo e revela M-73', async () => {
    globalThis.fetch = fetchFalso({ 'GET /api/v1/ideias': RESPOSTA_IDEIAS_BASE });
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new Ideias.VistaIdeias(raiz);
    v.definirSubvista('empresa');
    await assentar();

    assert.equal(raiz.querySelectorAll('li.id-linha').length, 2, '2 ideias em Empresa');
    assert.equal(raiz.querySelectorAll('section.id-grupo').length, 2, '2 categorias em Empresa');

    // Filtro por tipo: Pedidos
    clicar(raiz.querySelector('button[data-filtro-tipo="pedidos"]'));
    assert.equal(raiz.querySelectorAll('li.id-linha').length, 1);
    assert.equal(raiz.querySelector('li.id-linha').getAttribute('data-ideia-id'), 'fab_dossie');

    // Troca para Para você: revela M-73 (U+202E) no título e no motivo_personalizacao
    clicar(raiz.querySelector('button[data-filtro-tipo="todos"]'));
    clicar(raiz.querySelector('button[data-subvista="para-voce"]'));
    assert.equal(raiz.querySelectorAll('li.id-linha').length, 1);
    const textoParaVoce = raiz.textContent;
    assert.match(textoParaVoce, /Sugerida porque:/);
    assert.match(textoParaVoce, /U\+202E/, 'caractere oculto revelado na lista');

    // Abre o Drawer da ideia com M-73
    clicar(raiz.querySelector('button[data-abrir-detalhe="brn_m73"]'));
    const dlg = document.querySelector('dialog.id-detalhe');
    assert.ok(dlg, 'Drawer aberto');
    assert.ok(dlg.querySelector('[data-m73]'), 'faixa M-73 visível no Drawer');
    assert.match(dlg.textContent, /O que está incluído/);
    assert.match(dlg.textContent, /Como funciona/);
    assert.match(dlg.textContent, /U\+200B/, 'oculto no bloco incluído revelado');
    dlg.close();
    raiz.remove();
  });

  test('A4: Usar agora com {{variaveis}} insere no rascunho da Caixa e NUNCA faz POST /api/v1/sessoes', async () => {
    const f = fetchFalso({ 'GET /api/v1/ideias': RESPOSTA_IDEIAS_BASE });
    globalThis.fetch = f;
    let recebidoNaCaixa = null;
    const desligar = E.ouvir('navegar', (ev) => { if (ev && ev.vista === 'caixa') recebidoNaCaixa = ev; });

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new Ideias.VistaIdeias(raiz);
    v.definirSubvista('empresa');
    await assentar();

    // Abre Drawer de pedido com variável e clica Usar agora
    clicar(raiz.querySelector('button[data-abrir-detalhe="fab_dossie"]'));
    const dlgDet = document.querySelector('dialog.id-detalhe');
    clicar(dlgDet.querySelector('button[data-acao="detalhe-usar"]'));

    const dlgVars = [...document.querySelectorAll('dialog')].find((d) => d.open);
    assert.ok(dlgVars, 'mini-formulário de variáveis aberto');
    const inp = dlgVars.querySelector('input[name="empresa_ou_lead"]');
    inp.value = 'Acme Corp';
    inp.dispatch('input');
    clicar(dlgVars.querySelector('button[data-acao="inserir-rascunho"]'));

    assert.ok(recebidoNaCaixa, 'evento navegar para Caixa emitido');
    assert.match(recebidoNaCaixa.pedido, /Acme Corp/);
    assert.equal(f.pedidos.filter((p) => p.caminho === '/api/v1/sessoes').length, 0, 'nunca auto-envia');
    desligar();
    raiz.remove();
  });

  test('Ideia selecionada com chat aberto ao lado sempre vai para a Caixa e preserva o chat (com e sem variáveis)', async () => {
    const promptLongo = `Analise detalhadamente este escopo: ${'x'.repeat(2400)}`;
    const respComLongo = {
      ...RESPOSTA_IDEIAS_BASE,
      itens: [
        ...RESPOSTA_IDEIAS_BASE.itens,
        {
          id: 'usr_sem_var',
          slug: 'pedido-sem-var',
          esfera: 'empresa',
          origem: 'customizada',
          categoria: 'briefing-gestao',
          tipo: 'pedido',
          icone: 'doc',
          titulo: 'Posso revisar o escopo completo.',
          descricao: 'Pedido sem variáveis e maior que 2000 caracteres.',
          incluido: [],
          como_funciona: '',
          corpo_prompt: promptLongo,
          variaveis: [],
          frequencia_sugerida: null,
          requisitos: [],
          requisitos_status: [],
          estado_efetivo: 'disponivel',
          instalada: false,
          vinculos: [],
          editavel: true,
          removivel: true,
          etag: 'e-longo',
        },
      ],
    };
    const f = fetchFalso({ 'GET /api/v1/ideias': respComLongo });
    globalThis.fetch = f;

    // Monta compositor da Caixa e chat aberto editável ao lado (#conversa)
    const secCaixa = document.createElement('section');
    secCaixa.id = 'vista-caixa';
    const taCaixa = document.createElement('textarea');
    taCaixa.className = 'compor-texto campo';
    taCaixa.id = 'compor-texto';
    secCaixa.append(taCaixa);

    const secConv = document.createElement('section');
    secConv.id = 'conversa';
    const taConv = document.createElement('textarea');
    taConv.className = 'comp-texto';
    taConv.value = 'rascunho existente no chat ao lado';
    secConv.append(taConv);
    document.body.append(secCaixa, secConv);
    E.estado.sessaoAberta = 'sess-ao-lado';

    const navs = [];
    const sessoesAbertas = [];
    const d1 = E.ouvir('navegar', (ev) => navs.push(ev));
    const d2 = E.ouvir('abrir-sessao', (ev) => sessoesAbertas.push(ev));

    const raiz = document.createElement('section');
    document.body.append(raiz);
    try {
      const v = new Ideias.VistaIdeias(raiz);
      v.definirSubvista('empresa');
      await assentar();

      // 1) Ideia sem variáveis (e > 2000 chars): vai direto pra Caixa sem truncar e sem mexer no chat ao lado
      const linSemVar = raiz.querySelector('li[data-ideia-id="usr_sem_var"]');
      clicar(linSemVar.querySelector('button[data-acao="ideia-rapida"]'));
      assert.equal(navs.at(-1)?.vista, 'caixa', 'ideia sem variável navega para a Caixa');
      assert.equal(taCaixa.value, promptLongo, 'prompt longo entra inteiro no rascunho da Caixa');
      assert.equal(taConv.value, 'rascunho existente no chat ao lado', 'chat aberto ao lado permanece intacto');
      assert.equal(sessoesAbertas.length, 0, 'não redireciona para abrir-sessao');

      // 2) Ideia com {{variaveis}}: não exibe seletor de conversa e envia para a Caixa
      clicar(raiz.querySelector('button[data-abrir-detalhe="fab_dossie"]'));
      const dlgDet = document.querySelector('dialog.id-detalhe');
      clicar(dlgDet.querySelector('button[data-acao="detalhe-usar"]'));
      const dlgVars = [...document.querySelectorAll('dialog')].find((d) => d.open);
      assert.ok(dlgVars, 'modal de variáveis aberto');
      assert.equal(dlgVars.querySelector('select[aria-label="Onde inserir o rascunho"]'), null, 'sem seletor que desvie para conversa aberta');
      const inp = dlgVars.querySelector('input[name="empresa_ou_lead"]');
      inp.value = 'Beta LTDA';
      inp.dispatch('input');
      clicar(dlgVars.querySelector('button[data-acao="inserir-rascunho"]'));

      assert.equal(navs.at(-1)?.vista, 'caixa', 'ideia com variável navega para a Caixa');
      assert.match(taCaixa.value, /Beta LTDA/, 'ideia com variável preenche compositor da Caixa');
      assert.equal(taConv.value, 'rascunho existente no chat ao lado', 'chat aberto ao lado segue intacto');
      assert.equal(sessoesAbertas.length, 0, 'nenhum abrir-sessao emitido');
      assert.equal(f.pedidos.filter((p) => p.caminho === '/api/v1/sessoes').length, 0, 'trava A4 mantida');
    } finally {
      d1();
      d2();
      E.estado.sessaoAberta = null;
      raiz.remove();
      secCaixa.remove();
      secConv.remove();
    }
  });

  test('S-24: Instalar rotina exige confirmação humana e muda para Instalado', async () => {
    const rotinasCriadas = [];
    const f = fetchFalso({
      'GET /api/v1/ideias': RESPOSTA_IDEIAS_BASE,
      'POST /api/orq/rotinas-so': (_u, corpo) => {
        rotinasCriadas.push(corpo);
        return { __okStatus: 201, id: 77, rotina: { id: 77, ...corpo } };
      },
      'POST /api/v1/ideias/fab_plano/instalar': (_u, corpo) => ({
        item: {
          ...RESPOSTA_IDEIAS_BASE.itens[0],
          estado_efetivo: 'instalada',
          instalada: true,
          vinculos: [{ tipo: corpo.destino_tipo, id: corpo.destino_id, ativo: true }],
        },
      }),
    });
    globalThis.fetch = f;

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new Ideias.VistaIdeias(raiz);
    v.definirSubvista('empresa');
    await assentar();

    clicar(raiz.querySelector('button[data-abrir-detalhe="fab_plano"]'));
    const dlgDet = document.querySelector('dialog.id-detalhe');
    assert.match(dlgDet.textContent, /S-24/);
    clicar(dlgDet.querySelector('button[data-acao="detalhe-instalar"]'));

    // Antes de confirmar: zero POSTs
    assert.equal(rotinasCriadas.length, 0, 'nenhuma rotina criada antes do ok humano');
    const dlgConf = [...document.querySelectorAll('dialog')].find((d) => d.open);
    assert.ok(dlgConf.querySelector('[data-fronteira="S-24"]'), 'nota S-24 no diálogo de confirmação');
    clicar(dlgConf.querySelector('button[data-acao="confirmar-instalar-agenda"]'));
    await assentar();

    assert.equal(rotinasCriadas.length, 1);
    assert.equal(rotinasCriadas[0].cron, '30 7 * * 1-5');
    const linha = raiz.querySelector('li[data-ideia-id="fab_plano"]');
    assert.equal(linha.getAttribute('data-instalada'), '1');
    assert.match(linha.textContent, /Instalado/);

    // Reabre o Drawer: botão principal vira ✓ Instalado
    clicar(raiz.querySelector('button[data-abrir-detalhe="fab_plano"]'));
    const dlgInst = document.querySelector('dialog.id-detalhe');
    assert.ok(dlgInst.querySelector('button[data-acao="detalhe-instalada"]'));
    assert.match(dlgInst.querySelector('button[data-acao="detalhe-instalada"]').textContent, /Instalado/);
    dlgInst.close();
    raiz.remove();
  });

  test('so_apps não busca /api/v1/ideias e W-95 (estado-limpo) zera a vista', async () => {
    logar('so_apps');
    const f = fetchFalso({ 'GET /api/v1/ideias': RESPOSTA_IDEIAS_BASE });
    globalThis.fetch = f;
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new Ideias.VistaIdeias(raiz);
    v.render();
    await assentar();
    assert.equal(f.pedidos.length, 0, 'so_apps nunca consulta /api/v1/ideias');

    // Conta completa carrega e limpa no estado-limpo
    logar('completo');
    v.render();
    await assentar();
    assert.ok(v.itens.length > 0);
    E.limparEstado();
    assert.equal(v.itens.length, 0, 'W-95 limpa os dados ao sair');
    raiz.remove();
  });

  test('Paleta / do compositor busca /api/v1/prompts?incluir_ideias=1&area=... e invalida na troca de área (M2)', async () => {
    const areasPedidas = [];
    const f = fetchFalso({
      'GET /api/v1/habilidades': { habilidades: [] },
      'GET /api/v1/prompts': (u) => {
        assert.equal(u.searchParams.get('incluir_ideias'), '1');
        areasPedidas.push(u.searchParams.get('area'));
        return {
          prompts: [{
            id: 'fab_dossie',
            nome: 'dossie-rapido',
            slug_paleta: 'dossie-rapido',
            titulo: 'Dossiê rápido',
            corpo_prompt: 'Monte dossiê sobre {{empresa}}.',
          }],
        };
      },
    });
    globalThis.fetch = f;
    const { Paleta } = await import(js('lazy/n3a-compositor.js'));
    const ta = document.createElement('textarea');
    ta.value = '/dos';
    ta.selectionStart = 4;
    ta.selectionEnd = 4;
    const menu = document.createElement('ul');
    const pal = new Paleta(ta, menu, { comandos: () => [], prefixoId: 't-pal' });
    await pal.atualizar();
    assert.equal(menu.hidden, false);
    assert.match(menu.textContent, /Dossiê rápido/);
    assert.deepEqual(areasPedidas, ['trabalho'], 'envia area ativa na paleta /');

    // Troca de área invalida cache e consulta a nova área
    E.estado.areaAtiva = 'pessoal2';
    E.emitir('area-trocada', { area: 'pessoal2' });
    await pal.atualizar();
    assert.deepEqual(areasPedidas, ['trabalho', 'pessoal2']);
    assert.equal(f.pedidos.filter((p) => p.caminho === '/api/v1/sessoes').length, 0);
  });

  test('R1 (A3, A4, M4, M7, B1, B2, B3): pessoal sem area, incluir_dispensadas=1, edição trava esfera, fallback i64, vars minúsculas e foco 400', async () => {
    // B2: extrairVariaveis só aceita [a-z_][a-z0-9_]* e normalizarVariaveisPrompt converte maiúsculas
    assert.deepEqual(
      Ideias.extrairVariaveis('Olá {{NomeCliente}} e {{canal_ok}}.', ['InvalidaVar', 'valida_1']),
      ['valida_1', 'canal_ok'],
    );
    assert.equal(
      Ideias.normalizarVariaveisPrompt('Resumo de {{NomeCliente}} no {{Canal_Venda}}.'),
      'Resumo de {{nomecliente}} no {{canal_venda}}.',
    );

    // A4: carregar() envia incluir_dispensadas=1 e mantém botão "Ver dispensadas"
    const respComDisp = {
      ...RESPOSTA_IDEIAS_BASE,
      itens: [
        ...RESPOSTA_IDEIAS_BASE.itens,
        {
          id: 'usr_pessoal_1',
          slug: 'minha-ideia-pessoal',
          esfera: 'pessoal',
          origem: 'customizada',
          categoria: 'financas-pessoais',
          tipo: 'agendamento',
          icone: 'cifrao',
          titulo: 'Posso revisar gastos pessoais toda sexta.',
          descricao: 'Lista assinaturas e gastos da semana.',
          incluido: [],
          como_funciona: 'Entrega resumo semanal.',
          corpo_prompt: 'Revise meus gastos em {{mes_ref}}.',
          variaveis: ['mes_ref'],
          frequencia_sugerida: { rotulo: 'Sextas às 18:00', cron: '0 18 * * 5', intervalo_minutos: 10080 },
          requisitos: [],
          requisitos_status: [],
          estado_efetivo: 'dispensada',
          instalada: false,
          vinculos: [],
          editavel: true,
          removivel: true,
          etag: 'ep1',
        },
      ],
    };

    // M4 + C-B3: área ativa somente_leitura com outra área editável ('clientes') mantém Pessoal operacional
    logar('completo', 'usuario', 'somente_leitura');
    E.estado.areas.push({ id: 'clientes', nome: 'Clientes', papel: 'operador', somente_leitura: false, arquivada: false });
    const postsIdeias = [];
    const patchesIdeias = [];
    const postsBrain = [];
    const postsAgFallback = [];
    const postsRestaurar = [];
    let queryCarregar = null;

    const f = fetchFalso({
      'GET /api/v1/ideias': (u) => {
        queryCarregar = u.searchParams;
        return respComDisp;
      },
      'POST /api/v1/ideias': (_u, corpo) => {
        postsIdeias.push(corpo);
        return { __okStatus: 201, ideia: { ...corpo, id: 'usr_nova_pessoal', origem: 'customizada', estado_efetivo: 'disponivel', instalada: false, editavel: true, removivel: true, etag: 'np1' } };
      },
      'PATCH /api/v1/ideias/usr_pessoal_1': (_u, corpo) => {
        patchesIdeias.push(corpo);
        return { item: { ...respComDisp.itens[4], ...corpo, etag: 'ep2' } };
      },
      'POST /api/v1/ideias/usr_pessoal_1/restaurar': (_u, corpo) => {
        postsRestaurar.push(corpo);
        return { item: { ...respComDisp.itens[4], estado_efetivo: 'disponivel' } };
      },
      'POST /api/v1/ideias/brainstorming': (_u, corpo) => {
        postsBrain.push(corpo);
        return { __okStatus: 201, rodada: { id: 'rod_p1', estado: 'em_andamento', sessao_id: 's-p1' }, sessao_id: 's-p1' };
      },
      // B1: /api/orq/agendados indisponível (404) aciona fallback /api/v1/agenda/agendados
      'POST /api/v1/agenda/agendados': (_u, corpo) => {
        postsAgFallback.push(corpo);
        return { __okStatus: 201, id: 909 };
      },
      'POST /api/v1/ideias/usr_pessoal_1/instalar': (_u, corpo) => ({
        item: { ...respComDisp.itens[4], estado_efetivo: 'instalada', instalada: true, vinculos: [{ tipo: corpo.destino_tipo, id: corpo.destino_id, ativo: true }] },
      }),
    });
    globalThis.fetch = f;

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new Ideias.VistaIdeias(raiz);
    v.definirSubvista('pessoal');
    await assentar();

    assert.equal(queryCarregar.get('incluir_dispensadas'), '1', 'A4: GET /api/v1/ideias inclui dispensadas');
    assert.equal(v.btNova.hidden, false, 'M4: Nova ideia visível na aba Pessoal com área somente leitura');
    assert.equal(v.btBrainCab.hidden, false, 'M4: Fazer brainstorming visível na aba Pessoal com área somente leitura');
    const btVerDisp = raiz.querySelector('button[data-acao="alternar-dispensadas"]');
    assert.ok(btVerDisp, 'A4: botão Ver dispensadas aparece');
    clicar(btVerDisp);
    assert.ok(raiz.querySelector('li[data-ideia-id="usr_pessoal_1"]'), 'A4: ideia dispensada visível ao clicar em Ver dispensadas');

    // M4: restaurar ideia pessoal omite area
    const itemPessoal = v.itens.find((x) => x.id === 'usr_pessoal_1');
    await v.restaurarIdeia(itemPessoal);
    assert.equal(postsRestaurar.length, 1);
    assert.equal('area' in postsRestaurar[0], false, 'M4: restaurar pessoal não envia area');

    // A3 + B2: criar ideia pessoal omite area e normaliza {{NomeProjeto}} -> {{nomeprojeto}}
    v.abrirFormularioIdeia(null);
    const dlgCriar = [...document.querySelectorAll('dialog')].find((d) => d.open);
    const selEsfCriar = dlgCriar.querySelector('select[aria-label="Esfera"]');
    assert.equal(selEsfCriar.value, 'pessoal', 'M4: esfera inicial força pessoal quando área é somente leitura');
    dlgCriar.querySelector('input[aria-label="Título em primeira pessoa"]').value = 'Posso organizar minhas leituras da semana.';
    dlgCriar.querySelector('textarea[aria-label="Corpo do prompt"]').value = 'Organize livros de {{NomeProjeto}}.';
    clicar(dlgCriar.querySelector('button[data-acao="salvar-ideia"]'));
    await assentar();
    assert.equal(postsIdeias.length, 1);
    assert.equal(postsIdeias[0].esfera, 'pessoal');
    assert.equal('area' in postsIdeias[0], false, 'A3: POST ideia pessoal omite area');
    assert.equal(postsIdeias[0].corpo_prompt, 'Organize livros de {{nomeprojeto}}.', 'B2: normaliza placeholder para minúsculas');
    assert.deepEqual(postsIdeias[0].variaveis, ['nomeprojeto'], 'B2: variaveis sempre em minúsculas');

    // M7: editar ideia trava selEsfera e omite esfera e area no PATCH
    v.abrirFormularioIdeia(itemPessoal);
    const dlgEdit = [...document.querySelectorAll('dialog')].find((d) => d.open);
    const selEsfEdit = dlgEdit.querySelector('select[aria-label="Esfera"]');
    assert.equal(selEsfEdit.hasAttribute('disabled') || selEsfEdit.disabled === true, true, 'M7: esfera travada na edição');
    clicar(dlgEdit.querySelector('button[data-acao="salvar-ideia"]'));
    await assentar();
    assert.equal(patchesIdeias.length, 1);
    assert.equal('esfera' in patchesIdeias[0], false, 'M7: PATCH omite esfera');
    assert.equal('area' in patchesIdeias[0], false, 'M7: PATCH omite area');

    // B3 + M4 + C-B3: brainstorming pessoal com área ativa somente leitura envia área editável ('clientes') e maxlength 400
    v.abrirDialogoBrainstorming();
    const dlgBrain = [...document.querySelectorAll('dialog')].find((d) => d.open);
    const taFoco = dlgBrain.querySelector('textarea[aria-label="Foco opcional do brainstorming"]');
    assert.equal(taFoco.getAttribute('maxlength'), '400', 'B3: maxlength do foco é 400');
    const btEmpEsc = dlgBrain.querySelector('button[data-escopo="empresa"]');
    assert.equal(btEmpEsc.hasAttribute('disabled') || btEmpEsc.disabled === true, true, 'M4: escopo empresa desabilitado em área somente leitura');
    taFoco.value = 'Organizar rotina pessoal';
    clicar(dlgBrain.querySelector('button[data-acao="brainstorming-iniciar"]'));
    await assentar();
    assert.equal(postsBrain.length, 1);
    assert.equal(postsBrain[0].esfera, 'pessoal');
    assert.equal(postsBrain[0].area, 'clientes', 'C-B3: brainstorming pessoal usa área editável quando ativa é somente leitura');

    // B1 + C-B3: fallback /api/v1/agenda/agendados envia quando (i64 ms), repetir (int) e área editável fallback
    v.abrirConfirmacaoAgenda(itemPessoal);
    const dlgAg = [...document.querySelectorAll('dialog')].find((d) => d.open);
    clicar(dlgAg.querySelector('button[data-acao="confirmar-instalar-agenda"]'));
    await assentar();
    assert.equal(postsAgFallback.length, 1, 'B1: fallback acionado');
    assert.equal(Number.isInteger(postsAgFallback[0].quando), true, 'B1: quando é inteiro i64 (ms), não ISO string');
    assert.equal(Number.isInteger(postsAgFallback[0].repetir), true, 'B1: repetir inteiro enviado no fallback');
    assert.equal(postsAgFallback[0].area, 'clientes', 'C-B3: agendamento pessoal usa área editável quando ativa é somente leitura');
    raiz.remove();
  });

  test('Achado #3: slugRotinaUnico, reconfigurar horário via PATCH (admin), fallback POST não-admin e retry 1x em 409', async () => {
    const RE_SLUG_VALIDO = /^[a-z0-9][a-z0-9_-]{1,79}$/;
    const s1 = Ideias.slugRotinaUnico({ slug: 'plano-do-dia-caixa-e-agenda' }, 'a1b2c3');
    const s2 = Ideias.slugRotinaUnico({ titulo: 'Posso revisar tudo com acentuação e título muito longo '.repeat(4) }, 'z9y8x7');
    assert.match(s1, RE_SLUG_VALIDO, `slug válido: ${s1}`);
    assert.match(s2, RE_SLUG_VALIDO, `slug truncado válido: ${s2}`);
    assert.ok(s2.length <= 80);

    // 1) Admin: Instalar -> Configurar outro horário (PATCH in-place, 0 novos POSTs, 0 409)
    logar('completo', 'administrador', 'dono');
    const slugsUsados = new Set();
    const postsRot = [];
    const patchesRot = [];
    const vincs = [];
    let seqRot = 500;
    let estadoItem = { ...RESPOSTA_IDEIAS_BASE.itens[0], instalada: false, estado_efetivo: 'disponivel', vinculos: [] };

    const fAdmin = fetchFalso({
      'GET /api/v1/ideias': () => ({ ...RESPOSTA_IDEIAS_BASE, itens: [estadoItem] }),
      'POST /api/orq/rotinas-so': (_u, corpo) => {
        postsRot.push(corpo);
        assert.match(corpo.slug, RE_SLUG_VALIDO, 'POST envia slug válido');
        if (slugsUsados.has(corpo.slug)) {
          return { __status: 409, erro: { codigo: 'recurso.conflito', mensagem: `Já existe uma rotina com o slug "${corpo.slug}".` } };
        }
        slugsUsados.add(corpo.slug);
        const id = ++seqRot;
        return { __okStatus: 201, id, slug: corpo.slug, rotina: { id, ...corpo } };
      },
      'PATCH /api/orq/rotinas-so/501': (_u, corpo) => {
        patchesRot.push(corpo);
        return { ok: true, soltou_conversa: false, pendencias: [] };
      },
      'POST /api/v1/ideias/fab_plano/instalar': (_u, corpo) => {
        estadoItem = {
          ...estadoItem,
          instalada: true,
          estado_efetivo: 'instalada',
          vinculos: [{ tipo: corpo.destino_tipo, id: corpo.destino_id, ativo: true }],
        };
        return { item: estadoItem };
      },
      'POST /api/v1/ideias/fab_plano/vincular': (_u, corpo) => {
        vincs.push(corpo);
        estadoItem = {
          ...estadoItem,
          instalada: true,
          estado_efetivo: 'instalada',
          vinculos: [...estadoItem.vinculos, { tipo: corpo.destino_tipo, id: corpo.destino_id, ativo: true }],
        };
        return { item: estadoItem };
      },
    });
    globalThis.fetch = fAdmin;

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new Ideias.VistaIdeias(raiz);
    v.definirSubvista('empresa');
    await assentar();

    // 1a. Instalar pela primeira vez
    v.abrirConfirmacaoAgenda(v.itens[0]);
    let dlg = [...document.querySelectorAll('dialog')].find((d) => d.open);
    clicar(dlg.querySelector('button[data-acao="confirmar-instalar-agenda"]'));
    await assentar();
    assert.equal(postsRot.length, 1);
    assert.equal(patchesRot.length, 0);

    // 1b. Configurar outro horário (reconfigurar: true) -> PATCH /api/orq/rotinas-so/501
    v.abrirConfirmacaoAgenda(v.itens[0], { reconfigurar: true });
    dlg = [...document.querySelectorAll('dialog')].find((d) => d.open);
    dlg.querySelector('input[aria-label="Expressão cron (5 campos)"]').value = '15 8 * * 1-5';
    clicar(dlg.querySelector('button[data-acao="confirmar-instalar-agenda"]'));
    await assentar();
    assert.equal(patchesRot.length, 1, 'admin reconfigura rotina existente via PATCH');
    assert.equal(patchesRot[0].cron, '15 8 * * 1-5');
    assert.equal(postsRot.length, 1, 'PATCH não cria rotina duplicada');

    // 2) Não-admin: reconfigurar pula PATCH (evita 403) e cria via POST com slug único + /vincular
    E.estado.eu.papel = 'usuario';
    v.abrirConfirmacaoAgenda(v.itens[0], { reconfigurar: true });
    dlg = [...document.querySelectorAll('dialog')].find((d) => d.open);
    dlg.querySelector('input[aria-label="Expressão cron (5 campos)"]').value = '0 9 * * 1-5';
    clicar(dlg.querySelector('button[data-acao="confirmar-instalar-agenda"]'));
    await assentar();
    assert.equal(patchesRot.length, 1, 'não-admin não chama PATCH admin');
    assert.equal(postsRot.length, 2, 'não-admin cria nova rotina com slug único');
    assert.notEqual(postsRot[0].slug, postsRot[1].slug, 'slugs são distintos');
    assert.equal(vincs.length, 1, 'vincula nova rotina à ideia já instalada');

    // 3) Retry 1x automático em 409 (ex.: colisão após Desinstalar -> Instalar novamente)
    let forcar409UmaVez = true;
    const chaves409 = [];
    const slugs409 = [];
    estadoItem = { ...RESPOSTA_IDEIAS_BASE.itens[0], instalada: false, estado_efetivo: 'disponivel', vinculos: [] };
    globalThis.fetch = fetchFalso({
      'GET /api/v1/ideias': () => ({ ...RESPOSTA_IDEIAS_BASE, itens: [estadoItem] }),
      'POST /api/orq/rotinas-so': (_u, corpo, cab) => {
        slugs409.push(corpo.slug);
        chaves409.push(cab['Idempotency-Key']);
        if (forcar409UmaVez) {
          forcar409UmaVez = false;
          return { __status: 409, erro: { codigo: 'recurso.conflito', mensagem: `Já existe uma rotina com o slug "${corpo.slug}".` } };
        }
        return { __okStatus: 201, id: 777, slug: corpo.slug, rotina: { id: 777, ...corpo } };
      },
      'POST /api/v1/ideias/fab_plano/instalar': (_u, corpo) => {
        estadoItem = { ...estadoItem, instalada: true, estado_efetivo: 'instalada', vinculos: [{ tipo: corpo.destino_tipo, id: corpo.destino_id, ativo: true }] };
        return { item: estadoItem };
      },
    });
    v.abrirConfirmacaoAgenda(estadoItem);
    dlg = [...document.querySelectorAll('dialog')].find((d) => d.open);
    clicar(dlg.querySelector('button[data-acao="confirmar-instalar-agenda"]'));
    await assentar();
    assert.equal(slugs409.length, 2, 'tenta 1x novamente após 409');
    assert.notEqual(slugs409[0], slugs409[1], 'retry usa slug diferente');
    assert.notEqual(chaves409[0], chaves409[1], 'retry usa nova Idempotency-Key');
    assert.equal(estadoItem.instalada, true, 'ideia instalada após retry de 409');
    raiz.remove();
  });

  test('Achado #4 (C-B3): areaEditavelParaAcao() e bloqueio honesto sem nenhuma área editável mantendo CRUD/paleta pessoal', async () => {
    // 1) Helper areaEditavelParaAcao()
    logar('completo', 'usuario', 'somente_leitura');
    assert.equal(Ideias.areaEditavelParaAcao(), '', 'sem nenhuma área editável retorna vazio');

    E.estado.areas = [
      { id: 'clientes', nome: 'Clientes', somente_leitura: true, arquivada: false },
      { id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: false },
      { id: 'ops', nome: 'Ops', somente_leitura: false, arquivada: false },
    ];
    E.estado.areaAtiva = 'clientes';
    assert.equal(Ideias.areaEditavelParaAcao(), 'trabalho', 'prefere área padrão trabalho quando ativa é somente_leitura');

    E.estado.areas = [
      { id: 'trabalho', nome: 'Trabalho', somente_leitura: false, arquivada: true },
      { id: 'ops', nome: 'Ops', papel: 'operador', somente_leitura: false, arquivada: false },
    ];
    E.estado.areaAtiva = 'trabalho';
    assert.equal(Ideias.areaEditavelParaAcao(), 'ops', 'ignora área arquivada e escolhe outra editável');

    // 2) Nenhuma área editável: brainstorming e instalar rotina pessoal desabilitados com nota C-B3,
    // mas criar/editar/apagar/dispensar/salvar na paleta de pedido pessoal continuam 100% liberados!
    logar('completo', 'usuario', 'somente_leitura');
    const itemRotinaPessoal = {
      id: 'fab_assinaturas_pes',
      slug: 'assinaturas-pessoais',
      esfera: 'pessoal',
      origem: 'fabrica',
      categoria: 'financas-pessoais',
      tipo: 'rotina',
      icone: 'cifrao',
      titulo: 'Posso revisar assinaturas pessoais todo mês.',
      descricao: 'Lista cobranças recorrentes pessoais.',
      incluido: [{ tipo: 'tarefa_recorrente', titulo: 'Tarefa recorrente', descricao: 'Roda todo mês.' }],
      como_funciona: 'Entrega resumo mensal.',
      corpo_prompt: 'Liste minhas assinaturas pessoais.',
      variaveis: [],
      frequencia_sugerida: { rotulo: 'Todo mês dia 1 às 09:00', cron: '0 9 1 * *', intervalo_minutos: 43200 },
      requisitos: [],
      requisitos_status: [],
      estado_efetivo: 'disponivel',
      instalada: false,
      vinculos: [],
      editavel: false,
      removivel: false,
      etag: 'ep-rot-1',
    };
    const postsPaleta = [];
    const postsRotinaBloq = [];
    const postsBrainBloq = [];
    const fSemArea = fetchFalso({
      'GET /api/v1/ideias': { ...RESPOSTA_IDEIAS_BASE, itens: [...RESPOSTA_IDEIAS_BASE.itens, itemRotinaPessoal] },
      'POST /api/v1/ideias/fab_fatura/instalar': (_u, corpo) => {
        postsPaleta.push(corpo);
        return { item: { ...RESPOSTA_IDEIAS_BASE.itens[2], instalada: true, estado_efetivo: 'instalada' } };
      },
      'POST /api/orq/rotinas-so': (_u, corpo) => { postsRotinaBloq.push(corpo); return { __status: 403 }; },
      'POST /api/v1/ideias/brainstorming': (_u, corpo) => { postsBrainBloq.push(corpo); return { __status: 403 }; },
    });
    globalThis.fetch = fSemArea;

    const raiz = document.createElement('section');
    document.body.append(raiz);
    const v = new Ideias.VistaIdeias(raiz);
    v.definirSubvista('pessoal');
    await assentar();

    // Brainstorming desabilitado na aba Pessoal e em Para você com nota C-B3
    assert.equal(v.btNova.hidden, false, 'C-B3: Nova ideia pessoal segue liberada');
    assert.equal(v.btBrainCab.disabled, true, 'C-B3: botão de brainstorming no cabeçalho desabilitado sem área editável');

    v.definirSubvista('para-voce');
    v.itens = v.itens.filter((x) => x.origem !== 'brainstorming');
    v.renderConteudo();
    const btBrainBanner = raiz.querySelector('button[data-acao="brainstorming-principal"]');
    assert.ok(btBrainBanner && btBrainBanner.disabled === true, 'C-B3: botão do banner Para você desabilitado');
    assert.ok(raiz.querySelector('[data-fronteira="C-B3"]'), 'C-B3: nota explicativa visível no banner');

    // Abrir diálogo brainstorming direto também mantém botão desabilitado + nota C-B3 e não faz POST
    v.abrirDialogoBrainstorming();
    const dlgBrainCb3 = [...document.querySelectorAll('dialog')].find((d) => d.open);
    const btIniCb3 = dlgBrainCb3.querySelector('button[data-acao="brainstorming-iniciar"]');
    assert.equal(btIniCb3.disabled, true, 'C-B3: botão Iniciar brainstorming desabilitado no diálogo');
    assert.ok(dlgBrainCb3.querySelector('[data-fronteira="C-B3"]'), 'C-B3: nota visível no diálogo de brainstorming');
    clicar(btIniCb3);
    await assentar();
    assert.equal(postsBrainBloq.length, 0, 'C-B3: nenhum POST /brainstorming enviado sem área editável');
    dlgBrainCb3.close();

    // Rotina pessoal: Drawer desabilita Instalar + mostra nota C-B3; abrirConfirmacaoAgenda não abre nem faz POST
    v.definirSubvista('pessoal');
    v.abrirDetalhe(itemRotinaPessoal);
    const dlgDetRot = document.querySelector('dialog.id-detalhe');
    const btInstRot = dlgDetRot.querySelector('button[data-acao="detalhe-instalar"]');
    assert.equal(btInstRot.disabled, true, 'C-B3: Instalar rotina pessoal desabilitado sem área editável');
    assert.ok(dlgDetRot.querySelector('[data-fronteira="C-B3"]'), 'C-B3: nota explicativa no Drawer da rotina pessoal');
    dlgDetRot.close();
    v.abrirConfirmacaoAgenda(itemRotinaPessoal);
    assert.equal(postsRotinaBloq.length, 0, 'C-B3: nenhum POST /rotinas-so enviado sem área editável');

    // Pedido pessoal: Salvar na paleta / segue 100% liberado e omite area!
    const itemPedidoPessoal = v.itens.find((x) => x.id === 'fab_fatura');
    const itensMenuPed = v.itensMenuDaIdeia(itemPedidoPessoal).filter(Boolean).map((x) => x[3]);
    assert.ok(itensMenuPed.includes('instalar-paleta'), 'C-B3: Salvar na paleta / liberado em pedido pessoal');
    assert.equal(itensMenuPed.includes('agendar-pedido'), false, 'C-B3: Agendar pedido oculto sem área editável');
    await v.instalarPedidoNaPaleta(itemPedidoPessoal);
    assert.equal(postsPaleta.length, 1);
    assert.equal(postsPaleta[0].salvar_na_paleta, true);
    assert.equal('area' in postsPaleta[0], false, 'C-B3/M4: salvar na paleta pessoal omite area');
    raiz.remove();
  });
});

describe('Ideias · Contrato HTTP no servidor simulado', () => {
  let sim;
  let base;
  before(async () => {
    globalThis.fetch = fetchOrig;
    sim = criarServidor();
    base = await sim.escutar(0, '127.0.0.1');
  });
  after(async () => {
    if (sim) await sim.fechar();
  });

  const pedir = async (metodo, caminho, { token = sim.credenciais.token, corpo, acao = true } = {}) => {
    const headers = { Authorization: `Bearer ${token}` };
    if (acao && !['GET', 'HEAD'].includes(metodo)) headers['X-Nucleo-Acao'] = '1';
    if (corpo !== undefined) headers['Content-Type'] = 'application/json';
    const r = await fetch(`${base}${caminho}`, {
      method: metodo,
      headers,
      body: corpo !== undefined ? JSON.stringify(corpo) : undefined,
    });
    return { status: r.status, dados: await r.json() };
  };

  test('GET /api/v1/ideias lista catálogo de fábrica e recusa so_apps (403)', async () => {
    const r = await pedir('GET', '/api/v1/ideias?esfera=todas');
    assert.equal(r.status, 200);
    assert.equal(r.dados.ok, true);
    assert.equal(r.dados.categorias.length, 10);
    assert.ok(r.dados.itens.length >= 20);

    const rSoApps = await pedir('GET', '/api/v1/ideias', { token: sim.credenciaisCaio.token });
    assert.equal(rSoApps.status, 403);
  });

  test('CRUD customizada, imutabilidade de fábrica (403), conflito de etag (409) e instalar/desinstalar', async () => {
    // Fábrica é somente leitura
    const rFabPatch = await pedir('PATCH', '/api/v1/ideias/fab_plano-do-dia-caixa-e-agenda', { corpo: { titulo: 'Alterada', etag_base: 'fab-1-v1' } });
    assert.equal(rFabPatch.status, 403);
    const rFabDel = await pedir('DELETE', '/api/v1/ideias/fab_plano-do-dia-caixa-e-agenda');
    assert.equal(rFabDel.status, 403);

    // Criar customizada
    const rCriar = await pedir('POST', '/api/v1/ideias', {
      corpo: {
        esfera: 'empresa',
        categoria: 'briefing-gestao',
        tipo: 'pedido',
        icone: 'doc',
        titulo: 'Posso resumir os tickets urgentes do dia.',
        descricao: 'Resumo curto antes das 18h.',
        corpo_prompt: 'Resuma os tickets urgentes de {{canal}}.',
        variaveis: ['canal'],
      },
    });
    assert.equal(rCriar.status, 201);
    const criada = rCriar.dados.ideia;
    assert.equal(criada.origem, 'customizada');
    assert.equal(criada.editavel, true);

    // Conflito etag (409) e edição ok (200)
    const r409 = await pedir('PATCH', `/api/v1/ideias/${criada.id}`, { corpo: { titulo: 'Novo', etag_base: 'errado' } });
    assert.equal(r409.status, 409);
    const rEdit = await pedir('PATCH', `/api/v1/ideias/${criada.id}`, { corpo: { titulo: 'Posso resumir tickets críticos.', etag_base: criada.etag } });
    assert.equal(rEdit.status, 200);
    assert.equal(rEdit.dados.ideia.titulo, 'Posso resumir tickets críticos.');

    // Instalar, vincular e desinstalar (sem apagar agendado/rotina)
    const rInst = await pedir('POST', `/api/v1/ideias/${criada.id}/instalar`, { corpo: { salvar_na_paleta: true } });
    assert.equal(rInst.status, 200);
    assert.equal(rInst.dados.item.instalada, true);

    // M2: /api/v1/prompts?incluir_ideias=1 sem area omite ideias de empresa; com area inclui
    const rPromptsSemArea = await pedir('GET', '/api/v1/prompts?incluir_ideias=1');
    assert.equal(rPromptsSemArea.status, 200);
    assert.equal(rPromptsSemArea.dados.itens.length, 1);
    assert.equal(rPromptsSemArea.dados.prompts.some((p) => p.id === criada.id), false, 'sem area não inclui ideia de empresa');

    const rPromptsComArea = await pedir('GET', '/api/v1/prompts?incluir_ideias=1&area=trabalho');
    assert.equal(rPromptsComArea.status, 200);
    assert.equal(rPromptsComArea.dados.itens.length, 1);
    assert.ok(rPromptsComArea.dados.prompts.some((p) => p.id === criada.id), 'com area inclui ideia de empresa');

    // A4: dispensar omite por padrão e retorna com incluir_dispensadas=1
    const rDisp = await pedir('POST', `/api/v1/ideias/${criada.id}/dispensar`, { corpo: { area: 'trabalho' } });
    assert.equal(rDisp.status, 200);
    const rListaSemDisp = await pedir('GET', '/api/v1/ideias?esfera=todas&area=trabalho');
    assert.equal(rListaSemDisp.dados.itens.some((x) => x.id === criada.id), false, 'A4: default omite dispensadas');
    const rListaComDisp = await pedir('GET', '/api/v1/ideias?esfera=todas&area=trabalho&incluir_dispensadas=1');
    assert.equal(rListaComDisp.dados.itens.some((x) => x.id === criada.id), true, 'A4: incluir_dispensadas=1 devolve dispensadas');
    await pedir('POST', `/api/v1/ideias/${criada.id}/restaurar`, { corpo: { area: 'trabalho' } });

    // A3, M7, B2, B3: paridade de validações no simulador
    const rA3 = await pedir('POST', '/api/v1/ideias', {
      corpo: { esfera: 'pessoal', area: 'trabalho', categoria: 'financas-pessoais', tipo: 'pedido', titulo: 'Teste', corpo_prompt: 'Oi' },
    });
    assert.equal(rA3.status, 400);
    assert.equal(rA3.dados.erro.codigo, 'ideias.area_indevida');

    const rB2 = await pedir('POST', '/api/v1/ideias', {
      corpo: { esfera: 'pessoal', categoria: 'financas-pessoais', tipo: 'pedido', titulo: 'Teste', corpo_prompt: 'Oi {{Nome}}', variaveis: ['Nome'] },
    });
    assert.equal(rB2.status, 400);
    assert.equal(rB2.dados.erro.codigo, 'ideias.variavel_invalida');

    const rM7 = await pedir('PATCH', `/api/v1/ideias/${criada.id}`, {
      corpo: { etag_base: rEdit.dados.ideia.etag, categoria: 'financas-pessoais' },
    });
    assert.equal(rM7.status, 400);
    assert.equal(rM7.dados.erro.codigo, 'ideias.categoria_invalida');

    const rB3 = await pedir('POST', '/api/v1/ideias/brainstorming', {
      corpo: { esfera: 'pessoal', foco: 'x'.repeat(401) },
    });
    assert.equal(rB3.status, 400);
    assert.equal(rB3.dados.erro.codigo, 'ideias.foco_invalido');

    const rDes = await pedir('POST', `/api/v1/ideias/${criada.id}/desinstalar`, { corpo: {} });
    assert.equal(rDes.status, 200);
    assert.equal(rDes.dados.item.instalada, false);

    // Apagar customizada
    const rDel = await pedir('DELETE', `/api/v1/ideias/${criada.id}?etag_base=${encodeURIComponent(rEdit.dados.ideia.etag)}`);
    assert.equal(rDel.status, 200);
  });

  test('Brainstorming abre sessão real e /_sim/ideia-propor alimenta Para você', async () => {
    const rBrain = await pedir('POST', '/api/v1/ideias/brainstorming', {
      corpo: { esfera: 'empresa', area: 'trabalho', foco: 'reduzir custos de IA' },
    });
    assert.equal(rBrain.status, 201);
    assert.ok(rBrain.dados.sessao_id);
    assert.equal(rBrain.dados.rodada.estado, 'em_andamento');

    const rProp = await fetch(`${base}/_sim/ideia-propor`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        pessoa: 'ana',
        area: 'trabalho',
        esfera: 'empresa',
        rodada_id: rBrain.dados.rodada.id,
        itens: [{
          esfera: 'empresa',
          categoria: 'financeiro-custos',
          tipo: 'rotina',
          icone: 'cifrao',
          titulo: 'Posso alertar quando o gasto de IA passar da média semanal.',
          descricao: 'Compara o consumo dos últimos 7 dias.',
          como_funciona: 'Entrega um resumo toda segunda às 08:00.',
          corpo_prompt: 'Analise o consumo da última semana.',
          motivo_personalizacao: 'Você pediu foco em reduzir custos de IA.',
        }],
      }),
    });
    assert.equal(rProp.status, 200);

    const rLista = await pedir('GET', '/api/v1/ideias?esfera=todas');
    assert.equal(rLista.dados.contadores.para_voce, 1);
    assert.equal(rLista.dados.ultima_rodada.estado, 'concluida');
  });

  test('Achados #3 e #4 (Contrato HTTP simulado): unicidade de slug (409), PATCH rotina e C-B3 em área somente_leitura', async () => {
    // Achado #3: POST /api/orq/rotinas-so rejeita slug duplicado com 409 (paridade com rotinas_so.rs)
    const rRot1 = await pedir('POST', '/api/orq/rotinas-so', {
      corpo: { nome: 'Briefing matinal', slug: 'briefing-matinal-unico', cron: '30 7 * * 1-5', modo: 'agente', prompt: 'Bom dia' },
    });
    assert.equal(rRot1.status, 201);
    const rRotDup = await pedir('POST', '/api/orq/rotinas-so', {
      corpo: { nome: 'Briefing matinal', slug: 'briefing-matinal-unico', cron: '0 8 * * 1-5', modo: 'agente', prompt: 'Outro horário' },
    });
    assert.equal(rRotDup.status, 409, 'simulador valida unicidade de slug e devolve 409');
    assert.equal(rRotDup.dados.erro.codigo, 'recurso.conflito');

    // Slug derivado de nome duplicado sem slug explícito também devolve 409
    const rNom1 = await pedir('POST', '/api/orq/rotinas-so', {
      corpo: { nome: 'Checagem de Custos', cron: '0 9 * * 1-5', modo: 'agente', prompt: 'Checar' },
    });
    assert.equal(rNom1.status, 201);
    const rNomDup = await pedir('POST', '/api/orq/rotinas-so', {
      corpo: { nome: 'Checagem de Custos', cron: '0 10 * * 1-5', modo: 'agente', prompt: 'Checar' },
    });
    assert.equal(rNomDup.status, 409, 'slug derivado de nome duplicado devolve 409');

    // PATCH admin atualiza cron/prompt (200); não-admin (bia) recebe 403
    const rPatchOk = await pedir('PATCH', `/api/orq/rotinas-so/${rRot1.dados.id}`, {
      corpo: { cron: '15 8 * * 1-5', fuso: 'America/Sao_Paulo', prompt: 'Atualizado', ligada: true },
    });
    assert.equal(rPatchOk.status, 200);
    const credBia = await (await fetch(`${base}/_sim/credenciais`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ pessoa: 'bia' }),
    })).json();
    const rPatchBia = await pedir('PATCH', `/api/orq/rotinas-so/${rRot1.dados.id}`, {
      token: credBia.token,
      corpo: { cron: '20 8 * * 1-5' },
    });
    assert.equal(rPatchBia.status, 403, 'PATCH rotina exige admin');

    // Achado #4 (C-B3): área ativa trabalho = somente_leitura, clientes = editável
    try {
      await fetch(`${base}/_sim/area-estado`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ area: 'trabalho', somente_leitura: true }),
      });

      const rBrain403 = await pedir('POST', '/api/v1/ideias/brainstorming', { corpo: { esfera: 'pessoal' } });
      assert.equal(rBrain403.status, 403, 'C-B3: brainstorming pessoal sem área editável falha 403');
      const rBrainOk = await pedir('POST', '/api/v1/ideias/brainstorming', { corpo: { esfera: 'pessoal', area: 'clientes' } });
      assert.equal(rBrainOk.status, 201, 'C-B3: brainstorming pessoal com área editável clientes passa');
      assert.equal(rBrainOk.dados.rodada.area, null, 'rodada pessoal não vincula area_id da empresa');

      const rRot403 = await pedir('POST', '/api/orq/rotinas-so', {
        corpo: { nome: 'Rotina pessoal', slug: 'rotina-pessoal-ro-1', cron: '0 8 * * 1-5', modo: 'agente', prompt: 'Oi' },
      });
      assert.equal(rRot403.status, 403, 'C-B3: rotina na área ativa somente_leitura falha 403');
      const rRotCli = await pedir('POST', '/api/orq/rotinas-so', {
        corpo: { nome: 'Rotina pessoal', slug: 'rotina-pessoal-cli-1', cron: '0 8 * * 1-5', modo: 'agente', prompt: 'Oi', area_trabalho: 'clientes' },
      });
      assert.equal(rRotCli.status, 201, 'C-B3: rotina em área editável fallback clientes passa');

      // Com TODAS as áreas somente_leitura, criar/salvar na paleta pedido pessoal continua 201/200
      await fetch(`${base}/_sim/area-estado`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ area: 'clientes', somente_leitura: true }),
      });
      const rPedPes = await pedir('POST', '/api/v1/ideias', {
        corpo: { esfera: 'pessoal', categoria: 'financas-pessoais', tipo: 'pedido', titulo: 'Posso resumir meus gastos.', corpo_prompt: 'Resuma gastos.' },
      });
      assert.equal(rPedPes.status, 201, 'C-B3: criar pedido pessoal funciona sem nenhuma área editável');
      const rPalPes = await pedir('POST', `/api/v1/ideias/${rPedPes.dados.ideia.id}/instalar`, { corpo: { salvar_na_paleta: true } });
      assert.equal(rPalPes.status, 200, 'C-B3: salvar pedido pessoal na paleta funciona sem nenhuma área editável');
    } finally {
      await fetch(`${base}/_sim/area-estado`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ area: 'trabalho', somente_leitura: false }) });
      await fetch(`${base}/_sim/area-estado`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ area: 'clientes', somente_leitura: false }) });
    }
  });
});

test('Rotinas de Wiki & Conhecimento: catálogo fábrica, seletor de modelo/esforço/pausada e sub-aba Rotinas da Wiki', async () => {
  const { readFileSync } = await import('node:fs');
  const { resolve } = await import('node:path');
  const cat = JSON.parse(readFileSync(resolve('dados/catalogo-fabrica/ideias-prontas.json'), 'utf8'));
  assert.equal(cat.ideias.length, 53);
  const slugs = new Set(cat.ideias.map((x) => x.slug));
  for (const s of [
    'wiki-compactar-paginas-inchadas',
    'wiki-enxugar-log-e-indice',
    'wiki-mesclar-duplicatas',
    'wiki-cartoes-executivos',
    'wiki-detector-caducidade',
    'digest-conversas-para-wiki',
    'auditor-doc-vs-codigo',
    'faxina-drive-e-tarefas',
    'triagem-pos-falha-rotinas',
    'otimizador-continuo-seo-geo',
    'ronda-exposicao-portas',
    'revisao-borda-access-tls',
    'triagem-escudo-l7-bloqueios',
  ]) {
    assert.ok(slugs.has(s), `catálogo de fábrica deve conter ${s}`);
  }

  logar('completo', 'administrador', 'dono');

  // 1. Sub-aba Rotinas na Wiki (n3b-arquivos) filtra rotinas da Wiki e mostra Raio-X + botão de brainstorming
  const N3 = await import(js('lazy/n3b-arquivos.js'));
  assert.ok(N3.PARTES_WIKI.some(([id]) => id === 'rotinas'), 'PARTES_WIKI deve incluir rotinas');
  assert.equal(N3.ehIdeiaDeWiki({ slug: 'wiki-compactar-paginas-inchadas' }), true);
  assert.equal(N3.ehIdeiaDeWiki({ slug: 'digest-conversas-para-wiki' }), true);
  assert.equal(N3.ehIdeiaDeWiki({ slug: 'plano-do-dia-caixa-e-agenda', origem: 'fabrica' }), false);

  const vcFake = {
    wikiPaginas: [
      { id: 1, slug: 'log', titulo: 'Log', tamanho_bytes: 220000 },
      { id: 2, slug: 'index', titulo: 'Index', tamanho_bytes: 48700 },
      { id: 3, slug: 'curta', titulo: 'Curta', tamanho_bytes: 1200 },
    ],
    wikiExtra: { revisoes: [{ id: 9, estado: 'aberta' }] },
  };
  const elRotinas = N3.renderRotinasWiki(vcFake, [
    {
      id: 'fab_ideia_wiki-compactar-paginas-inchadas',
      slug: 'wiki-compactar-paginas-inchadas',
      titulo: 'Enxugo páginas inchadas da Wiki',
      descricao: 'Move texto longo para archive.',
      frequencia_sugerida: { rotulo: 'Todo domingo às 03:00' },
      instalada: false,
      estado_efetivo: 'disponivel',
    },
    {
      id: 'fab_ideia_plano-do-dia-caixa-e-agenda',
      slug: 'plano-do-dia-caixa-e-agenda',
      titulo: 'Plano do dia',
      descricao: 'Fora do filtro de Wiki.',
      instalada: false,
      estado_efetivo: 'disponivel',
    },
  ]);
  assert.ok(elRotinas.textContent.includes('3 páginas'), 'Raio-X conta páginas');
  assert.ok(elRotinas.textContent.includes('2 acima de 6 KB'), 'Raio-X conta páginas inchadas');
  assert.ok(elRotinas.querySelector('[data-acao="wiki-brainstorming"]'), 'botão Brainstorming pra Wiki');
  assert.equal(elRotinas.querySelectorAll('[data-wiki-rotina-slug]').length, 1, 'filtra só rotinas de Wiki/Conhecimento');

  // 2. Diálogo de instalação de rotina envia modelo, esforco e ligada: false quando desmarcado
  const postsRotina = [];
  globalThis.fetch = fetchFalso({
    'GET /api/v1/ideias': RESPOSTA_IDEIAS_BASE,
    'POST /api/orq/rotinas-so': (_u, corpo) => { postsRotina.push(corpo); return { id: 777 }; },
    'POST /api/v1/ideias/fab_plano/instalar': { item: { ...RESPOSTA_IDEIAS_BASE.itens[0], instalada: true, estado_efetivo: 'instalada' } },
  });
  const raiz = document.createElement('section');
  document.body.append(raiz);
  const v = new Ideias.VistaIdeias(raiz);
  v.definirSubvista('empresa');
  await assentar();
  v.abrirConfirmacaoAgenda(v.itens[0]);
  const dlg = [...document.querySelectorAll('dialog')].find((d) => d.open);
  assert.ok(dlg, 'diálogo de rotina abriu');
  const selMod = dlg.querySelector('[data-campo="modelo-rotina"]');
  const selEsf = dlg.querySelector('[data-campo="esforco-rotina"]');
  const chkLig = dlg.querySelector('[data-campo="ligada-rotina"]');
  assert.ok(selMod && selEsf && chkLig, 'campos modelo, esforco e ligada presentes');
  selMod.value = 'antigravity/gemini-4-neon';
  selEsf.value = 'high';
  chkLig.checked = false;
  chkLig.dispatch('change', { currentTarget: chkLig });
  clicar(dlg.querySelector('button[data-acao="confirmar-instalar-agenda"]'));
  await assentar();
  assert.equal(postsRotina.length, 1);
  assert.equal(postsRotina[0].modelo, 'antigravity/gemini-4-neon');
  assert.equal(postsRotina[0].esforco, 'high');
  assert.equal(postsRotina[0].ligada, false);
  raiz.remove();
});
