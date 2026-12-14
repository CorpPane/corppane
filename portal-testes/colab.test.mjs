// Suíte de unidade da Fatia 3 (Conexões > Colab, CONTRATO.md §8).
// Execução: node --test portal-testes/colab.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';

import { auditar, medirPacote, medirModulosLazy, arquivosIniciais, semComentariosJs, WEB, RAIZ } from './medir.mjs';
import { instalarDomFalso, elementos } from './dom-falso.mjs';
import { estado, emitir, limparEstado } from '../crates/servico/web/ativos/js/estado.js';
import { ErroApi } from '../crates/servico/web/ativos/js/api.js';
import { SUBVISTAS_CONEXOES, rotaSubvistaConexoes, VistaConexoes } from '../crates/servico/web/ativos/js/lazy/conexoes.js';
import {
  ACELERADORES,
  ACELERADORES_SEM_HIGH_MEM,
  EVENTOS_SSE_COLAB,
  urlAutorizacaoColabSegura,
  normalizarSlug,
  validarPerfilColab,
  formatarDuracao,
  formatarCUs,
  textoErroColab,
  criarApiColab,
  montarPainelColab,
} from '../crates/servico/web/ativos/js/lazy/colab-painel.js';

const { equal: eq, deepEqual: deq, ok } = assert;

const TETO_COLAB_JS_GZIP_B = 25 * 1024;
const esp = (ms = 15) => new Promise((r) => setTimeout(r, ms));

function criarMockColab() {
  const chamadas = [];
  const desafios = [];
  const agora = Date.now();
  const banco = {
    disponivel_no_servidor: true,
    cli_versao: '0.8.1',
    politica: { todas_gpus_liberadas: true, rodizio_automatico: true },
    contas: [
      {
        id: 'clb_01',
        perfil_slug: 'principal',
        apelido: 'Colab\u202EPrincipal',
        area_id: 'trabalho',
        identificacao_mascarada: 'leo\u200B•••@exemplo.com',
        estado: 'ativa',
        motivo_estado: '',
        usar_public_api: 0,
        teto_padrao_min: 30,
        timeout_ocioso_padrao_s: 120,
        max_sessoes_simultaneas: 2,
        cu_saldo: 94.5,
        cu_taxa_hora: 1.96,
        cu_medido_em: agora - 180000,
        etag: 'etag-c1-v1',
      },
      {
        id: 'clb_02',
        perfil_slug: 'video',
        apelido: 'Colab Vídeo',
        area_id: null,
        identificacao_mascarada: 'vid•••@exemplo.com',
        estado: 'login_vencido',
        motivo_estado: 'invalid_grant\u202E',
        usar_public_api: 1,
        teto_padrao_min: 60,
        timeout_ocioso_padrao_s: 300,
        max_sessoes_simultaneas: 1,
        cu_saldo: 12.0,
        cu_taxa_hora: 13.08,
        cu_medido_em: agora - 3600000,
        etag: 'etag-c2-v1',
      },
      {
        id: 'clb_03',
        perfil_slug: 'evals',
        apelido: 'Colab Evals',
        area_id: null,
        identificacao_mascarada: 'ev•••@exemplo.com',
        estado: 'pausada',
        motivo_estado: '',
        usar_public_api: 0,
        teto_padrao_min: 20,
        timeout_ocioso_padrao_s: 120,
        max_sessoes_simultaneas: 2,
        cu_saldo: null,
        cu_taxa_hora: null,
        cu_medido_em: null,
        etag: 'etag-c3-v1',
      },
    ],
    padroes_area: [
      { area_id: 'trabalho', conta_id: 'clb_01', definido_em: agora - 600000 },
    ],
    sessoes_ativas: [
      {
        conta_id: 'clb_01',
        perfil_slug: 'principal',
        endpoint: 'm-s-cp01\u202E',
        sessao_colab: 'cp-abc123def456',
        acelerador: 'A100',
        shape: 'highmem',
        variant: 'gpu',
        origem: 'corppane',
        execucao_id: 'cex_01',
        iniciada_em: agora - 95000,
      },
      {
        conta_id: 'clb_01',
        perfil_slug: 'principal',
        endpoint: 'm-s-ext99',
        sessao_colab: 'manual-nb',
        acelerador: 'T4',
        shape: 'standard',
        variant: 'gpu',
        origem: 'externa',
        execucao_id: null,
        iniciada_em: agora - 420000,
      },
    ],
    execucoes_recentes: [
      {
        id: 'cex_01',
        conta_id: 'clb_01',
        perfil_slug: 'principal',
        origem: 'mcp',
        acelerador: 'A100',
        high_mem: 1,
        estado: 'rodando',
        codigo_saida: null,
        motivo_erro: '',
        saida_resumo: '',
        iniciada_em: agora - 95000,
        encerrada_em: null,
      },
      {
        id: 'cex_02',
        conta_id: 'clb_01',
        perfil_slug: 'principal',
        origem: 'codemode',
        acelerador: 'T4',
        high_mem: 0,
        estado: 'concluida',
        codigo_saida: 0,
        motivo_erro: '',
        saida_resumo: '',
        iniciada_em: agora - 600000,
        encerrada_em: agora - 540000,
      },
    ],
  };

  const saidasDetalhe = {
    cex_01: 'epoch 1/3 loss=0.42\u200B ok',
    cex_02: '<saida-colab conta="principal" acelerador="T4">ok\u202Eredigido</saida-colab>',
  };

  async function chamarImpl(caminho, opcoes = {}) {
    const metodo = String(opcoes.metodo || 'GET').toUpperCase();
    const corpo = opcoes.corpo;
    chamadas.push({ metodo, caminho, corpo, chave: opcoes.chave || null });

    if (metodo === 'GET' && caminho === '/api/v1/conexoes/colab') {
      return {
        status: 200,
        dados: {
          ok: true,
          disponivel_no_servidor: banco.disponivel_no_servidor,
          cli_versao: banco.cli_versao,
          politica: { ...banco.politica },
          contas: banco.contas.map((c) => ({ ...c })),
          padroes_area: banco.padroes_area.map((p) => ({ ...p })),
          sessoes_ativas: banco.sessoes_ativas.map((s) => ({ ...s })),
          execucoes_recentes: banco.execucoes_recentes.map((e) => ({ ...e })),
        },
      };
    }

    if (metodo === 'POST' && caminho === '/api/v1/conexoes/colab/contas/iniciar-login') {
      return {
        status: 201,
        dados: {
          ok: true,
          login_id: 'cll_novo_01',
          auth_url: 'https://accounts.google.com/o/oauth2/v2/auth?response_type=code&state=abc',
          redirect_uri: 'https://sdk.cloud.google.com/applicationdefaultauthcode.html',
          expira_em: Date.now() + 600000,
        },
      };
    }

    const mCod = /^\/api\/v1\/conexoes\/colab\/logins\/([^/]+)\/codigo$/.exec(caminho);
    if (metodo === 'POST' && mCod) {
      if (corpo && corpo.codigo === 'ERR_EXP') {
        throw new ErroApi(410, { codigo: 'colab.login_expirado', mensagem: 'Login expirado.' });
      }
      if (corpo && corpo.codigo === 'ERR_DUP') {
        throw new ErroApi(409, { codigo: 'colab.conta_duplicada', mensagem: 'Conta duplicada.' });
      }
      const nova = {
        id: 'clb_04',
        perfil_slug: 'nova-gpu',
        apelido: 'Nova GPU',
        area_id: 'trabalho',
        identificacao_mascarada: 'nov•••@exemplo.com',
        estado: 'ativa',
        motivo_estado: '',
        usar_public_api: 0,
        teto_padrao_min: 45,
        timeout_ocioso_padrao_s: 180,
        max_sessoes_simultaneas: 2,
        cu_saldo: 100.0,
        cu_taxa_hora: 0.0,
        cu_medido_em: Date.now(),
        etag: 'etag-c4-v1',
      };
      if (mCod[1] === 'cll_reauth_02') {
        const c2 = banco.contas.find((c) => c.id === 'clb_02');
        c2.estado = 'ativa';
        c2.motivo_estado = '';
        return { status: 200, dados: { ok: true, conta: { ...c2 } } };
      }
      banco.contas.push(nova);
      return { status: 200, dados: { ok: true, conta: nova } };
    }

    const mReauth = /^\/api\/v1\/conexoes\/colab\/contas\/([^/]+)\/reautenticar$/.exec(caminho);
    if (metodo === 'POST' && mReauth) {
      return {
        status: 201,
        dados: {
          ok: true,
          login_id: 'cll_reauth_02',
          auth_url: 'https://accounts.google.com/o/oauth2/v2/auth?response_type=code&state=reauth',
          redirect_uri: 'https://sdk.cloud.google.com/applicationdefaultauthcode.html',
          expira_em: Date.now() + 600000,
        },
      };
    }

    const mConf = /^\/api\/v1\/conexoes\/colab\/contas\/([^/]+)\/conferir$/.exec(caminho);
    if (metodo === 'POST' && mConf) {
      const c = banco.contas.find((x) => x.id === mConf[1]);
      c.cu_saldo = 88.25;
      c.cu_medido_em = Date.now();
      return { status: 200, dados: { ok: true, conta: { ...c }, sessoes_remotas: banco.sessoes_ativas.filter((s) => s.conta_id === c.id) } };
    }

    const mEnc = /^\/api\/v1\/conexoes\/colab\/contas\/([^/]+)\/sessoes\/encerrar$/.exec(caminho);
    if (metodo === 'POST' && mEnc) {
      banco.sessoes_ativas = banco.sessoes_ativas.filter((s) => s.endpoint !== corpo.endpoint);
      return { status: 200, dados: { ok: true, endpoint: corpo.endpoint } };
    }

    const mConta = /^\/api\/v1\/conexoes\/colab\/contas\/([^/]+)$/.exec(caminho);
    if (metodo === 'PATCH' && mConta) {
      const c = banco.contas.find((x) => x.id === mConta[1]);
      if (corpo.pausada !== undefined) c.estado = corpo.pausada ? 'pausada' : 'ativa';
      if (corpo.apelido !== undefined) c.apelido = corpo.apelido;
      if (corpo.teto_padrao_min !== undefined) c.teto_padrao_min = corpo.teto_padrao_min;
      if (corpo.timeout_ocioso_padrao_s !== undefined) c.timeout_ocioso_padrao_s = corpo.timeout_ocioso_padrao_s;
      if (corpo.max_sessoes_simultaneas !== undefined) c.max_sessoes_simultaneas = corpo.max_sessoes_simultaneas;
      if (corpo.usar_public_api !== undefined) c.usar_public_api = corpo.usar_public_api ? 1 : 0;
      c.etag = `${c.etag}-next`;
      return { status: 200, dados: { ok: true, conta: { ...c } } };
    }

    if (metodo === 'DELETE' && mConta) {
      banco.contas = banco.contas.filter((x) => x.id !== mConta[1]);
      return { status: 200, dados: { ok: true, sessoes_encerradas: 1 } };
    }

    if (metodo === 'PUT' && caminho === '/api/v1/conexoes/colab/padrao') {
      const padrao = { area_id: corpo.area_id, conta_id: corpo.conta_id, definido_em: Date.now() };
      banco.padroes_area = [...banco.padroes_area.filter((p) => p.area_id !== corpo.area_id), padrao];
      return { status: 200, dados: { ok: true, padrao } };
    }

    if (metodo === 'DELETE' && caminho.startsWith('/api/v1/conexoes/colab/padrao?area_id=')) {
      const areaId = decodeURIComponent(caminho.split('area_id=')[1] || '');
      banco.padroes_area = banco.padroes_area.filter((p) => p.area_id !== areaId);
      return { status: 200, dados: { ok: true } };
    }

    if (metodo === 'POST' && caminho === '/api/v1/conexoes/colab/execucoes') {
      const nova = {
        id: 'cex_03',
        conta_id: corpo.conta_id,
        perfil_slug: 'principal',
        origem: 'api_humana',
        acelerador: corpo.acelerador,
        high_mem: corpo.high_mem ? 1 : 0,
        estado: 'alocando',
        codigo_saida: null,
        motivo_erro: '',
        saida_resumo: '',
        iniciada_em: Date.now(),
        encerrada_em: null,
      };
      banco.execucoes_recentes.unshift(nova);
      return { status: 201, dados: { ok: true, execucao: nova } };
    }

    const mExecCanc = /^\/api\/v1\/conexoes\/colab\/execucoes\/([^/]+)\/cancelar$/.exec(caminho);
    if (metodo === 'POST' && mExecCanc) {
      const ex = banco.execucoes_recentes.find((x) => x.id === mExecCanc[1]);
      ex.estado = 'cancelada';
      ex.encerrada_em = Date.now();
      return { status: 200, dados: { ok: true, execucao: { ...ex } } };
    }

    const mExecDet = /^\/api\/v1\/conexoes\/colab\/execucoes\/([^/]+)$/.exec(caminho);
    if (metodo === 'GET' && mExecDet) {
      const ex = banco.execucoes_recentes.find((x) => x.id === mExecDet[1]);
      return { status: 200, dados: { ok: true, execucao: { ...ex, saida_resumo: saidasDetalhe[ex.id] || 'vazio' } } };
    }

    throw new ErroApi(404, { codigo: 'nao_encontrado', mensagem: `Rota não simulada: ${metodo} ${caminho}` });
  }

  async function pedirDesafio(tipo, acao) {
    desafios.push({ tipo, acao });
    return `des-${desafios.length}`;
  }

  return { banco, chamadas, desafios, chamarImpl, pedirDesafio };
}

test('Orçamento Faixa 1 = 0 B Colab, colab-painel <= 25 KiB gzip, zero hex, 0 violações medir.mjs e gate-p10', () => {
  const inicial = medirPacote(WEB);
  eq(inicial.dentro, true, `Faixa 1 estourou 150 KiB: ${inicial.gzip} B`);
  ok(!inicial.arquivos.some((a) => /colab/i.test(a.arquivo)), 'Nenhum arquivo Colab pode entrar na Faixa 1');
  for (const f of arquivosIniciais(WEB).filter((x) => /\.m?js$/.test(x))) {
    ok(!/colab-painel|colab\.css/.test(semComentariosJs(readFileSync(f, 'utf8'))), `${f} não pode importar lazy/colab`);
  }

  const lazy = medirModulosLazy(WEB);
  eq(lazy.dentro, true);
  const modJs = lazy.arquivos.find((a) => a.arquivo === 'ativos/js/lazy/colab-painel.js');
  const modCss = lazy.arquivos.find((a) => a.arquivo === 'ativos/css/lazy/colab.css');
  ok(modJs, 'colab-painel.js presente nos módulos lazy');
  ok(modCss, 'colab.css presente nos módulos lazy');
  ok(modJs.gzip <= TETO_COLAB_JS_GZIP_B, `colab-painel.js excedeu 25 KiB gzip: ${modJs.gzip} B`);

  const jsBruto = readFileSync(join(WEB, modJs.arquivo), 'utf8');
  const cssBruto = readFileSync(join(WEB, modCss.arquivo), 'utf8');
  const proibidasLiteral = new RegExp(['inner' + 'HTML', 'outer' + 'HTML', 'insertAdjacent' + 'HTML', 'element\\.style', 'transition:\\s*all'].join('|'));
  ok(!proibidasLiteral.test(jsBruto), 'Palavra proibida encontrada em colab-painel.js');
  ok(!proibidasLiteral.test(cssBruto), 'Palavra proibida encontrada em colab.css');
  ok(!/#[0-9a-fA-F]{3,8}\b/.test(cssBruto), 'Hex hardcoded encontrado em colab.css');

  deq(auditar(WEB).violacoes, []);

  const p10 = JSON.parse(execFileSync(process.execPath, [resolve(RAIZ, 'scripts/gate-p10.mjs'), '--json'], { encoding: 'utf8' }));
  eq(p10.ok, true);
  eq(p10.secoes.higiene_p10_p14.violacoes.length, 0);
  eq(p10.secoes.rust_e_csp.csp.violacoes.length, 0);
});

test('Helpers puros, validação OAuth Google, slug, erros Colab e whitelist de aceleradores', () => {
  deq([...ACELERADORES], ['CPU', 'T4', 'L4', 'G4', 'A100', 'H100', 'V5E1', 'V6E1']);
  deq([...ACELERADORES_SEM_HIGH_MEM], ['L4', 'V5E1', 'V6E1']);
  deq([...EVENTOS_SSE_COLAB], ['colab.conta.alterada', 'colab.execucao.alterada', 'colab.orfa.encerrada']);

  ok(urlAutorizacaoColabSegura('https://accounts.google.com/o/oauth2/v2/auth?client_id=1'));
  eq(urlAutorizacaoColabSegura('http://accounts.google.com/o/oauth2/v2/auth'), null);
  eq(urlAutorizacaoColabSegura('https://evil.example.com/auth'), null);
  eq(urlAutorizacaoColabSegura('https://user:pass@accounts.google.com/auth'), null);
  eq(urlAutorizacaoColabSegura('javascript:alert(1)'), null);

  eq(normalizarSlug('Colab Vídeo 01!'), 'colab-video-01');
  ok(validarPerfilColab({ apelido: 'leo@exemplo.com', perfil_slug: 'p1', teto_padrao_min: 30, timeout_ocioso_padrao_s: 120 }));
  ok(validarPerfilColab({ apelido: 'Conta a@b.c', perfil_slug: 'p1', teto_padrao_min: 30, timeout_ocioso_padrao_s: 120 }));
  ok(validarPerfilColab({ apelido: 'GPU @prod.br', perfil_slug: 'p1', teto_padrao_min: 30, timeout_ocioso_padrao_s: 120 }));
  ok(validarPerfilColab({ apelido: 'Ok', perfil_slug: 'Invalido!', teto_padrao_min: 30, timeout_ocioso_padrao_s: 120 }));
  ok(validarPerfilColab({ apelido: 'Ok', perfil_slug: '-bad', teto_padrao_min: 30, timeout_ocioso_padrao_s: 120 }));
  ok(validarPerfilColab({ apelido: 'Ok', perfil_slug: '_bad', teto_padrao_min: 30, timeout_ocioso_padrao_s: 120 }));
  ok(validarPerfilColab({ apelido: 'Ok', perfil_slug: 'ok', teto_padrao_min: 0, timeout_ocioso_padrao_s: 120 }));
  eq(validarPerfilColab({ apelido: 'Colab Principal', perfil_slug: 'principal', teto_padrao_min: 30, timeout_ocioso_padrao_s: 120 }), null);

  eq(formatarDuracao(1700000000000, 1700000045000), '45 s');
  eq(formatarDuracao(1700000000, 1700000135), '2 min 15 s');
  ok(formatarCUs(42.5, 1.96).includes('42,50 CUs'));
  eq(formatarCUs(null, null), 'Não medido');

  const msgCota = textoErroColab(new ErroApi(402, { codigo: 'colab.sem_cota', mensagem: 'sem cota' }));
  ok(msgCota.includes('sem Compute Units disponíveis'));
});

test('Cliente HTTP cobre todas as 13 rotas de /api/v1/conexoes/colab/* com Idempotency-Key', async () => {
  const mock = criarMockColab();
  const api = criarApiColab({ chamarImpl: mock.chamarImpl });

  await api.estado();
  await api.iniciarLogin({ perfil_slug: 'p2', apelido: 'P2', desafio_id: 'd1' });
  await api.enviarCodigo('cll_novo_01', '4/0Acv');
  await api.reautenticar('clb_02', 'd2');
  await api.atualizarConta('clb_01', { teto_padrao_min: 45, etag_base: 'etag-c1-v1' });
  await api.definirPadrao('*', 'clb_01');
  await api.removerPadrao('*');
  await api.conferirConta('clb_01');
  await api.encerrarSessao('clb_01', 'm-s-ext99');
  await api.executar({ conta_id: 'clb_01', acelerador: 'H100', codigo_python: 'print(1)' });
  await api.detalheExecucao('cex_01');
  await api.cancelarExecucao('cex_01');
  await api.removerConta('clb_03', { desafio_id: 'd3', etag_base: 'etag-c3-v1' });

  eq(mock.chamadas.length, 13);
  const assinatura = mock.chamadas.map((c) => `${c.metodo} ${c.caminho}`);
  deq(assinatura, [
    'GET /api/v1/conexoes/colab',
    'POST /api/v1/conexoes/colab/contas/iniciar-login',
    'POST /api/v1/conexoes/colab/logins/cll_novo_01/codigo',
    'POST /api/v1/conexoes/colab/contas/clb_02/reautenticar',
    'PATCH /api/v1/conexoes/colab/contas/clb_01',
    'PUT /api/v1/conexoes/colab/padrao',
    'DELETE /api/v1/conexoes/colab/padrao?area_id=*',
    'POST /api/v1/conexoes/colab/contas/clb_01/conferir',
    'POST /api/v1/conexoes/colab/contas/clb_01/sessoes/encerrar',
    'POST /api/v1/conexoes/colab/execucoes',
    'GET /api/v1/conexoes/colab/execucoes/cex_01',
    'POST /api/v1/conexoes/colab/execucoes/cex_01/cancelar',
    'DELETE /api/v1/conexoes/colab/contas/clb_03',
  ]);
  for (const c of mock.chamadas) {
    if (c.metodo !== 'GET' && !c.caminho.startsWith('/api/v1/conexoes/colab/padrao?')) {
      ok(c.chave, `Faltou Idempotency-Key em ${c.metodo} ${c.caminho}`);
    }
  }
});

test('Renderização dos 5 blocos, M-73 revelarEm(), modais, 2-cliques e 3 eventos SSE', async () => {
  const soltar = instalarDomFalso();
  const prevEu = estado.eu;
  const prevAreas = estado.areas;
  const prevArea = estado.areaAtiva;
  const timers = [];
  const siOrig = globalThis.setInterval;
  globalThis.setInterval = (fn, ms) => {
    const id = siOrig(fn, ms);
    timers.push(id);
    return id;
  };

  try {
    // 1. Guarda fail-closed para so_apps (403)
    estado.eu = { pessoa: 'app-user', tipo_ator: 'pessoa', escopo_acesso: 'so_apps' };
    const raizBloq = document.createElement('div');
    document.body.append(raizBloq);
    const mockBloq = criarMockColab();
    montarPainelColab(raizBloq, { chamarImpl: mockBloq.chamarImpl, obterDesafio: mockBloq.pedirDesafio });
    eq(raizBloq.querySelector('[data-status="403"]') !== null, true);
    eq(mockBloq.chamadas.length, 0);
    raizBloq.remove();

    // 2. Humano completo: carrega os 5 blocos + M-73
    estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', escopo_acesso: 'completo', papel: 'administrador' };
    estado.areas = [{ id: 'trabalho', nome: 'Trabalho', arquivada: false }];
    estado.areaAtiva = 'trabalho';

    const mock = criarMockColab();
    const contadores = [];
    const raiz = document.createElement('div');
    document.body.append(raiz);
    const painel = montarPainelColab(raiz, {
      chamarImpl: mock.chamarImpl,
      obterDesafio: mock.pedirDesafio,
      aoContador: (n) => contadores.push(n),
    });
    await painel.recarregar();

    // Bloco 1: cabeçalho + faixa da política
    const faixaPol = raiz.querySelector('[data-politica-colab="1"]');
    ok(faixaPol);
    ok(faixaPol.textContent.includes('Todas as GPUs/TPUs liberadas'));
    ok(faixaPol.textContent.includes('alterna automaticamente conforme disponibilidade'));
    ok(raiz.querySelector('[data-flag="rodizio"]').textContent.includes('ligado'));
    eq(contadores.at(-1), 1); // clb_02 está em login_vencido

    // Bloco 2: cartões de contas pessoais com M-73
    const c1 = raiz.querySelector('[data-colab-conta="clb_01"]');
    const c2 = raiz.querySelector('[data-colab-conta="clb_02"]');
    const c3 = raiz.querySelector('[data-colab-conta="clb_03"]');
    ok(c1 && c2 && c3);
    ok(c1.querySelectorAll('.u-oculto').length >= 2, 'M-73 deve revelar ocultos em apelido e email mascarado');
    ok(c2.querySelectorAll('.u-oculto').length >= 1, 'M-73 deve revelar ocultos em motivo_estado');
    ok(c1.textContent.includes('94,50 CUs'));
    eq(c2.getAttribute('data-estado-conta'), 'login_vencido');
    eq(c3.getAttribute('data-estado-conta'), 'pausada');

    // Ação Conferir
    c1.querySelector('[data-acao="colab-conferir"]').dispatch('click');
    await esp();
    ok(raiz.querySelector('[data-colab-conta="clb_01"]').textContent.includes('88,25 CUs'));

    // Ação Pausar
    raiz.querySelector('[data-colab-conta="clb_03"]').querySelector('[data-acao="colab-pausar"]').dispatch('click');
    await esp();
    eq(raiz.querySelector('[data-colab-conta="clb_03"]').getAttribute('data-estado-conta'), 'ativa');

    // Bloco 3: Modal 2 passos Conectar conta Google Colab (LinkCodigoColado, sem confirmação:)
    raiz.querySelector('[data-acao="colab-conectar"]').dispatch('click');
    const dlg = document.querySelector('dialog.clb-dlg');
    ok(dlg, 'Modal de conexão aberto');
    const inpAp = dlg.querySelector('[data-campo="colab-apelido"]');
    const inpSlug = dlg.querySelector('[data-campo="colab-slug"]');
    inpAp.value = 'Nova GPU';
    inpAp.dispatch('input');
    eq(inpSlug.value, 'nova-gpu');
    dlg.querySelector('[data-acao="colab-iniciar-login"]').dispatch('click');
    await esp(25);
    eq(mock.desafios.length, 0, 'conectar conta não pede confirmação (#5193)');
    const chIni = mock.chamadas.filter((c) => c.caminho === '/api/v1/conexoes/colab/contas/iniciar-login').at(-1);
    ok(chIni, 'iniciar-login chamado');
    const corpoIni = typeof chIni.corpo === 'string' ? JSON.parse(chIni.corpo) : (chIni.corpo || {});
    ok(corpoIni.perfil_slug === 'nova-gpu' && !('desafio_id' in corpoIni), 'iniciar-login sem desafio_id');
    const linkGoogle = dlg.querySelector('[data-acao="colab-abrir-google"]');
    ok(linkGoogle && linkGoogle.getAttribute('href').startsWith('https://accounts.google.com/'));
    const inpCod = dlg.querySelector('[data-campo="colab-codigo"]');
    inpCod.value = '4/0Acv_codigo_valido';
    dlg.querySelector('[data-acao="colab-enviar-codigo"]').dispatch('click');
    await esp(25);
    eq(inpCod.value, '', 'Código OAuth deve ser zerado no envio');
    ok(raiz.querySelector('[data-colab-conta="clb_04"]'), 'Nova conta deve aparecer na lista');

    // Bloco 4: Sessões ativas & Reconciliação (CorpPane vs Externa + 2 cliques)
    const sesCp = raiz.querySelector('[data-origem-sessao="corppane"]');
    const sesExt = raiz.querySelector('[data-origem-sessao="externa"]');
    ok(sesCp && sesExt);
    ok(sesCp.querySelector('.u-oculto'), 'M-73 no endpoint da sessão');
    const btEnc = sesExt.querySelector('[data-acao="colab-encerrar-sessao"]');
    btEnc.dispatch('click'); // 1º clique arma
    eq(btEnc.getAttribute('data-armado'), '1');
    eq(mock.chamadas.filter((c) => c.caminho.endsWith('/sessoes/encerrar')).length, 0);
    btEnc.dispatch('click'); // 2º clique confirma
    await esp(20);
    eq(mock.chamadas.filter((c) => c.caminho.endsWith('/sessoes/encerrar')).length, 1);
    eq(raiz.querySelector('[data-origem-sessao="externa"]'), null);

    // Bloco 5: Execuções recentes (<details><pre> + revelarEm() + Cancelar)
    const ex2 = raiz.querySelector('[data-colab-execucao="cex_02"]');
    const det2 = ex2.querySelector('details');
    det2.open = true;
    det2.dispatch('toggle');
    await esp(20);
    const pre2 = raiz.querySelector('[data-colab-execucao="cex_02"]').querySelector('pre');
    ok(pre2, 'Saída redigida carregada no <pre>');
    ok(pre2.querySelector('.u-oculto'), 'M-73 aplicado na saída redigida');

    const btCanc = raiz.querySelector('[data-colab-execucao="cex_01"]').querySelector('[data-acao="colab-cancelar-exec"]');
    ok(btCanc, 'Botão Cancelar presente em execução ativa');
    btCanc.dispatch('click');
    await esp(20);
    eq(raiz.querySelector('[data-colab-execucao="cex_01"]').getAttribute('data-estado-exec'), 'cancelada');

    // Modal Executar job: padrão automático selecionado e L4 desabilita high_mem (Achado A6)
    raiz.querySelector('[data-acao="colab-executar"]').dispatch('click');
    const dlgExec = document.querySelector('dialog.clb-dlg');
    const selConta = dlgExec.querySelector('[data-campo="colab-exec-conta"]');
    ok(selConta.textContent.includes('Automática (alternar por disponibilidade)'));
    ok(selConta.querySelectorAll('option').some((o) => o.value === '' && o.selected === true));
    const selAcc = dlgExec.querySelector('[data-campo="colab-exec-acc"]');
    const chkHigh = dlgExec.querySelector('[data-campo="colab-exec-high-mem"]');
    selAcc.value = 'L4';
    selAcc.dispatch('change');
    eq(chkHigh.disabled, true);
    selAcc.value = 'A100';
    selAcc.dispatch('change');
    eq(chkHigh.disabled, false);
    dlgExec.close();

    // 3 eventos SSE: colab.conta.alterada, colab.execucao.alterada, colab.orfa.encerrada
    painel.aplicarEventoSse('colab.conta.alterada', {
      conta_id: 'clb_01',
      perfil_slug: 'principal',
      estado: 'login_vencido',
      motivo_estado: 'token_revogado',
      cu_saldo: 50.0,
      cu_taxa_hora: 2.5,
      cu_medido_em: Date.now(),
    });
    eq(raiz.querySelector('[data-colab-conta="clb_01"]').getAttribute('data-estado-conta'), 'login_vencido');
    eq(contadores.at(-1), 2);

    painel.aplicarEventoSse('colab.execucao.alterada', {
      execucao_id: 'cex_sse_99',
      conta_id: 'clb_01',
      acelerador: 'H100',
      estado: 'rodando',
    });
    ok(raiz.querySelector('[data-colab-execucao="cex_sse_99"]'));

    painel.aplicarEventoSse('colab.orfa.encerrada', {
      conta_id: 'clb_01',
      endpoint: 'm-s-cp01\u202E',
      execucao_id: 'cex_sse_99',
    });
    eq(raiz.querySelector('[data-colab-sessao="m-s-cp01\u202E"]'), null);
    eq(raiz.querySelector('[data-colab-execucao="cex_sse_99"]').getAttribute('data-estado-exec'), 'orfa_encerrada');

    // B4: SSE `colab.conta.alterada` com `estado: 'removendo'` retira o cartão em vez de travar o badge.
    ok(raiz.querySelector('[data-colab-conta="clb_03"]'));
    painel.aplicarEventoSse('colab.conta.alterada', {
      conta_id: 'clb_03',
      perfil_slug: 'evals',
      estado: 'removendo',
    });
    eq(raiz.querySelector('[data-colab-conta="clb_03"]'), null);

    // B4: Modal passo 2 desabilita "Concluir conexão" quando o prazo do login expira.
    const origIniciar = mock.chamarImpl;
    const painelExp = montarPainelColab(raiz, {
      chamarImpl: async (caminho, opcoes) => {
        if (caminho === '/api/v1/conexoes/colab/contas/iniciar-login') {
          return {
            status: 201,
            dados: {
              ok: true,
              login_id: 'cll_exp_now',
              auth_url: 'https://accounts.google.com/o/oauth2/v2/auth?state=exp',
              redirect_uri: 'https://sdk.cloud.google.com/applicationdefaultauthcode.html',
              expira_em: Date.now() - 1000,
            },
          };
        }
        return origIniciar(caminho, opcoes);
      },
      obterDesafio: mock.pedirDesafio,
    });
    await painelExp.recarregar();
    raiz.querySelector('[data-acao="colab-conectar"]').dispatch('click');
    const dlgExp = document.querySelector('dialog.clb-dlg');
    dlgExp.querySelector('[data-campo="colab-apelido"]').value = 'Expirar';
    dlgExp.querySelector('[data-campo="colab-apelido"]').dispatch('input');
    dlgExp.querySelector('[data-acao="colab-iniciar-login"]').dispatch('click');
    await esp(25);
    const btConcluir = dlgExp.querySelector('[data-acao="colab-enviar-codigo"]');
    eq(btConcluir.disabled, true, 'Botão Concluir conexão deve ficar desabilitado após expirar');
    dlgExp.close();
    painelExp.destruir();

    painel.destruir();
    raiz.remove();
  } finally {
    for (const d of document.querySelectorAll('dialog')) d.close();
    for (const id of timers) clearInterval(id);
    globalThis.setInterval = siOrig;
    estado.eu = prevEu;
    estado.areas = prevAreas;
    estado.areaAtiva = prevArea;
    soltar();
  }
});

test('Integração lazy em conexoes.js: SUBVISTAS_CONEXOES, rota /conexoes/colab, SSE e teardown', async () => {
  ok(SUBVISTAS_CONEXOES.some(([id, rot]) => id === 'colab' && rot === 'Colab'));
  eq(rotaSubvistaConexoes('colab'), '/conexoes/colab');

  const soltar = instalarDomFalso();
  const prevEu = estado.eu;
  const prevFetch = globalThis.fetch;
  const siOrig = globalThis.setInterval;
  try {
    estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', escopo_acesso: 'completo', papel: 'administrador' };
    let pedidosColab = 0;
    globalThis.fetch = async (url) => {
      if (String(url) === '/api/v1/conexoes/colab') {
        pedidosColab++;
        return {
          ok: true,
          status: 200,
          headers: { get: () => 'application/json' },
          async json() {
            return {
              ok: true,
              disponivel_no_servidor: true,
              cli_versao: '0.8.1',
              politica: { todas_gpus_liberadas: true, rodizio_automatico: true },
              contas: [{ id: 'clb_1', perfil_slug: 'p1', apelido: 'P1', estado: 'ativa', etag: 'e1' }],
              padroes_area: [],
              sessoes_ativas: [],
              execucoes_recentes: [],
            };
          },
        };
      }
      return {
        ok: true,
        status: 200,
        headers: { get: () => 'application/json' },
        async json() { return { ok: true, pedidos: [] }; },
      };
    };

    const raiz = document.createElement('div');
    document.body.append(raiz);
    let vc;
    globalThis.setInterval = () => 0;
    try { vc = new VistaConexoes(raiz, {}); } finally { globalThis.setInterval = siOrig; }

    // Antes do 1º clique em Colab, não baixa nem monta colab-painel
    eq(vc.painelColab, null);
    eq(pedidosColab, 0);

    // 1º clique em Colab monta lazy e chama GET /api/v1/conexoes/colab
    vc.definirSubvista('colab', true);
    await esp(40);
    ok(vc.colabInst, 'colabInst montado sob demanda');
    eq(pedidosColab, 1);
    ok(vc.boxColab.querySelector('[data-colab-conta="clb_1"]'));

    // Evento SSE via barramento n4t-evento atualiza o painel e o contador da aba
    emitir('n4t-evento', {
      nome: 'colab.conta.alterada',
      dados: { conta_id: 'clb_1', perfil_slug: 'p1', estado: 'login_vencido', motivo_estado: 'invalid_grant' },
    });
    eq(vc.boxColab.querySelector('[data-colab-conta="clb_1"]').getAttribute('data-estado-conta'), 'login_vencido');
    eq(vc.conts.get('colab').textContent, '1');

    // estado-limpo (sair/401) desmonta Colab e zera contador
    limparEstado();
    await esp(15);
    eq(vc.painelColab, null);
    eq(vc.colabInst, null);
    eq(vc.boxColab.children.length, 0);
    eq(vc.conts.get('colab').hidden, true);
    raiz.remove();
  } finally {
    globalThis.fetch = prevFetch;
    estado.eu = prevEu;
    soltar();
  }
});
