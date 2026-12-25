import { test, describe, beforeEach } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readdirSync, readFileSync, statSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const js = (p) => `../crates/servico/web/ativos/js/${p}`;
const JS_RAIZ = resolve(dirname(fileURLToPath(import.meta.url)), '../crates/servico/web/ativos/js');

const { ErroApi, chamar, aoVersaoAtivos, ehErroImportModulo } = await import(js('api.js'));
const {
  COOLDOWN_MS,
  JANELA_RAJADA_MS,
  TETO_RAJADA,
  TETO_SESSAO,
  DISJUNTOR_MS,
  normalizarCaminho,
  redigirSegredos,
  erroEhAcionavel,
  assinaturaErro,
  montarPromptAutoErro,
  despacharErroAuto,
  zerarAutoErro,
  versaoAtivosDaAba,
  urlOrigemDaPilha,
  origemEhExtensao,
} = await import(js('lazy/auto-erro.js'));
const { estado, emitir, ouvir, limparEstado } = await import(js('estado.js'));

function criarStub() {
  const enviados = [];
  const avisos = [];
  return {
    enviados,
    avisos,
    chamarFn: async (url, opts) => {
      enviados.push({ url, opts });
      return { status: 201, dados: { id: 900 + enviados.length } };
    },
    avisarFn: (msg) => avisos.push(msg),
    podeDespachar: () => true,
  };
}

describe('auto-erro · despacho automático de agente para erros do CorpPane', () => {
  beforeEach(() => {
    zerarAutoErro();
    limparEstado();
    estado.areaAtiva = 'trabalho';
    estado.areas = [{ id: 'trabalho', nome: 'Trabalho' }];
  });

  test('1. API acionáveis (500, 501, 503, 404 recurso.nao_encontrado, 400 pedido.invalido / unknown field, subsistema) despacham POST /api/orq/itens', async () => {
    const casos = [
      { tipo: 'api', metodo: 'GET', caminho: '/api/v1/x', status: 500, erro: new ErroApi(500, { codigo: 'interno', mensagem: 'boom' }) },
      { tipo: 'api', metodo: 'GET', caminho: '/api/v1/y', status: 501, erro: new ErroApi(501, { codigo: 'nao_implementado', mensagem: 'falta' }) },
      { tipo: 'api', metodo: 'GET', caminho: '/api/v1/z', status: 503, erro: new ErroApi(503, { codigo: 'terminal.desabilitado', mensagem: 'Terminal desabilitado' }) },
      { tipo: 'api', metodo: 'GET', caminho: '/api/v1/config/avisos', status: 404, erro: new ErroApi(404, { codigo: 'recurso.nao_encontrado', mensagem: 'Rota desconhecida.' }) },
      { tipo: 'api', metodo: 'POST', caminho: '/api/v1/config/atualizacoes/verificar', status: 400, erro: new ErroApi(400, { codigo: 'pedido.invalido', mensagem: 'unknown field `canal`' }) },
      { tipo: 'tela', onde: 'Terminal', status: 503, codigo: 'ferramenta.nao_implementada', mensagem: 'não implementada' },
    ];
    for (let i = 0; i < casos.length; i += 1) {
      const stub = criarStub();
      const res = await despacharErroAuto(casos[i], { ...stub, agora: 1_000_000 + i * (JANELA_RAJADA_MS + 10_000) });
      assert.equal(res.despachado, true, `caso ${i} deveria despachar`);
      assert.equal(stub.enviados.length, 1);
      assert.equal(stub.enviados[0].url, '/api/orq/itens');
      assert.equal(stub.enviados[0].opts.metodo, 'POST');
      assert.equal(stub.enviados[0].opts.corpo.area, 'trabalho');
      assert.match(stub.enviados[0].opts.corpo.texto, /\[Auto-correção CorpPane\]/);
      assert.ok(stub.avisos.length === 1);
    }
  });

  test('2. Ignora 401, 403, 429, rede (status 0), AbortError, /api/orq/itens, /sessao-web/ e /api/v1/auth/', async () => {
    const abortErr = Object.assign(new Error('Aborted'), { name: 'AbortError' });
    const ignorar = [
      { tipo: 'api', caminho: '/api/v1/a', status: 401, erro: new ErroApi(401, { codigo: 'nao_autenticado', mensagem: 'sair' }) },
      { tipo: 'api', caminho: '/api/v1/a', status: 403, erro: new ErroApi(403, { codigo: 'proibido', mensagem: 'nao' }) },
      { tipo: 'api', caminho: '/api/v1/a', status: 429, erro: new ErroApi(429, { codigo: 'muitas', mensagem: 'espere' }) },
      { tipo: 'api', caminho: '/api/v1/a', status: 0, erro: new ErroApi(0, null, true) },
      { tipo: 'api', caminho: '/api/v1/a', status: 500, erro: abortErr },
      { tipo: 'api', caminho: '/api/orq/itens', status: 500, erro: new ErroApi(500, { codigo: 'interno', mensagem: 'loop' }) },
      { tipo: 'api', caminho: '/sessao-web/entrar', status: 500, erro: new ErroApi(500, { codigo: 'interno', mensagem: 'login' }) },
      { tipo: 'api', caminho: '/api/v1/auth/passkey', status: 500, erro: new ErroApi(500, { codigo: 'interno', mensagem: 'auth' }) },
      { tipo: 'api', caminho: '/saude', status: 503, erro: new ErroApi(503, { codigo: 'indisp', mensagem: 'fora' }) },
      { tipo: 'api', caminho: '/api/v1/config/atualizacoes/verificar', status: 503, erro: new ErroApi(503, { codigo: 'atualizacao.nao_configurada', mensagem: 'A verificação de atualizações ainda não foi configurada.' }) },
      { tipo: 'api', caminho: '/api/v1/voz/transcrever', status: 503, erro: new ErroApi(503, { codigo: 'voz.motor_nao_configurado', mensagem: 'Voz não configurada.' }) },
      { tipo: 'api', caminho: '/api/v1/config/backups', status: 503, erro: new ErroApi(503, { codigo: 'backup.nao_configurado', mensagem: 'Backup não configurado.' }) },
      { tipo: 'tela', onde: 'Atualizações', status: 503, codigo: 'atualizacao.nao_configurada', mensagem: 'Não configurada.' },
    ];
    const stub = criarStub();
    for (const info of ignorar) {
      assert.equal(erroEhAcionavel(info), false);
      const r = await despacharErroAuto(info, { ...stub, agora: 1_000_000 });
      assert.equal(r.despachado, false);
      assert.equal(r.motivo, 'nao_acionavel');
    }
    assert.equal(stub.enviados.length, 0);
  });

  test('3. Deduplica mesma falha (UUID/ID normalizado + dupla emissão api e erro-tela)', async () => {
    const stub = criarStub();
    const t0 = 2_000_000;
    const r1 = await despacharErroAuto({
      tipo: 'api',
      metodo: 'GET',
      caminho: '/api/v1/sessoes/4d3a2204-5b68-42fd-96a5-d7ad9a0d6eaa/fila?limite=20',
      status: 500,
      erro: new ErroApi(500, { codigo: 'interno', mensagem: 'Erro ao consultar banco' }),
    }, { ...stub, agora: t0 });
    const r2 = await despacharErroAuto({
      tipo: 'api',
      metodo: 'GET',
      caminho: '/api/v1/sessoes/99999999-1111-2222-3333-444444444444/fila?limite=5',
      status: 500,
      erro: new ErroApi(500, { codigo: 'interno', mensagem: 'Erro ao consultar banco' }),
    }, { ...stub, agora: t0 + 1000 });
    const r3 = await despacharErroAuto({
      tipo: 'tela',
      onde: 'Fila',
      status: 500,
      codigo: 'interno',
      mensagem: 'Erro ao consultar banco',
    }, { ...stub, agora: t0 + 2000 });
    assert.equal(r1.despachado, true);
    assert.equal(r2.despachado, false);
    assert.equal(r2.motivo, 'cooldown');
    assert.equal(r3.despachado, false);
    assert.equal(r3.motivo, 'cooldown');
    assert.equal(stub.enviados.length, 1);
    assert.equal(normalizarCaminho('/api/v1/sessoes/4d3a2204-5b68-42fd-96a5-d7ad9a0d6eaa/itens/123?foo=bar'), '/api/v1/sessoes/:id/itens/:id');
    // Depois do cooldown, pode despachar novamente
    const r4 = await despacharErroAuto({
      tipo: 'api',
      metodo: 'GET',
      caminho: '/api/v1/sessoes/4d3a2204-5b68-42fd-96a5-d7ad9a0d6eaa/fila',
      status: 500,
      erro: new ErroApi(500, { codigo: 'interno', mensagem: 'Erro ao consultar banco' }),
    }, { ...stub, agora: t0 + COOLDOWN_MS + 10 });
    assert.equal(r4.despachado, true);
  });

  test('4. Respeita limite de rajada (3 em 5 min), teto por sessão (10) e disjuntor', async () => {
    const stub = criarStub();
    let t = 5_000_000;
    for (let i = 0; i < TETO_RAJADA; i += 1) {
      const r = await despacharErroAuto({
        tipo: 'api',
        caminho: `/api/v1/rota-${i}`,
        status: 500,
        erro: new ErroApi(500, { codigo: `e_${i}`, mensagem: `falha ${i}` }),
      }, { ...stub, agora: t + i * 1000 });
      assert.equal(r.despachado, true);
    }
    const barradoRajada = await despacharErroAuto({
      tipo: 'api',
      caminho: '/api/v1/rota-extra',
      status: 500,
      erro: new ErroApi(500, { codigo: 'e_extra', mensagem: 'falha extra' }),
    }, { ...stub, agora: t + 5000 });
    assert.equal(barradoRajada.despachado, false);
    assert.equal(barradoRajada.motivo, 'rajada');

    // Completa até TETO_SESSAO avançando janelas de rajada
    for (let i = TETO_RAJADA; i < TETO_SESSAO; i += 1) {
      t += JANELA_RAJADA_MS + 1000;
      const r = await despacharErroAuto({
        tipo: 'api',
        caminho: `/api/v1/rota-${i}`,
        status: 500,
        erro: new ErroApi(500, { codigo: `e_${i}`, mensagem: `falha ${i}` }),
      }, { ...stub, agora: t });
      assert.equal(r.despachado, true);
    }
    const barradoSessao = await despacharErroAuto({
      tipo: 'api',
      caminho: '/api/v1/rota-11',
      status: 500,
      erro: new ErroApi(500, { codigo: 'e_11', mensagem: 'falha 11' }),
    }, { ...stub, agora: t + JANELA_RAJADA_MS + 5000 });
    assert.equal(barradoSessao.despachado, false);
    assert.equal(barradoSessao.motivo, 'teto_sessao');

    // Disjuntor quando POST /api/orq/itens falha
    zerarAutoErro();
    const falhando = {
      chamarFn: async () => { throw new Error('500 no despacho'); },
      avisarFn: () => {},
      podeDespachar: () => true,
    };
    const rFail = await despacharErroAuto({
      tipo: 'api',
      caminho: '/api/v1/quebrou',
      status: 500,
      erro: new ErroApi(500, { codigo: 'quebrou', mensagem: 'erro' }),
    }, { ...falhando, agora: 9_000_000 });
    assert.equal(rFail.despachado, false);
    assert.equal(rFail.motivo, 'falha_envio');
    const rPausado = await despacharErroAuto({
      tipo: 'api',
      caminho: '/api/v1/outro',
      status: 500,
      erro: new ErroApi(500, { codigo: 'outro', mensagem: 'erro' }),
    }, { ...stub, agora: 9_000_000 + 1000 });
    assert.equal(rPausado.despachado, false);
    assert.equal(rPausado.motivo, 'disjuntor');
    const rRetomado = await despacharErroAuto({
      tipo: 'api',
      caminho: '/api/v1/outro',
      status: 500,
      erro: new ErroApi(500, { codigo: 'outro', mensagem: 'erro' }),
    }, { ...stub, agora: 9_000_000 + DISJUNTOR_MS + 10 });
    assert.equal(rRetomado.despachado, true);
  });

  test('5. Redige segredos (Bearer, sk-, ghp_, JWT, query params) e neutraliza caracteres ocultos M-73', () => {
    const fakeAnt = `sk-ant-${'api03-1234567890abcdef'}`;
    const bruto = `Erro Bearer abc.def.ghi ${fakeAnt} ghp_ABCDEF1234567890 eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig token=secreto123\u200B\u202E`;
    const red = redigirSegredos(bruto);
    assert.doesNotMatch(red, /abc\.def\.ghi/);
    assert.doesNotMatch(red, new RegExp(fakeAnt.slice(0, 13)));
    assert.doesNotMatch(red, /ghp_ABCDEF/);
    assert.doesNotMatch(red, /eyJhbGciOi/);
    assert.doesNotMatch(red, /secreto123/);

    const prompt = montarPromptAutoErro({
      tipo: 'api',
      metodo: 'GET',
      caminho: '/api/v1/teste?token=naoMostrar',
      status: 500,
      codigo: 'interno',
      mensagem: bruto,
    });
    assert.doesNotMatch(prompt, /naoMostrar/);
    assert.doesNotMatch(prompt, /\u200B|\u202E/);
    assert.match(prompt, /\[U\+200B\]/);
    assert.match(prompt, /\[U\+202E\]/);
    assert.match(prompt, /\[REDIGIDO\]/);
  });

  test('6. Respeita somente_leitura / so_apps / deslogado e limpa estado em zerarAutoErro()', async () => {
    const stub = criarStub();
    estado.eu = null;
    const rDeslog = await despacharErroAuto({
      tipo: 'api',
      caminho: '/api/v1/x',
      status: 500,
      erro: new ErroApi(500, { codigo: 'interno', mensagem: 'falha' }),
    }, { chamarFn: stub.chamarFn, avisarFn: stub.avisarFn, agora: 1_000_000 });
    assert.equal(rDeslog.despachado, false);
    assert.equal(rDeslog.motivo, 'sem_permissao');

    estado.eu = { pessoa: 'bia', tipo_ator: 'pessoa', papel: 'membro', escopo_acesso: 'completo' };
    estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: true }];
    const rLeitura = await despacharErroAuto({
      tipo: 'api',
      caminho: '/api/v1/x',
      status: 500,
      erro: new ErroApi(500, { codigo: 'interno', mensagem: 'falha' }),
    }, { chamarFn: stub.chamarFn, avisarFn: stub.avisarFn, agora: 1_000_000 });
    assert.equal(rLeitura.despachado, false);
    estado.areas = [{ id: 'trabalho', nome: 'Trabalho' }];

    estado.eu = { pessoa: 'app', tipo_ator: 'pessoa', papel: 'membro', escopo_acesso: 'so_apps' };
    const rApps = await despacharErroAuto({
      tipo: 'api',
      caminho: '/api/v1/x',
      status: 500,
      erro: new ErroApi(500, { codigo: 'interno', mensagem: 'falha' }),
    }, { chamarFn: stub.chamarFn, avisarFn: stub.avisarFn, agora: 1_000_000 });
    assert.equal(rApps.despachado, false);

    // Após zerarAutoErro(), a mesma assinatura pode ser despachada de novo
    await despacharErroAuto({
      tipo: 'api',
      caminho: '/api/v1/zera',
      status: 500,
      erro: new ErroApi(500, { codigo: 'zera', mensagem: 'ok' }),
    }, { ...stub, agora: 1_000_000 });
    zerarAutoErro();
    const rPos = await despacharErroAuto({
      tipo: 'api',
      caminho: '/api/v1/zera',
      status: 500,
      erro: new ErroApi(500, { codigo: 'zera', mensagem: 'ok' }),
    }, { ...stub, agora: 1_001_000 });
    assert.equal(rPos.despachado, true);
    emitir('sessao-saindo');
  });

  test('7. Captura erros JS não tratados ignorando ResizeObserver, Script error, ErroApi e AbortError', () => {
    assert.equal(erroEhAcionavel({ tipo: 'js', mensagem: 'TypeError: x is undefined', stack: 'at fn (a.js:1:1)' }), true);
    assert.equal(erroEhAcionavel({ tipo: 'js', mensagem: 'ResizeObserver loop limit exceeded' }), false);
    assert.equal(erroEhAcionavel({ tipo: 'js', mensagem: 'Script error.' }), false);
    assert.equal(erroEhAcionavel({ tipo: 'js', mensagem: 'Aborted', erro: Object.assign(new Error('Aborted'), { name: 'AbortError' }) }), false);
    assert.equal(erroEhAcionavel({ tipo: 'js', mensagem: 'HTTP 500', erro: new ErroApi(500, { codigo: 'interno', mensagem: 'x' }) }), false);
    assert.equal(assinaturaErro({ tipo: 'js', mensagem: 'TypeError: boom' }), 'js:typeerror: boom');
  });

  test('8. Ignora 503 transitórios de nó/ciclo de vida (no_desconectado, servidor.desligando, servico.iniciando) e normaliza no-*', async () => {
    assert.equal(normalizarCaminho('/api/v1/nos/no-0G0bCwSIUt2PVpQk/sondar'), '/api/v1/nos/:id/sondar');
    const stub = criarStub();
    const transitorios = [
      { tipo: 'api', metodo: 'POST', caminho: '/api/v1/nos/no-0G0bCwSIUt2PVpQk/sondar', status: 503, erro: new ErroApi(503, { codigo: 'no_desconectado', mensagem: 'O nó não respondeu dentro do prazo.' }) },
      { tipo: 'tela', onde: 'Caixa', status: 503, codigo: 'no_desconectado', mensagem: 'O nó não está conectado agora.' },
      { tipo: 'api', metodo: 'GET', caminho: '/api/v1/nos', status: 503, erro: new ErroApi(503, { codigo: 'servidor.desligando', mensagem: 'O servidor está desligando.' }) },
      { tipo: 'api', metodo: 'GET', caminho: '/api/v1/nos', status: 503, erro: new ErroApi(503, { codigo: 'servico.iniciando', mensagem: 'Iniciando.' }) },
    ];
    for (const info of transitorios) {
      assert.equal(erroEhAcionavel(info), false);
      const r = await despacharErroAuto(info, { ...stub, agora: 1_000_000 });
      assert.equal(r.despachado, false);
      assert.equal(r.motivo, 'nao_acionavel');
    }
    assert.equal(stub.enviados.length, 0);
    // 503 de erro real (ex.: servidor.interno ou terminal.desabilitado) continua acionável
    assert.equal(erroEhAcionavel({ tipo: 'api', caminho: '/api/v1/x', status: 503, erro: new ErroApi(503, { codigo: 'servidor.interno', mensagem: 'falha' }) }), true);
  });

  test('9. Deduplica rajada simultânea entre abas (locks ifAvailable + BroadcastChannel)', async () => {
    const travasAtivas = new Set();
    const locks = {
      async request(nome, opts, cb) {
        if (opts && opts.ifAvailable && travasAtivas.has(nome)) {
          return cb(null);
        }
        travasAtivas.add(nome);
        try {
          return await cb({ name: nome });
        } finally {
          travasAtivas.delete(nome);
        }
      },
    };
    const mensagensCanal = [];
    const canalStub = { postMessage: (m) => mensagensCanal.push(m) };

    let liberar;
    const espera = new Promise((ok) => { liberar = ok; });
    const enviados = [];
    const chamarLento = async (url, opts) => {
      enviados.push({ url, opts });
      await espera;
      return { status: 201, dados: { id: 777 } };
    };
    const info = { tipo: 'api', metodo: 'GET', caminho: '/api/v1/falhou', status: 500, erro: new ErroApi(500, { codigo: 'interno', mensagem: 'boom' }) };

    // Simula aba A segurando a trava enquanto aba B tenta despachar a mesma assinatura no mesmo instante
    const pAbaA = despacharErroAuto(info, {
      chamarFn: chamarLento,
      avisarFn: () => {},
      podeDespachar: () => true,
      locks,
      canal: canalStub,
      agora: 5_000_000,
    });
    // Enquanto a trava está ocupada, simulamos outra aba (estado local limpo, mas mesma trava global)
    const travaOcupada = await locks.request(`corppane.auto-erro:${assinaturaErro(info).slice(0, 96)}`, { ifAvailable: true }, (t) => t);
    assert.equal(travaOcupada, null, 'trava deve estar ocupada pela aba A durante o POST');
    liberar();
    const rA = await pAbaA;
    assert.equal(rA.despachado, true);
    assert.equal(enviados.length, 1);
    assert.equal(mensagensCanal.length, 1);
    assert.equal(mensagensCanal[0].tipo, 'visto');
    assert.equal(mensagensCanal[0].assin, assinaturaErro(info));

    // Simula aba B recebendo aviso do BroadcastChannel antes do seu próprio erro
    zerarAutoErro();
    const origBC = globalThis.BroadcastChannel;
    const canais = [];
    globalThis.BroadcastChannel = class FakeBC {
      constructor(nome) { this.nome = nome; this.onmessage = null; canais.push(this); }
      postMessage(data) {
        for (const c of canais) if (c !== this && c.nome === this.nome && c.onmessage) c.onmessage({ data });
      }
      close() {}
    };
    try {
      const { ligarAutoErro, desligarAutoErro } = await import(js('lazy/auto-erro.js'));
      ligarAutoErro();
      const outraAba = new globalThis.BroadcastChannel('corppane.auto-erro');
      outraAba.postMessage(mensagensCanal[0]);
      const stubB = criarStub();
      const rB = await despacharErroAuto(info, { ...stubB, locks, agora: 5_000_000 + 2000 });
      assert.equal(rB.despachado, false);
      assert.equal(rB.motivo, 'cooldown');
      assert.equal(stubB.enviados.length, 0);

      // E se a trava recusar (outra aba em voo), devolve motivo outra_aba
      zerarAutoErro();
      const locksOcupado = { request: async (_n, _o, cb) => cb(null) };
      const rOutra = await despacharErroAuto(info, { ...stubB, locks: locksOcupado, agora: 6_000_000 });
      assert.equal(rOutra.despachado, false);
      assert.equal(rOutra.motivo, 'outra_aba');
      assert.equal(stubB.enviados.length, 0);
      desligarAutoErro();
    } finally {
      if (origBC === undefined) delete globalThis.BroadcastChannel;
      else globalThis.BroadcastChannel = origBC;
    }
  });

  test('10. VistaCaixa não dispara POST /api/v1/nos/:no/sondar em segundo plano; só sonda ao abrir Opções', async () => {
    const { instalarDomFalso } = await import('./dom-falso.mjs');
    const desfazerDom = instalarDomFalso();
    const origFetch = globalThis.fetch;
    const sondas = [];
    globalThis.fetch = async (url, opts = {}) => {
      const u = String(url);
      if (u.includes('/sondar')) sondas.push({ url: u, corpo: opts.body });
      if (u.includes('/estado')) {
        return {
          ok: true,
          status: 200,
          headers: new Headers({ 'content-type': 'application/json' }),
          json: async () => ({
            ok: true,
            resultado: {
              agentes: [{ agente: 'claude', instalado: true }],
              perfis: [{ nome: 'padrao', tipo: 'login', agente: 'claude' }],
              politica: { pastas_permitidas: ['/srv/trabalho'] },
            },
          }),
        };
      }
      return {
        ok: true,
        status: 200,
        headers: new Headers({ 'content-type': 'application/json' }),
        json: async () => ({ ok: true, resultado: { agente: 'claude', instalado: true, anuncio: { opcoes: [] } } }),
      };
    };
    try {
      const { VistaCaixa } = await import(js('caixa.js'));
      limparEstado();
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', papel: 'administrador', escopo_acesso: 'completo' };
      estado.areaAtiva = 'trabalho';
      estado.areas = [{ id: 'trabalho', nome: 'Trabalho' }];
      estado.nos = [{
        no: 'no-0G0bCwSIUt2PVpQk',
        dono: 'leo',
        estado_conexao: 'conectado',
        ultimo_estado: {
          agentes: [{ agente: 'claude', instalado: true }],
          perfis: [{ nome: 'padrao', tipo: 'login', agente: 'claude' }],
          politica: { pastas_permitidas: ['/srv/trabalho'] },
        },
      }];
      const raiz = document.createElement('section');
      const vc = new VistaCaixa(raiz, {});
      vc.render();
      // Em dom-falso, <select> não autoseleciona a 1ª <option> como o navegador real:
      // fixamos o agente selecionado ANTES dos eventos nos-lista para provar o bloqueio real.
      vc.selAgente.value = 'claude';
      emitir('nos-lista');
      emitir('nos-lista');
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(vc.selNo.value, 'no-0G0bCwSIUt2PVpQk');
      assert.equal(vc.selAgente.value, 'claude');
      assert.equal(sondas.length, 0, 'com Opções fechadas (inclusive em outras abas), nunca dispara sondar');

      // Ao abrir Opções explicitamente, dispara sondar 1 vez
      vc.btOpcoes.dispatch('click');
      await vc.n3aP; // a sonda mora no módulo sob demanda da Caixa (n3a-caixa.js)
      await new Promise((r) => setTimeout(r, 20));
      assert.equal(sondas.length, 1, 'ao abrir Opções, dispara sondar sob demanda');
      assert.match(sondas[0].url, /\/api\/v1\/nos\/no-0G0bCwSIUt2PVpQk\/sondar$/);
      vc.zerar();
    } finally {
      globalThis.fetch = origFetch;
      desfazerDom();
    }
  });

  test('11. Ignora falhas de import() dinâmico (Chrome, Firefox, Safari) sem abrir pedido e emite modulo-lazy (#105077)', async () => {
    const casosImport = [
      'Failed to fetch dynamically imported module: https://corppane.nerdofertas.com/ativos/89017a2e3d8a3a11/js/lazy/conexoes.js',
      'error loading dynamically imported module: https://corppane.nerdofertas.com/ativos/89017a2e3d8a3a11/js/lazy/conexoes.js',
      'Importing a module script failed.',
    ];
    for (const msg of casosImport) {
      assert.equal(ehErroImportModulo(msg), true, `deveria reconhecer: ${msg}`);
      assert.equal(ehErroImportModulo(new TypeError(msg)), true);
      assert.equal(erroEhAcionavel({ tipo: 'js', mensagem: msg }), false);
      assert.equal(erroEhAcionavel({ tipo: 'tela', mensagem: msg, status: 0 }), false);
    }
    assert.equal(ehErroImportModulo(new TypeError('Cannot read properties of undefined')), false);
    assert.equal(ehErroImportModulo(new SyntaxError('Unexpected token')), false);
    assert.equal(versaoAtivosDaAba('https://corppane.nerdofertas.com/ativos/89017a2e3d8a3a11/js/lazy/conexoes.js'), '89017a2e3d8a3a11');

    const eventos = [];
    const off = ouvir('modulo-lazy', (ev) => eventos.push(ev));
    const stub = criarStub();
    try {
      const r = await despacharErroAuto({
        tipo: 'js',
        mensagem: casosImport[0],
        erro: new TypeError(casosImport[0]),
      }, { ...stub, agora: 2_000_000 });
      assert.equal(r.despachado, false);
      assert.equal(r.motivo, 'nao_acionavel');
      assert.equal(stub.enviados.length, 0);
      assert.equal(eventos.length, 1);
    } finally {
      off();
    }
  });

  test('12. Para de despachar quando a aba está desatualizada (X-Versao-Ativos ou 409 auto_erro.cliente_desatualizado) sem abrir disjuntor', async () => {
    const stub = criarStub();
    const erroReal = { tipo: 'api', caminho: '/api/v1/x', status: 500, erro: new ErroApi(500, { codigo: 'interno', mensagem: 'boom' }) };

    // 1) Detecção proativa: versaoLocal !== versaoServidor
    const rAntiga = await despacharErroAuto(erroReal, {
      ...stub,
      agora: 3_000_000,
      versaoLocal: '89017a2e3d8a3a11',
      versaoServidor: '93cc5b4ab3ff50d9',
    });
    assert.equal(rAntiga.despachado, false);
    assert.equal(rAntiga.motivo, 'aba_desatualizada');
    assert.equal(stub.enviados.length, 0);

    // 2) Recusa 409 do servidor marca aba desatualizada sem disparar disjuntor
    zerarAutoErro();
    const avisos = [];
    const r409 = await despacharErroAuto(erroReal, {
      chamarFn: async () => { throw new ErroApi(409, { codigo: 'auto_erro.cliente_desatualizado', mensagem: 'Recarregue' }); },
      avisarFn: (m) => avisos.push(m),
      podeDespachar: () => true,
      agora: 4_000_000,
    });
    assert.equal(r409.despachado, false);
    assert.equal(r409.motivo, 'aba_desatualizada');
    assert.equal(avisos.length, 1);
    const rSeg = await despacharErroAuto(erroReal, { ...stub, agora: 4_001_000 });
    assert.equal(rSeg.motivo, 'aba_desatualizada', 'permanece travado até recarregar, sem motivo disjuntor');
  });

  test('13. tratarFalhaLazy e blocoErroN4 mostram ação Recarregar sem erro-tela; X-Versao-Ativos e modulo-lazy reexibem #faixa-atualizacao', async () => {
    const { instalarDomFalso } = await import('./dom-falso.mjs');
    const desfazerDom = instalarDomFalso();
    const origFetch = globalThis.fetch;
    const origLoc = globalThis.location;
    const errosTela = [];
    const offErro = ouvir('erro-tela', (e) => errosTela.push(e));
    let recargas = 0;
    globalThis.location = { pathname: '/config/agentes', search: '', hash: '', reload: () => { recargas += 1; } };
    try {
      const { tratarFalhaLazy } = await import(js('main.js'));
      const { blocoErroN4 } = await import(js('lazy/n4t-comum.js'));
      const pwa = await import(js('lazy/n3a-pwa.js'));
      const errImp = new TypeError('Failed to fetch dynamically imported module: https://corppane.nerdofertas.com/ativos/89017a2e3d8a3a11/js/lazy/conexoes.js');

      // 1) tratarFalhaLazy na vista desenha cartão com botão Recarregar e não lança
      const raiz = document.createElement('section');
      assert.equal(tratarFalhaLazy(errImp, raiz), null);
      const bt = raiz.querySelector('button');
      assert.ok(bt && /Recarregar/.test(bt.textContent));
      bt.dispatch('click');
      assert.equal(recargas, 1);
      // Erro que não é de import continua subindo
      assert.throws(() => tratarFalhaLazy(new TypeError('outro erro'), raiz), /outro erro/);

      // 2) blocoErroN4 para erro de import mostra Recarregar e não emite erro-tela
      const cardN4 = blocoErroN4(errImp, () => {});
      assert.equal(cardN4.getAttribute('data-estado'), 'atualizar');
      assert.equal(errosTela.length, 0);

      // 3) X-Versao-Ativos em qualquer resposta HTTP dispara aviso de versão nova e modulo-lazy reexibe mesmo após Depois
      estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', papel: 'administrador', escopo_acesso: 'completo' };
      const ws = document.createElement('div'); ws.id = 'workspace';
      const fg = document.createElement('div'); fg.id = 'faixa-global';
      ws.append(fg);
      const sc = document.createElement('script');
      sc.setAttribute('src', '/ativos/89017a2e3d8a3a11/js/main.js');
      document.documentElement.append(sc);
      document.body.append(ws);
      pwa.esconderAvisoVersaoNova(document);
      globalThis.fetch = async () => new Response(JSON.stringify({ ok: true }), {
        status: 200,
        headers: { 'content-type': 'application/json', 'x-versao-ativos': '93cc5b4ab3ff50d9' },
      });
      await chamar('/api/v1/nos');
      const faixa = document.getElementById('faixa-atualizacao');
      assert.ok(faixa && !faixa.hidden, 'X-Versao-Ativos deve mostrar #faixa-atualizacao imediatamente');
      assert.equal(faixa.getAttribute('data-versao-nova'), '93cc5b4ab3ff50d9');
      // Dispensar com Depois e depois falhar módulo lazy -> força banner voltar
      faixa.querySelector('[data-acao="dispensar-atualizacao"]').dispatch('click');
      assert.equal(faixa.hidden, true);
      await pwa.tratarModuloLazyFalhou({ erro: errImp, doc: document });
      assert.equal(faixa.hidden, false, 'falha de módulo lazy deve reexibir #faixa-atualizacao mesmo após Depois');
      pwa.esconderAvisoVersaoNova(document);
      ws.remove();
      sc.remove();
    } finally {
      aoVersaoAtivos(null);
      offErro();
      globalThis.fetch = origFetch;
      if (origLoc === undefined) delete globalThis.location;
      else globalThis.location = origLoc;
      desfazerDom();
    }
  });

  test('14. Integridade estática: todos os imports relativos (estáticos e dinâmicos) de ativos/js/ existem no disco', () => {
    const arqs = [];
    const andar = (d) => {
      for (const nome of readdirSync(d).sort()) {
        const c = join(d, nome);
        if (statSync(c).isDirectory()) andar(c);
        else if (nome.endsWith('.js') || nome.endsWith('.mjs')) arqs.push(c);
      }
    };
    andar(JS_RAIZ);
    assert.ok(arqs.length >= 20, 'esperava arquivos JS no portal');
    const faltando = [];
    const reSpec = /(?:from\s+|import\s*\(\s*)['"](\.[^'"]+)['"]/g;
    for (const arq of arqs) {
      const cod = readFileSync(arq, 'utf8');
      for (const m of cod.matchAll(reSpec)) {
        const alvo = resolve(dirname(arq), m[1]);
        if (!existsSync(alvo)) faltando.push(`${arq} -> ${m[1]}`);
      }
    }
    assert.deepEqual(faltando, [], `módulos referenciados inexistentes:\n${faltando.join('\n')}`);
  });

  // #105493: a carteira cripto Phantom (evmAsk.js) tenta redefinir `window.ethereum`, que outra
  // carteira já fixou, e o erro dela caía no ouvinte global da página e abria pedido de correção.
  const EXT_CARTEIRA = 'chrome-extension://bfnaelmomeimhlpmgjnjophhpkkoljpa/evmAsk.js';
  const PILHA_CARTEIRA = [
    'TypeError: Cannot redefine property: ethereum',
    '    at Object.defineProperty (<anonymous>)',
    `    at t.inject (${EXT_CARTEIRA}:76:5259)`,
    `    at window.addEventListener.once (${EXT_CARTEIRA}:76:9179)`,
  ].join('\n');
  const NOSSO_JS = 'https://corppane.nerdofertas.com/ativos/89017a2e3d8a3a11/js/lazy/n3a-conversa.js';

  test('15. Ignora erro JS lançado por extensão do navegador (carteira em window.ethereum) e mantém o erro do CorpPane (#105493)', async () => {
    const carteira = {
      tipo: 'js',
      mensagem: 'Uncaught TypeError: Cannot redefine property: ethereum',
      arquivo: EXT_CARTEIRA,
      stack: PILHA_CARTEIRA,
    };
    assert.equal(urlOrigemDaPilha(PILHA_CARTEIRA), `${EXT_CARTEIRA}:76:5259`, 'pula a mensagem e o quadro nativo');
    assert.equal(origemEhExtensao(EXT_CARTEIRA, PILHA_CARTEIRA), true);
    assert.equal(erroEhAcionavel(carteira), false);
    // Só a pilha (unhandledrejection não traz arquivo) ou só o arquivo (throw sem Error)
    assert.equal(erroEhAcionavel({ ...carteira, arquivo: '' }), false);
    assert.equal(erroEhAcionavel({ ...carteira, stack: '' }), false);
    // Firefox, Safari (URL própria e mascarada) e Edge antigo
    const outrosNavegadores = [
      {
        arquivo: 'moz-extension://0b5e3c1d-2f4a-4b6c-8d9e-1a2b3c4d5e6f/inpage.js',
        stack: 'inject@moz-extension://0b5e3c1d-2f4a-4b6c-8d9e-1a2b3c4d5e6f/inpage.js:1:2045\n@moz-extension://0b5e3c1d-2f4a-4b6c-8d9e-1a2b3c4d5e6f/inpage.js:1:9000\n',
      },
      { arquivo: '', stack: 'defineProperty@[native code]\ninject@safari-web-extension://4A1B2C3D-0000-1111-2222-333344445555/evmAsk.js:76:5259' },
      { arquivo: 'webkit-masked-url://hidden/', stack: 'inject@webkit-masked-url://hidden/:76:5259' },
      { arquivo: 'ms-browser-extension://abc/inpage.js', stack: '' },
    ];
    for (const o of outrosNavegadores) {
      assert.equal(erroEhAcionavel({ tipo: 'js', mensagem: 'TypeError: Cannot redefine property: ethereum', ...o }), false, JSON.stringify(o));
    }

    // Lançado no nosso código: extensão só mais abaixo na pilha, URL de extensão só na mensagem,
    // arquivo e pilha discordando ou sem origem nenhuma continuam acionáveis.
    const nossos = [
      { arquivo: NOSSO_JS, stack: `TypeError: x is undefined\n    at abrir (${NOSSO_JS}:10:5)\n    at chrome-extension://abcdefghijklmnopabcdefghijklmnop/wrapper.js:1:1` },
      { arquivo: '', stack: `Error: falhou ao ler chrome-extension://abc/x.js (modulo@2)\n    at ler (${NOSSO_JS}:3:7)` },
      { arquivo: NOSSO_JS, stack: 'TypeError: x is undefined\n    at chrome-extension://abc/wrapper.js:1:1' },
      { arquivo: '', stack: `abrir@${NOSSO_JS}:10:5\n@moz-extension://abc/inpage.js:1:1` },
      { arquivo: '', stack: '' },
    ];
    for (const o of nossos) {
      assert.equal(erroEhAcionavel({ tipo: 'js', mensagem: 'TypeError: x is undefined', ...o }), true, JSON.stringify(o));
    }
    assert.equal(urlOrigemDaPilha(`Error: falhou ao ler chrome-extension://abc/x.js\n    at ler (${NOSSO_JS}:3:7)`), `${NOSSO_JS}:3:7`);

    const stub = criarStub();
    const r = await despacharErroAuto(carteira, { ...stub, agora: 7_000_000 });
    assert.equal(r.despachado, false);
    assert.equal(r.motivo, 'nao_acionavel');
    assert.equal(stub.enviados.length, 0);
  });

  test('16. O ouvinte global leva o arquivo do evento error: erro de extensão não abre pedido, o do CorpPane abre (#105493)', async () => {
    const origWindow = globalThis.window;
    const origFetch = globalThis.fetch;
    const origBC = globalThis.BroadcastChannel;
    const ouvintes = {};
    const posts = [];
    globalThis.window = {
      addEventListener: (tipo, fn) => { ouvintes[tipo] = fn; },
      removeEventListener: (tipo, fn) => { if (ouvintes[tipo] === fn) delete ouvintes[tipo]; },
    };
    globalThis.BroadcastChannel = class { postMessage() {} close() {} };
    globalThis.fetch = async (url, opts) => {
      posts.push({ url, opts });
      return new Response(JSON.stringify({ ok: true, dados: { id: 4242 } }), {
        status: 201,
        headers: { 'content-type': 'application/json' },
      });
    };
    estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', papel: 'administrador', escopo_acesso: 'completo' };
    const { ligarAutoErro, desligarAutoErro } = await import(js('lazy/auto-erro.js'));
    const esperar = () => new Promise((ok) => setTimeout(ok, 0));
    try {
      ligarAutoErro();
      assert.equal(typeof ouvintes.error, 'function');
      assert.equal(typeof ouvintes.unhandledrejection, 'function');

      const errExt = new TypeError('Cannot redefine property: ethereum');
      errExt.stack = PILHA_CARTEIRA;
      ouvintes.error({ message: 'Uncaught TypeError: Cannot redefine property: ethereum', filename: EXT_CARTEIRA, lineno: 76, colno: 5259, error: errExt });
      // Sem o objeto do erro (o navegador nem sempre entrega): o arquivo do evento basta.
      ouvintes.error({ message: 'Uncaught TypeError: Cannot redefine property: solana', filename: EXT_CARTEIRA, lineno: 76, colno: 9179, error: null });
      ouvintes.unhandledrejection({ reason: errExt });
      for (let i = 0; i < 20; i += 1) await esperar();
      assert.equal(posts.length, 0, 'erro de extensão não pode abrir pedido');

      const errNosso = new TypeError("Cannot read properties of undefined (reading 'id')");
      errNosso.stack = `TypeError: ${errNosso.message}\n    at abrir (${NOSSO_JS}:10:5)`;
      ouvintes.error({ message: `Uncaught ${errNosso.message}`, filename: NOSSO_JS, lineno: 10, colno: 5, error: errNosso });
      for (let i = 0; i < 20 && posts.length === 0; i += 1) await esperar();
      assert.equal(posts.length, 1, 'erro do CorpPane continua abrindo pedido');
      assert.equal(posts[0].url, '/api/orq/itens');
      assert.match(String(posts[0].opts.body), /reading 'id'/);
    } finally {
      desligarAutoErro();
      estado.eu = null;
      if (origWindow === undefined) delete globalThis.window;
      else globalThis.window = origWindow;
      if (origBC === undefined) delete globalThis.BroadcastChannel;
      else globalThis.BroadcastChannel = origBC;
      globalThis.fetch = origFetch;
    }
  });
});
