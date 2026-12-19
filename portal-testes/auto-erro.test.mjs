import { test, describe, beforeEach } from 'node:test';
import assert from 'node:assert/strict';

const js = (p) => `../crates/servico/web/ativos/js/${p}`;

const { ErroApi } = await import(js('api.js'));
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
} = await import(js('lazy/auto-erro.js'));
const { estado, emitir, limparEstado } = await import(js('estado.js'));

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
});
