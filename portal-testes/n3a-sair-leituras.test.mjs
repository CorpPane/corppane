// Sair × leituras: no e2e-n1, 1 rodada em 9 caiu no passo 6 com "401 POST /api/v1/leituras".
// O sair fecha a conversa (que manda a leitura da sessão em keepalive) e logo faz o POST /sessao-web/sair;
// sob carga o servidor atendia o sair primeiro e a leitura voltava 401. Aqui a ordem é forçada com um
// fetch falso que segura a resposta: leitura em voo, sair, resposta 401 → nenhum erro, nenhum 401 para a
// tela e nenhum envio depois do sair. Um 401 de verdade fora do sair continua indo para a tela de acesso.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';

const JS = new URL('../crates/servico/web/ativos/js/', import.meta.url);
const lei = await import(new URL('lazy/n3a-leituras.js', JS));
const conv = await import(new URL('lazy/n3a-conversa.js', JS));
const { estado, emitir } = await import(new URL('estado.js', JS));
const api = await import(new URL('api.js', JS));

/** fetch falso: cada POST /api/v1/leituras fica pendurado até `soltar(status)`; abortar rejeita como o fetch real. */
function fetchSeguro() {
  const pedidos = [];
  const f = (u, o = {}) => {
    const p = { url: String(u), corpo: o.body ? JSON.parse(o.body) : null, sinal: o.signal || null, keepalive: !!o.keepalive };
    pedidos.push(p);
    return new Promise((ok, falha) => {
      const abortar = () => falha(Object.assign(new Error('abortado'), { name: 'AbortError' }));
      if (p.sinal && p.sinal.aborted) return abortar();
      if (p.sinal) p.sinal.addEventListener('abort', abortar, { once: true });
      p.soltar = (status) => ok(new Response(JSON.stringify(status === 401 ? { ok: false, erro: { codigo: 'sessao.invalida', mensagem: 'Sessão encerrada.' } } : { ok: true }), { status, headers: { 'Content-Type': 'application/json' } }));
    });
  };
  return { f, pedidos };
}

test('sair com leitura em voo: aborta, a resposta 401 não conta como erro e nada sai depois do sair', async () => {
  const fetchOrig = globalThis.fetch;
  const { f, pedidos } = fetchSeguro();
  globalThis.fetch = f;
  let telas401 = 0;
  api.aoReceber401(() => { telas401++; });
  try {
    lei.esquecerLeituras();
    estado.eu = { pessoa: 'ana', tipo_ator: 'pessoa' };
    // duas leituras em voo: a normal (chamar, trata 401) e a keepalive (esconder a aba)
    const normal = lei.marcarLeitura('sessao', 's1', 'g1:5');
    const cru = lei.marcarLeitura('sessao', 's2', 'g1:5', { cru: true });
    assert.equal(pedidos.length, 2);
    assert.ok(pedidos.every((p) => p.sinal && !p.sinal.aborted), 'em voo, com sinal');
    assert.ok(pedidos[1].keepalive);

    // o main emite isto no começo de encerrarSessaoNaTela, antes de fechar a conversa e do POST de sair
    emitir('sessao-saindo');
    assert.ok(pedidos.every((p) => p.sinal.aborted), 'o sair aborta as leituras em voo');
    // o servidor responderia 401 depois do sair: chega tarde, o fetch já foi abortado
    for (const p of pedidos) p.soltar(401);
    assert.equal(await normal, false, 'leitura abortada não lança');
    assert.equal(await cru, true, 'a keepalive engole o aborto como antes');
    assert.equal(telas401, 0, 'nenhum 401 chega à tela');

    // durante o sair (estado.eu ainda é a pessoa que sai): fechar a conversa não manda leitura
    const c = { sessao: 's3', ultimoCursor: 'g1:9', raiz: { isConnected: false, hidden: false, closest: () => null } };
    conv.marcarSessaoVista(c, { motivo: 'sair' });
    assert.equal(await lei.marcarLeitura('sessao', 's4', 'g1:9'), false);
    assert.equal(await lei.marcarLeitura('aviso', 'a1'), false);
    // depois do limparEstado (sem pessoa) também não
    estado.eu = null;
    assert.equal(await lei.marcarLeitura('sessao', 's5', 'g1:9'), false);
    assert.equal(pedidos.length, 2, 'nenhum envio depois do sair');

    // novo entrar (outro estado.eu): volta a mandar
    estado.eu = { pessoa: 'ana', tipo_ator: 'pessoa' };
    const volta = lei.marcarLeitura('sessao', 's6', 'g1:9');
    assert.equal(pedidos.length, 3);
    pedidos[2].soltar(200);
    assert.equal(await volta, true);
  } finally {
    globalThis.fetch = fetchOrig;
    api.aoReceber401(() => {});
    estado.eu = null;
  }
});

test('401 de verdade fora do sair continua levando à tela de acesso', async () => {
  const fetchOrig = globalThis.fetch;
  const { f, pedidos } = fetchSeguro();
  globalThis.fetch = f;
  let telas401 = 0;
  api.aoReceber401(() => { telas401++; });
  try {
    lei.esquecerLeituras();
    estado.eu = { pessoa: 'bia', tipo_ator: 'pessoa' };
    const p = lei.marcarLeitura('sessao', 'x1', 'g1:3');
    pedidos[0].soltar(401);
    await assert.rejects(p, (e) => e.status === 401);
    assert.equal(telas401, 1, 'aoNaoAutenticado chamado');
  } finally {
    globalThis.fetch = fetchOrig;
    api.aoReceber401(() => {});
    estado.eu = null;
  }
});

test('main: sair para as leituras antes de fechar a conversa e antes do POST de sair', () => {
  const m = readFileSync(new URL('main.js', JS), 'utf8');
  const enc = m.slice(m.indexOf('function encerrarSessaoNaTela()'));
  const iSaindo = enc.indexOf("emitir('sessao-saindo')");
  assert.ok(iSaindo > 0 && iSaindo < enc.indexOf('fecharSessao(false, false)'), 'sessao-saindo antes de fechar a conversa');
  const s = m.slice(m.indexOf('async function sair()'));
  assert.ok(s.indexOf('encerrarSessaoNaTela()') < s.indexOf('api.sair()'), 'encerrar antes do POST de sair');
});
