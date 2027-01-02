// Suíte Node pura das telas N4 (Apps, Conexões, Configurações, Rede).
// Rodar: node --test portal-testes/n4t-unidade.test.mjs
// Cobre: rotas e deep links (TW-33, TW-36, TW-58), seções por perfil (W-73, TW-61), regras puras
// (C10-14 URL de login, C11-21.2 Nível 3 de bloqueio, relato sanitizado W-71), mundo simulado N4
// (matriz de papéis, 202 + desafio), orçamento lazy ≤ 60 KiB (TW-40) e auditoria estática P10.

import { test, describe } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, readdirSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { WEB, medirModulosLazy, auditar, ORCAMENTO_LAZY_KIB } from './medir.mjs';
import { MundoN4, PERFIS, ehRotaN4, conferirEsquema, CAMPOS_ALVO_AG, FORA_DO_ESQUEMA_CONHECIDO, conferirResposta, chaveMeta, cofreMeta, ROTAS_SEM_SERVIDOR } from './n4t-mundo.mjs';
import { instalarDomFalso } from './dom-falso.mjs';
import { conferirResposta as respostaNoEsquema, conferirCorpo } from './n3a-contrato.mjs';

const js = (f) => join(WEB, 'ativos', 'js', f);
const jsUrl = (f) => pathToFileURL(js(f)).href;
const N4 = ['apps-ext.js', 'conexoes.js', 'config.js', ...readdirSync(join(WEB, 'ativos', 'js', 'lazy')).filter((f) => f.startsWith('n4t-'))];

function comEu(E, eu, fn) {
  const antes = E.estado.eu;
  E.estado.eu = eu;
  try { return fn(); } finally { E.estado.eu = antes; }
}

describe('N4 rotas e seções', () => {
  test('TW-33/36/58: deep links de Apps, Conexões e Rede por máquina', async () => {
    const { rotaAtual, SECOES_CONFIG_URL } = await import(jsUrl('main.js'));
    const { SECOES_CONFIG } = await import(jsUrl('lazy/config.js'));
    assert.deepEqual(SECOES_CONFIG_URL, SECOES_CONFIG.map((x) => x[0]));
    const casos = {
      // A subvista crua vai para o lazy (apps-ext.js: internos → apps; conexoes.js: RE_NO e lista fechada).
      '/apps/internos': { vista: 'apps', subvista: 'internos' },
      '/apps/publicados': { vista: 'apps', subvista: 'publicados' },
      '/apps/habilidades': { vista: 'apps', subvista: 'habilidades' },
      '/conexoes/conectores': { vista: 'conexoes', subvista: 'conectores' },
      '/conexoes/integracoes': { vista: 'conexoes', subvista: 'integracoes' },
      '/conexoes/navegadores': { vista: 'conexoes', subvista: 'navegadores' },
      '/conexoes/chaves': { vista: 'conexoes', subvista: 'chaves' },
      '/conexoes/maquinas': { vista: 'conexoes', subvista: 'maquinas' }, // atalho: conexoes.js abre Servidores
      '/conexoes': { vista: 'conexoes', subvista: 'servidores' },
      '/nos': { vista: 'conexoes', subvista: 'servidores' },
      '/conexoes/servidores': { vista: 'conexoes', subvista: 'servidores' },
      '/conexoes/servidores/parear': { vista: 'conexoes', subvista: 'parear' },
      '/conexoes/maquinas/no-estacao/rede': { vista: 'conexoes', subvista: 'rede:no-estacao' },
      '/config/rede': { vista: 'config', subvista: 'rede' },
      '/config/meu-uso-rede': { vista: 'config', subvista: 'meu-uso-rede' },
      '/config/agentes': { vista: 'config', subvista: 'agentes' },
      '/apps': { vista: 'apps', subvista: 'apps' },
      '/publicados': { vista: 'apps', subvista: 'publicados' },
      // O nó só se valida em conexoes.js (RE_NO): '.'/'..' caem em Servidores lá.
      '/conexoes/maquinas/../rede': { vista: 'conexoes', subvista: 'rede:..' },
      '/conexoes/maquinas/a/b/rede': { vista: 'caixa' },
      '/conexoes/loja': { vista: 'conexoes', subvista: 'loja' },
      '/config/nao-existe': { vista: 'caixa' },
    };
    const orig = globalThis.location;
    try {
      for (const [p, esperado] of Object.entries(casos)) {
        globalThis.location = { pathname: p };
        assert.deepEqual(rotaAtual(), esperado, p);
      }
    } finally {
      if (orig === undefined) delete globalThis.location; else globalThis.location = orig;
    }
  });

  test('W-67: nó inválido na URL de rede cai em Servidores (RE_NO de conexoes.js; #3991)', async () => {
    const { rotaSubvistaConexoes } = await import(jsUrl('lazy/conexoes.js'));
    assert.equal(rotaSubvistaConexoes('rede:..'), '/conexoes/servidores');
    assert.equal(rotaSubvistaConexoes('rede:.'), '/conexoes/servidores');
    assert.equal(rotaSubvistaConexoes('rede:no-estacao'), '/conexoes/maquinas/no-estacao/rede');
    assert.equal(rotaSubvistaConexoes('loja'), '/conexoes/servidores', 'subvista desconhecida cai em Servidores');
    assert.equal(rotaSubvistaConexoes('maquinas'), '/conexoes/servidores', 'Máquinas virou atalho de Servidores');
    assert.equal(rotaSubvistaConexoes('parear'), '/conexoes/servidores/parear');
    const { ROTA_SUBVISTA_APPS } = await import(jsUrl('lazy/apps-ext.js'));
    assert.equal(ROTA_SUBVISTA_APPS.apps, '/apps/internos');
  });

  test('W-73 / TW-61: cada perfil vê só as seções dele', async () => {
    const E = await import(jsUrl('estado.js'));
    const { SECOES_CONFIG, secaoVisivel } = await import(jsUrl('lazy/config.js'));
    const ver = (eu) => comEu(E, eu, () => SECOES_CONFIG.map((x) => x[0]).filter(secaoVisivel));
    const admin = ver({ pessoa: 'ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' });
    const membro = ver({ pessoa: 'bia', papel: 'usuario', tipo_ator: 'pessoa', escopo_acesso: 'completo' });
    const soApps = ver({ pessoa: 'bia', papel: 'usuario', tipo_ator: 'pessoa', escopo_acesso: 'so_apps' });
    const servico = ver({ pessoa: 'robo', papel: 'administrador', tipo_ator: 'servico', escopo_acesso: 'completo' });
    for (const s of ['pessoas', 'instalacao', 'rede', 'agentes']) assert.ok(admin.includes(s), `admin vê ${s}`);
    assert.ok(!admin.includes('meu-uso-rede'), 'admin usa Rede e firewall, não Meu uso');
    for (const s of ['pessoas', 'instalacao', 'rede']) assert.ok(!membro.includes(s), `membro não vê ${s}`);
    assert.ok(membro.includes('meu-uso-rede') && membro.includes('agentes'));
    for (const s of ['rede', 'meu-uso-rede', 'agentes', 'pessoas', 'trabalho', 'empresa']) assert.ok(!soApps.includes(s), `so_apps não vê ${s}`);
    for (const s of ['rede', 'meu-uso-rede', 'agentes', 'pessoas']) assert.ok(!servico.includes(s), `conta de serviço não vê ${s}`);
    for (const p of [admin, membro, soApps, servico]) assert.ok(p.includes('conta') && p.includes('aparencia'));
  });

  test('podeVerRede / podeVerAgentes recusam so_apps e serviço', async () => {
    const E = await import(jsUrl('estado.js'));
    const R = await import(jsUrl('lazy/n4t-rede.js'));
    const A = await import(jsUrl('lazy/n4t-config-agentes.js'));
    const casos = [
      [{ papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' }, true, true],
      [{ papel: 'usuario', tipo_ator: 'pessoa', escopo_acesso: 'completo' }, true, false],
      [{ papel: 'usuario', tipo_ator: 'pessoa', escopo_acesso: 'so_apps' }, false, false],
      [{ papel: 'administrador', tipo_ator: 'servico', escopo_acesso: 'completo' }, false, false],
    ];
    for (const [eu, ver, admin] of casos) {
      comEu(E, eu, () => {
        assert.equal(R.podeVerRede(), ver, JSON.stringify(eu));
        assert.equal(A.podeVerAgentes(), ver);
        assert.equal(R.souAdminRede(), admin);
      });
    }
    comEu(E, null, () => assert.equal(R.podeVerRede(), false));
  });
});

describe('N4 regras puras', () => {
  test('C10-14: link de login só https, sem credencial e no host validado', async () => {
    const { urlLoginSegura } = await import(jsUrl('lazy/n4t-config-agentes.js'));
    assert.equal(urlLoginSegura('https://claude.ai/oauth?x=1', 'claude.ai'), 'https://claude.ai/oauth?x=1');
    assert.equal(urlLoginSegura('http://claude.ai/oauth', 'claude.ai'), null);
    assert.equal(urlLoginSegura('javascript:alert(1)', null), null);
    assert.equal(urlLoginSegura('https://claude.ai.mal.example/x', 'claude.ai'), null);
    assert.equal(urlLoginSegura('https://u:p@claude.ai/x', 'claude.ai'), null);
    assert.equal(urlLoginSegura('nada', 'claude.ai'), null);
  });

  test('C11-21.2: bloqueio amplo, longo, permanente ou privado pede Nível 3', async () => {
    const { bloqueioPedeNivel3 } = await import(jsUrl('lazy/n4t-rede.js'));
    assert.equal(bloqueioPedeNivel3('192.0.2.9/32', 1), false);
    assert.equal(bloqueioPedeNivel3('192.0.2.0/24', 7), false);
    assert.equal(bloqueioPedeNivel3('192.0.0.0/16', 1), true, 'amplo');
    assert.equal(bloqueioPedeNivel3('192.0.2.9/32', 8), true, 'mais de 7 dias');
    assert.equal(bloqueioPedeNivel3('192.0.2.9/32', 0), true, 'permanente');
    assert.equal(bloqueioPedeNivel3('10.1.2.3/32', 1), true, 'privado');
    assert.equal(bloqueioPedeNivel3('2001:db8::/48', 1), false);
    assert.equal(bloqueioPedeNivel3('2001:db8::/32', 1), true);
    const { diasRestantes } = await import(jsUrl('lazy/n4t-rede.js'));
    const agora = Math.floor(Date.now() / 1000);
    assert.equal(diasRestantes(undefined), 0, 'sem expira_em = permanente');
    assert.equal(diasRestantes(agora + 3600), 1);
    assert.equal(diasRestantes(agora + 10 * 86400), 10);
    assert.equal(bloqueioPedeNivel3('192.0.2.9/32', diasRestantes(agora + 10 * 86400)), true, 'desbloquear bloqueio de >7 dias pede N3');
    assert.equal(bloqueioPedeNivel3('192.0.2.9/32', diasRestantes(null)), true, 'desbloquear permanente pede N3');
  });

  test('segmentos: false ou null (cancelou/falhou), direto ou em Promise, volta a seleção', async () => {
    const des = instalarDomFalso();
    try {
      const { segmentos } = await import(jsUrl('lazy/n4t-comum.js'));
      const sel = (g) => g.querySelector('[aria-checked="true"]').getAttribute('data-valor');
      for (const r of [false, null, Promise.resolve(null), Promise.resolve(false)]) {
        const g = segmentos('x', [['a', 'A'], ['b', 'B']], 'a', () => r);
        g.querySelector('[data-valor="b"]').dispatch('click');
        await new Promise((ok) => setTimeout(ok, 0));
        assert.equal(sel(g), 'a', String(r));
      }
      for (const r of [undefined, true, Promise.resolve({})]) {
        const g = segmentos('x', [['a', 'A'], ['b', 'B']], 'a', () => r);
        g.querySelector('[data-valor="b"]').dispatch('click');
        await new Promise((ok) => setTimeout(ok, 0));
        assert.equal(sel(g), 'b', String(r));
      }
    } finally { des(); }
  });

  test('W-71: relato sai sem segredo, e-mail nem caminho pessoal', async () => {
    const { sanitizarRelato } = await import(jsUrl('lazy/n4t-config-b.js'));
    const t = sanitizarRelato([
      'Authorization: Bearer abcdefghijklmnop1234',
      'chave sk-ant-api03-AAAAAAAAAAAAAAAAAAAA',
      'jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJl',
      'mail ana@empresa.com', 'arquivo /home/ana/projeto e C:\\Users\\Ana\\x',
      '-----BEGIN PRIVATE KEY-----\nMIIabc\n-----END PRIVATE KEY-----',
      'url https://x.teste/?token=segredo123&a=1',
    ].join('\n'));
    for (const ruim of ['abcdefghijklmnop1234', 'sk-ant-api03', 'eyJhbGci', 'ana@empresa.com', '/home/ana', 'Users\\Ana', 'MIIabc', 'segredo123']) assert.ok(!t.includes(ruim), `vazou ${ruim}`);
    assert.ok(t.includes('/home/~') && t.includes('&a=1'));
  });

  test('W-71: atalhos e licenças batem com o que existe', async () => {
    const { ATALHOS, LICENCAS } = await import(jsUrl('lazy/n4t-config-b.js'));
    assert.ok(ATALHOS.length >= 10);
    const main = readFileSync(js('main.js'), 'utf8');
    assert.match(main, /key === 'k'|'k'/i, 'Ctrl+K existe no main');
    for (const [, spdx, caminho] of LICENCAS) {
      assert.equal(spdx, 'OFL-1.1');
      assert.ok(readFileSync(join(WEB, caminho.replace(/^\//, '')), 'utf8').length > 100, caminho);
    }
  });
});

describe('N4 mundo simulado', () => {
  test('matriz de papéis: so_apps e serviço barrados em rede e agentes; membro 403 em config/rede', () => {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    for (const perfil of ['so_apps', 'servico']) {
      m.perfil = perfil;
      for (const c of ['/api/v1/rede/estado', '/api/v1/rede/uso', '/api/v1/config/rede', '/api/v1/config/agentes/contas']) {
        assert.equal(m.responderN4({ metodo: 'GET', caminho: c, busca: '', corpo: {} }).status, 403, `${perfil} ${c}`);
      }
    }
    m.perfil = 'membro';
    assert.equal(m.responderN4({ metodo: 'GET', caminho: '/api/v1/config/rede/portas', busca: '', corpo: {} }).status, 403);
    const uso = m.responderN4({ metodo: 'GET', caminho: '/api/v1/rede/uso', busca: 'janela=24h', corpo: {} });
    assert.equal(uso.status, 200);
    assert.ok(!JSON.stringify(uso.json).includes('"outros"'), 'membro não vê a linha outros');
    assert.ok(ehRotaN4('/api/v1/config/rede') && !ehRotaN4('/api/v1/sessoes'));
    assert.deepEqual(Object.keys(PERFIS).sort(), ['admin', 'membro', 'servico', 'so_apps']);
  });

  test('pedidos de navegador (fora do contrato) dão 404 como o Rust e reprovam o Playwright; os de conector são atendidos (c7_conectores.rs)', () => {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    m.perfil = 'admin';
    const fora = [
      ['GET', '/api/v1/conexoes/navegadores/pedidos'],
      ['POST', '/api/v1/conexoes/navegadores/pedidos/p1/dispensar'],
    ];
    for (const [metodo, caminho] of fora) {
      const r = m.responderN4({ metodo, caminho, busca: '', corpo: {} });
      assert.equal(r.status, 404, `${metodo} ${caminho}`);
      assert.equal(r.json.erro.codigo, 'recurso.nao_encontrado');
    }
    assert.equal(m.divergencias.length, fora.length, 'cada chamada fica anotada para o Playwright reprovar');
    // o que está no contrato segue atendido
    assert.equal(m.responderN4({ metodo: 'GET', caminho: '/api/v1/conexoes/chaves/pedidos', busca: '', corpo: {} }).status, 200);
    assert.equal(m.responderN4({ metodo: 'GET', caminho: '/api/v1/conexoes/conectores/pedidos', busca: '', corpo: {} }).status, 200);
    assert.equal(m.divergencias.length, fora.length);
  });

  test('Conexões não chama pedidos de navegador (fora do contrato) e lista os de conector (Leo #3769)', () => {
    const fonte = readFileSync(join(WEB, 'ativos', 'js', 'lazy', 'n4t-conexoes.js'), 'utf8');
    assert.doesNotMatch(fonte, /['`]\/api\/v1\/conexoes\/navegadores\/pedidos/, 'nenhuma chamada a /navegadores/pedidos');
    assert.match(fonte, /'\/api\/v1\/conexoes\/conectores\/pedidos'/, 'Conectores lista os pedidos do c7_conectores.rs');
    assert.match(fonte, /'\/api\/v1\/conexoes\/chaves\/pedidos'/, 'Chaves segue com a lista do contrato');
  });

  test('porta proibida 422; alteração aberta exige token e prova quando a gestão muda', () => {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    m.perfil = 'admin';
    const des = (acao_codigo = 'teste', alvo = {}) => {
      const id = m.responderN4({ metodo: 'POST', caminho: '/api/v1/auth/nivel3/desafios', busca: '', corpo: { acao_codigo, alvo } }).json.desafio_id;
      const conf = (corpo) => m.responderN4({ metodo: 'POST', caminho: `/api/v1/auth/nivel3/desafios/${id}/confirmar`, busca: '', corpo });
      assert.equal(conf({ metodo: 'senha_totp', senha: 'x', codigo_totp: '123456' }).status, 403, 'Nível 3 recusa senha+código');
      assert.equal(conf({ passkey: { id: 'c' } }).status, 400, 'formato antigo do cliente: campo desconhecido');
      const { challenge } = conf({ metodo: 'passkey' }).json.opcoes_webauthn;
      const b64 = (t) => Buffer.from(t).toString('base64url');
      assert.equal(conf({ metodo: 'passkey', resposta_webauthn: { credentialIdB64url: b64('c'), clientDataJsonB64url: b64(JSON.stringify({ type: 'webauthn.get', challenge })), authenticatorDataB64url: b64('a'), signatureB64url: b64('s') } }).status, 200);
      return id;
    };
    assert.equal(m.responderN4({ metodo: 'POST', caminho: '/api/v1/config/rede/portas', busca: '', corpo: { porta_inicio: 8080, proto: 'tcp', acao: 'abrir' } }).status, 403, 'sem desafio, 403');
    const r = m.responderN4({ metodo: 'POST', caminho: '/api/v1/config/rede/portas', busca: '', corpo: { porta_inicio: 5432, proto: 'tcp', acao: 'abrir', desafio_id: des() } });
    assert.equal(r.status, 422);
    // Ação e alvo de c11_rede.rs: o mundo confere (desafio de outra ação ou alvo = 403).
    const divergente = m.responderN4({ metodo: 'PUT', caminho: '/api/v1/config/rede', busca: '', corpo: { porta_emergencia: 2200, desafio_id: des('rede.config.atualizar', { porta_emergencia: 2201 }) } });
    assert.equal(divergente.status, 403);
    assert.equal(divergente.json.erro.codigo, 'auth.desafio_acao_divergente');
    const e = m.responderN4({ metodo: 'PUT', caminho: '/api/v1/config/rede', busca: '', corpo: { porta_emergencia: 2200, desafio_id: des('rede.config.atualizar', { porta_emergencia: 2200 }) } });
    assert.equal(e.status, 202);
    const alt = e.json.alteracao;
    assert.ok(alt.exige_prova && alt.token_confirmacao);
    const semProva = m.responderN4({ metodo: 'POST', caminho: `/api/v1/config/rede/alteracoes/${alt.id}/confirmar`, busca: '', corpo: { token_confirmacao: alt.token_confirmacao } });
    assert.notEqual(semProva.status, 200, 'sem prova vista não confirma');
    m.alteracao.prova_vista = true;
    const semToken = m.responderN4({ metodo: 'POST', caminho: `/api/v1/config/rede/alteracoes/${alt.id}/confirmar`, busca: '', corpo: {} });
    assert.notEqual(semToken.status, 200, 'sem token não confirma');
    const ok = m.responderN4({ metodo: 'POST', caminho: `/api/v1/config/rede/alteracoes/${alt.id}/confirmar`, busca: '', corpo: { token_confirmacao: alt.token_confirmacao } });
    assert.equal(ok.status, 200);
    assert.equal(m.alteracao, null);
  });
});

describe('N4 orçamento e auditoria', () => {
  test('TW-40: cada módulo lazy N4 ≤ 60 KiB gzip', () => {
    assert.equal(ORCAMENTO_LAZY_KIB, 60);
    const mods = medirModulosLazy().arquivos.filter((x) => N4.some((f) => x.arquivo.endsWith(`/${f}`) || x.arquivo.endsWith(f)));
    assert.ok(mods.length >= 10, `módulos N4 medidos: ${mods.length}`);
    for (const x of mods) assert.ok(x.gzip <= 60 * 1024, `${x.arquivo}: ${(x.gzip / 1024).toFixed(1)} KiB`);
  });

  test('P10: nenhum innerHTML, style=, .style., setProperty nem transition: all nos arquivos N4', () => {
    const viol = auditar().violacoes.filter((v) => N4.some((f) => String(v.arquivo).endsWith(f)) || /n4t\.css$/.test(String(v.arquivo)));
    assert.deepEqual(viol, []);
    const css = readFileSync(join(WEB, 'ativos', 'css', 'lazy', 'n4t.css'), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '');
    assert.ok(!/transition\s*:\s*all/.test(css));
    for (const f of N4) {
      const src = readFileSync(js(`lazy/${f}`), 'utf8').split('\n').filter((l) => !/^\s*(\/\/|\*|\/\*)/.test(l)).join('\n');
      assert.ok(!/\binnerHTML\b|\.style\.|setProperty\(|\bstyle\s*:/.test(src), f);
    }
  });

  test('Rede e firewall: a tela não confirma sozinha (gesto novo, isTrusted, token só da resposta)', () => {
    const src = readFileSync(js('lazy/n4t-faixa-rede.js'), 'utf8');
    assert.match(src, /isTrusted/);
    assert.match(src, /token_confirmacao/);
    assert.ok(!/localStorage|sessionStorage/.test(src), 'token não vai para storage');
  });
});

describe('N4 sair e 401 (W-95 / PS-C2)', () => {
  test('sair zera Apps, Conexões e Configurações N4, sem buscar deslogado, e a 2ª pessoa não vê a 1ª', async () => {
    const E = await import(jsUrl('estado.js'));
    const { VistaConexoes } = await import(jsUrl('lazy/conexoes.js'));
    const { VistaApps } = await import(jsUrl('lazy/apps-ext.js'));
    const { VistaConfig } = await import(jsUrl('lazy/config.js'));
    const MARCA = { ana: 'ANA-7F3', bia: 'BIA-2C9' };
    let quem = 'ana';
    const mundo = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    mundo.perfil = 'admin';
    const chamadas = [];
    const fetchOrig = globalThis.fetch;
    const tempo = { si: globalThis.setInterval, ci: globalThis.clearInterval };
    globalThis.setInterval = () => 0;
    globalThis.clearInterval = () => {};
    globalThis.fetch = async (url, opts = {}) => {
      const u = new URL(String(url), 'http://x');
      const metodo = (opts.method || 'GET').toUpperCase();
      chamadas.push({ caminho: u.pathname, logado: Boolean(E.estado.eu) });
      const r = mundo.responderN4({ metodo, caminho: u.pathname, busca: u.search.slice(1), corpo: {} });
      if (!r || r.sse !== undefined) return new Response(JSON.stringify({ ok: false, erro: { codigo: 'rota.inexistente', mensagem: u.pathname } }), { status: 404, headers: { 'content-type': 'application/json' } });
      const corpo = JSON.stringify(r.json).replaceAll('GitHub', `GitHub ${MARCA[quem]}`).replaceAll('Proposta', `Proposta ${MARCA[quem]}`).replaceAll('Nerd Teste', `Nerd Teste ${MARCA[quem]}`);
      return new Response(corpo, { status: r.status, headers: { 'content-type': 'application/json' } });
    };
    const des = instalarDomFalso();
    const assentar = async () => { for (let i = 0; i < 60; i++) await new Promise((r) => setTimeout(r, 1)); };
    const entrar = (pessoa) => {
      quem = pessoa;
      E.estado.eu = { pessoa, nome: pessoa, papel: 'administrador', modo_auth: 'cookie', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
      E.estado.areaAtiva = 'trabalho';
      E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', cor: 'ouro' }];
    };
    try {
      E.limparEstado();
      entrar('ana');
      const raiz = () => { const r = document.createElement('section'); document.body.append(r); return r; };
      const R = { conexoes: raiz(), apps: raiz(), config: raiz() };
      const v = { conexoes: new VistaConexoes(R.conexoes, {}), apps: new VistaApps(R.apps, {}), config: new VistaConfig(R.config, {}) };
      const textos = () => Object.entries(R).map(([k, r]) => [k, r.textContent]);
      v.conexoes.definirSubvista('conectores');
      v.apps.definirSubvista('publicados');
      v.config.definirSecao('empresa');
      await assentar();
      v.config.render();
      await assentar();
      for (const [k, t] of textos()) assert.ok(t.includes(MARCA.ana), `${k}: dados da 1ª pessoa carregados (${t.slice(0, 160)})`);

      const antes = chamadas.length;
      E.limparEstado();
      await assentar();
      assert.equal(chamadas.length, antes, `nenhuma chamada deslogada (${chamadas.slice(antes).map((c) => c.caminho).join(', ')})`);
      for (const [k, t] of textos()) assert.ok(!t.includes(MARCA.ana), `${k}: nada da 1ª pessoa depois do sair (${t.slice(0, 160)})`);

      entrar('bia');
      v.conexoes.definirSubvista('conectores');
      v.apps.definirSubvista('publicados');
      v.config.definirSecao('empresa');
      await assentar();
      v.config.render();
      await assentar();
      for (const [k, t] of textos()) {
        assert.ok(!t.includes(MARCA.ana), `${k}: a 2ª pessoa não vê a 1ª`);
        assert.ok(t.includes(MARCA.bia), `${k}: a 2ª pessoa vê os dela (${t.slice(0, 160)})`);
      }
      assert.ok(chamadas.every((c) => c.logado), 'toda chamada saiu logada');
    } finally {
      E.limparEstado();
      globalThis.fetch = fetchOrig;
      globalThis.setInterval = tempo.si;
      globalThis.clearInterval = tempo.ci;
      des();
    }
  });
});

describe('Faixa de rede depois de sair e entrar (W-138 / W-95)', () => {
  test('sair desliga a faixa; entrar de novo sem recarregar (import em cache) traz a alteração aberta de volta', async () => {
    const E = await import(jsUrl('estado.js'));
    const mundo = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    mundo.perfil = 'admin';
    const fetchOrig = globalThis.fetch;
    const tempo = { si: globalThis.setInterval, ci: globalThis.clearInterval };
    globalThis.setInterval = () => 0;
    globalThis.clearInterval = () => {};
    globalThis.fetch = async (url, opts = {}) => {
      const u = new URL(String(url), 'http://x');
      const r = mundo.responderN4({ metodo: (opts.method || 'GET').toUpperCase(), caminho: u.pathname, busca: u.search.slice(1), corpo: {} });
      if (!r || r.sse !== undefined) return new Response('{"ok":false}', { status: 404, headers: { 'content-type': 'application/json' } });
      return new Response(JSON.stringify(r.json), { status: r.status, headers: { 'content-type': 'application/json' } });
    };
    const des = instalarDomFalso();
    // O DOM falso não tem prepend; a faixa entra no topo da casca (no teste, o body).
    if (!document.body.prepend) document.body.prepend = (no) => document.body.append(no);
    const assentar = async () => { for (let i = 0; i < 60; i++) await new Promise((r) => setTimeout(r, 1)); };
    const entrar = () => {
      E.estado.eu = { pessoa: 'ana', nome: 'ana', papel: 'administrador', modo_auth: 'cookie', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
      E.estado.areaAtiva = 'trabalho';
    };
    // Instância própria do módulo (outro teste deste arquivo pode tê-lo carregado com outro DOM falso).
    const FAIXA = `${pathToFileURL(js('lazy/n4t-faixa-rede.js')).href}?relogin`;
    const faixa = () => document.getElementById('n4t-faixa-rede');
    const visivel = () => { const f = faixa(); return !!f && !f.hidden && /Alteração de rede aberta/.test(f.textContent); };
    try {
      E.limparEstado();
      mundo.abrirAlteracao('portas', false);
      entrar();
      await import(FAIXA);
      E.emitir('apps-lista'); // o que o carregarApps faz em todo login
      await assentar();
      assert.ok(visivel(), 'faixa aparece com a alteração aberta');

      E.limparEstado(); // sair ou 401
      await assentar();
      assert.ok(!visivel(), 'faixa some ao sair');

      entrar();
      await import(FAIXA); // vem do cache: o arquivo não roda de novo
      E.emitir('apps-lista');
      await assentar();
      assert.ok(visivel(), 'a alteração aberta reaparece depois de entrar de novo');
    } finally {
      E.limparEstado();
      globalThis.fetch = fetchOrig;
      globalThis.setInterval = tempo.si;
      globalThis.clearInterval = tempo.ci;
      des();
    }
  });
});

describe('Diálogo de confirmação no formato C3-12 do Rust (c3_pessoas.rs)', () => {
  // Fixture escrita a partir do Rust, sem o mundo N4 nem o hook pedirDesafioN3: criação
  // {acao_codigo, alvo?} (deny_unknown_fields) → {desafio_id, tipo, acao_codigo, resumo_canonico,
  // expira_em}; /confirmar em 2 etapas (CorpoConfirmar, deny_unknown_fields; serde camelCase nas
  // opções e na resposta WebAuthn) e senha_totp só no titular.
  const b64u = (buf) => Buffer.from(buf).toString('base64url');
  // `metodos`: o que o GET do desafio (WIRE-1b-a) devolve em `metodos_aceitos`; sem ele, o GET dá 404
  // (servidor de antes da 4a3afef) e o diálogo segue com o padrão.
  function servidorRust(tipo, { metodos } = {}) {
    const pedidos = [];
    const resp = (dados, status = 200) => new Response(JSON.stringify(dados), { status, headers: { 'content-type': 'application/json' } });
    const recusa = (status, codigo) => resp({ ok: false, erro: { codigo, mensagem: codigo } }, status);
    let cerimonia = null;
    const fetchRust = async (url, opts = {}) => {
      const caminho = new URL(String(url), 'http://x').pathname;
      const corpo = opts.body ? JSON.parse(opts.body) : {};
      pedidos.push({ caminho, corpo });
      const base = tipo === 'admin_nivel3' ? '/api/v1/auth/nivel3/desafios' : '/api/v1/auth/titular/desafios';
      if (caminho === base) {
        if (Object.keys(corpo).some((k) => k !== 'acao_codigo' && k !== 'alvo')) return recusa(400, 'requisicao.invalida');
        return resp({ ok: true, desafio_id: 'd'.repeat(43), tipo, acao_codigo: corpo.acao_codigo, resumo_canonico: JSON.stringify({ acao: corpo.acao_codigo, alvo: corpo.alvo || {} }), expira_em: Math.floor(Date.now() / 1000) + 120 }, 200);
      }
      if (caminho === `${base}/${'d'.repeat(43)}` && (opts.method || 'GET') === 'GET') {
        if (!metodos) return recusa(404, 'rota.inexistente');
        return resp({ ok: true, desafio_id: 'd'.repeat(43), tipo, acao_codigo: 'x', acao_hash_sha256: 'a'.repeat(64), resumo_canonico: '{"acao":"lido.pelo.get"}', expira_em: Math.floor(Date.now() / 1000) + 120, metodos_aceitos: metodos });
      }
      if (caminho === `${base}/${'d'.repeat(43)}/confirmar`) {
        if (corpo.metodo === 'aparelho') return recusa(403, 'auth.metodo_aparelho_desligado');
        if (Object.keys(corpo).some((k) => !['metodo', 'resposta_webauthn', 'senha', 'codigo_totp'].includes(k)) || typeof corpo.metodo !== 'string') return recusa(400, 'requisicao.invalida');
        if (corpo.metodo === 'passkey' && !corpo.resposta_webauthn) {
          cerimonia = b64u('desafio-ceremonia');
          return resp({ ok: true, etapa: 'webauthn', desafio_id: 'd'.repeat(43), opcoes_webauthn: { challenge: cerimonia, rpId: 'localhost', userVerification: 'required', allowCredentialIds: [b64u('cred-1')], timeoutMs: 60000 }, expira_em: 0 });
        }
        if (corpo.metodo === 'passkey') {
          const r = corpo.resposta_webauthn;
          const nomes = ['authenticatorDataB64url', 'clientDataJsonB64url', 'credentialIdB64url', 'signatureB64url'];
          if (Object.keys(r).sort().join() !== nomes.join()) return recusa(400, 'requisicao.invalida');
          if (!cerimonia) return recusa(403, 'auth.desafio_expirado');
          cerimonia = null;
          return resp({ ok: true, confirmado: true, desafio_id: 'd'.repeat(43), tipo, valido_ate: 0 });
        }
        if (corpo.metodo === 'senha_totp' && tipo === 'titular_reauth' && corpo.senha && /^\d{6}$/.test(corpo.codigo_totp || '')) {
          return resp({ ok: true, confirmado: true, desafio_id: 'd'.repeat(43), tipo, valido_ate: 0 });
        }
        return recusa(403, 'auth.totp_proibido_nivel3');
      }
      return recusa(404, 'rota.inexistente');
    };
    return { fetchRust, pedidos };
  }

  async function comAmbiente(tipo, fn, opcoes) {
    const { fetchRust, pedidos } = servidorRust(tipo, opcoes);
    const fetchOrig = globalThis.fetch;
    const navOrig = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
    const opcoesVistas = [];
    globalThis.fetch = fetchRust;
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: {
        credentials: {
          get: async ({ publicKey }) => {
            opcoesVistas.push(publicKey);
            const enc = new TextEncoder();
            return {
              id: b64u('cred-1'),
              rawId: enc.encode('cred-1').buffer,
              response: {
                clientDataJSON: enc.encode(JSON.stringify({ type: 'webauthn.get', challenge: b64u(publicKey.challenge) })).buffer,
                authenticatorData: enc.encode('auth').buffer,
                signature: enc.encode('sig').buffer,
                userHandle: null,
              },
            };
          },
        },
      },
    });
    const des = instalarDomFalso();
    try {
      const { obterDesafio } = await import(pathToFileURL(js('lazy/n4t-desafio.js')).href);
      return await fn({ obterDesafio, pedidos, opcoesVistas });
    } finally {
      des();
      globalThis.fetch = fetchOrig;
      if (navOrig) Object.defineProperty(globalThis, 'navigator', navOrig); else delete globalThis.navigator;
    }
  }
  const assentar = async () => { for (let i = 0; i < 20; i++) await new Promise((r) => setTimeout(r, 1)); };

  test('admin_nivel3: Passkey sempre oferecida, cerimônia em 2 etapas e resposta em camelCase', async () => {
    await comAmbiente('admin_nivel3', async ({ obterDesafio, pedidos, opcoesVistas }) => {
      const promessa = obterDesafio('admin_nivel3', { acao_codigo: 'servidor.remover', alvo: { alvo: 'sp', operacao: 'servidor.remover' } });
      await assentar();
      const dlg = document.querySelector('dialog');
      assert.ok(dlg, 'diálogo aberto');
      assert.ok(!dlg.textContent.includes('Nenhuma forma de confirmação'));
      assert.ok(dlg.textContent.includes('servidor.remover') && dlg.textContent.includes('sp'), 'mostra o resumo canônico do servidor');
      assert.equal(dlg.querySelector('[data-acao="desafio-senha"]'), null, 'Nível 3 não oferece senha+código');
      dlg.querySelector('[data-acao="desafio-passkey"]').dispatch('click');
      assert.equal(await promessa, 'd'.repeat(43));
      const conf = pedidos.filter((p) => p.caminho.endsWith('/confirmar')).map((p) => p.corpo);
      assert.deepEqual(conf[0], { metodo: 'passkey' });
      assert.equal(conf[1].metodo, 'passkey');
      assert.deepEqual(Object.keys(conf[1].resposta_webauthn).sort(), ['authenticatorDataB64url', 'clientDataJsonB64url', 'credentialIdB64url', 'signatureB64url']);
      assert.equal(conf[1].resposta_webauthn.credentialIdB64url, b64u('cred-1'));
      assert.deepEqual(pedidos[0].corpo, { acao_codigo: 'servidor.remover', alvo: { alvo: 'sp', operacao: 'servidor.remover' } });
      // Opções do Rust (rpId, timeoutMs, allowCredentialIds) chegam ao navigator.credentials.get.
      assert.equal(opcoesVistas[0].rpId, 'localhost');
      assert.equal(opcoesVistas[0].timeout, 60000);
      assert.equal(opcoesVistas[0].userVerification, 'required');
      assert.equal(Buffer.from(opcoesVistas[0].allowCredentials[0].id).toString(), 'cred-1');
    });
  });

  test('titular_reauth: senha + código vão como {metodo:"senha_totp", senha, codigo_totp}', async () => {
    await comAmbiente('titular_reauth', async ({ obterDesafio, pedidos }) => {
      const promessa = obterDesafio('titular_reauth', { acao_codigo: 'conta.trocar_senha' });
      await assentar();
      const dlg = document.querySelector('dialog');
      assert.ok(dlg.querySelector('[data-acao="desafio-passkey"]'), 'Passkey também oferecida');
      dlg.querySelector('input[name="senha-atual"]').value = 'senha-atual-longa';
      dlg.querySelector('input[name="codigo-totp"]').value = ' 123456 ';
      dlg.querySelector('[data-acao="desafio-senha"]').dispatch('click');
      assert.equal(await promessa, 'd'.repeat(43));
      const conf = pedidos.filter((p) => p.caminho.endsWith('/confirmar')).map((p) => p.corpo);
      assert.deepEqual(conf, [{ metodo: 'senha_totp', senha: 'senha-atual-longa', codigo_totp: '123456' }]);
    });
  });

  test('metodos_aceitos do GET: o diálogo oferece só o que veio na lista (WIRE-1b-a)', async () => {
    // Titular sem senha_totp na lista: só Passkey, e o resumo é o que o GET devolveu.
    await comAmbiente('titular_reauth', async ({ obterDesafio }) => {
      const promessa = obterDesafio('titular_reauth', { acao_codigo: 'conta.trocar_senha' });
      await assentar();
      const dlg = document.querySelector('dialog');
      assert.equal(dlg.querySelector('[data-acao="desafio-senha"]'), null, 'senha_totp fora da lista: sem senha + código');
      assert.equal(dlg.querySelector('input[name="senha-atual"]'), null);
      assert.ok(dlg.querySelector('[data-acao="desafio-passkey"]'));
      assert.equal(dlg.getAttribute('data-metodos'), 'passkey');
      assert.ok(dlg.textContent.includes('lido.pelo.get'), 'resumo lido no GET');
      dlg.querySelector('[data-acao="desafio-cancelar"]').dispatch('click');
      assert.equal(await promessa, null);
    }, { metodos: ['passkey'] });
    // Nível 3: senha_totp nunca aparece, mesmo que venha; aparelho vira só um aviso.
    await comAmbiente('admin_nivel3', async ({ obterDesafio }) => {
      const promessa = obterDesafio('admin_nivel3', { acao_codigo: 'servidor.remover', alvo: {} });
      await assentar();
      const dlg = document.querySelector('dialog');
      assert.equal(dlg.querySelector('[data-acao="desafio-senha"]'), null);
      assert.ok(dlg.querySelector('[data-metodo="aparelho"]'), 'aviso do aparelho pareado');
      assert.equal(dlg.getAttribute('data-metodos'), 'passkey aparelho');
      dlg.querySelector('[data-acao="desafio-cancelar"]').dispatch('click');
      assert.equal(await promessa, null);
    }, { metodos: ['passkey', 'aparelho', 'senha_totp'] });
    // Titular com a lista completa do Rust (flag desligada): Passkey + senha.
    await comAmbiente('titular_reauth', async ({ obterDesafio }) => {
      const promessa = obterDesafio('titular_reauth', { acao_codigo: 'conta.trocar_senha' });
      await assentar();
      const dlg = document.querySelector('dialog');
      assert.equal(dlg.getAttribute('data-metodos'), 'passkey senha_totp');
      assert.equal(dlg.querySelector('[data-metodo="aparelho"]'), null);
      dlg.querySelector('[data-acao="desafio-cancelar"]').dispatch('click');
      await promessa;
    }, { metodos: ['passkey', 'senha_totp'] });
  });

  test('metodosDoDesafio e textoErroDesafio: padrão sem GET e 403 auth.metodo_aparelho_desligado claro', async () => {
    const des = instalarDomFalso();
    try {
      const { metodosDoDesafio, textoErroDesafio } = await import(pathToFileURL(js('lazy/n4t-desafio.js')).href);
      assert.deepEqual(metodosDoDesafio('admin_nivel3', undefined), { passkey: true, senha: false, aparelho: false });
      assert.deepEqual(metodosDoDesafio('titular_reauth', undefined), { passkey: true, senha: true, aparelho: false });
      assert.deepEqual(metodosDoDesafio('admin_nivel3', ['passkey', 'senha_totp']), { passkey: true, senha: false, aparelho: false });
      assert.deepEqual(metodosDoDesafio('titular_reauth', ['passkey']), { passkey: true, senha: false, aparelho: false });
      const t = textoErroDesafio({ codigo: 'auth.metodo_aparelho_desligado', status: 403, mensagem: 'x' });
      assert.match(t, /aparelho está desligada/);
      assert.match(t, /Passkey/);
    } finally { des(); }
  });
});

describe('Criação do desafio no formato CorpoCriarDesafio (c3_pessoas.rs:1980)', () => {
  test('o mundo N4 recusa campo desconhecido, como o deny_unknown_fields', () => {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    m.perfil = 'admin';
    const criar = (corpo) => m.responderN4({ metodo: 'POST', caminho: '/api/v1/auth/nivel3/desafios', busca: '', corpo });
    assert.equal(criar({ acao: 'app_apagar', alvo: 'x' }).status, 400, 'formato antigo {acao, alvo texto}');
    assert.equal(criar({ acao_codigo: 'agente_conta.editar', resumo: {} }).status, 400, 'formato antigo {acao_codigo, resumo}');
    assert.equal(criar({ acao_codigo: 'apps.apagar', alvo: 'texto' }).status, 400, 'alvo tem de ser objeto');
    const r = criar({ acao_codigo: 'apps.apagar', alvo: { app: 'achados', apagar_dados: false } });
    assert.equal(r.status, 201);
    assert.equal(r.json.resumo_canonico, '{"acao":"apps.apagar","alvo":{"apagar_dados":false,"app":"achados"}}');
  });

  test('nenhuma tela N4 cria desafio com {acao, …} ou {…, resumo}', () => {
    for (const f of readdirSync(join(WEB, 'ativos', 'js', 'lazy')).filter((x) => x.startsWith('n4t-') || x.startsWith('servidores-'))) {
      const t = readFileSync(join(WEB, 'ativos', 'js', 'lazy', f), 'utf8');
      for (const m of t.matchAll(/obterDesafio\(\s*['a-z0-9_]+(?:\s*===[^?]+\?[^:]+:[^,]+)?,\s*\{([^}]*)/g)) {
        assert.ok(/^\s*acao_codigo\b/.test(m[1]), `${f}: obterDesafio com corpo fora do contrato: {${m[1].slice(0, 60)}`);
      }
    }
  });

  test('guardar pedido de chave (c5_cofres.rs): cofre_id opaco, alvo {pedido_id, cofre_id} e tipo pelo app ou escopo do cofre', () => {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    m.perfil = 'admin';
    const b64 = (t) => Buffer.from(t).toString('base64url');
    const des = (tipo, alvo) => {
      const base = tipo === 'nivel3' ? '/api/v1/auth/nivel3/desafios' : '/api/v1/auth/titular/desafios';
      const id = m.responderN4({ metodo: 'POST', caminho: base, busca: '', corpo: { acao_codigo: 'conexoes.chaves.pedidos.guardar', alvo } }).json.desafio_id;
      const conf = (corpo) => m.responderN4({ metodo: 'POST', caminho: `${base}/${id}/confirmar`, busca: '', corpo });
      const { challenge } = conf({ metodo: 'passkey' }).json.opcoes_webauthn;
      conf({ metodo: 'passkey', resposta_webauthn: { credentialIdB64url: b64('c'), clientDataJsonB64url: b64(JSON.stringify({ challenge })), authenticatorDataB64url: b64('a'), signatureB64url: b64('s') } });
      return id;
    };
    const guardar = (corpo) => m.responderN4({ metodo: 'POST', caminho: '/api/v1/conexoes/chaves/pedidos/pk1/guardar', busca: '', corpo });
    const cofreTime = m.cofres.find((c) => c.escopo !== 'pessoal');
    const cofrePessoal = m.cofres.find((c) => c.escopo === 'pessoal');
    assert.ok(cofreTime && cofrePessoal, 'mundo tem cofre de time e pessoal');
    assert.equal(guardar({ valor: 'v', cofre: 'equipe', desafio_id: 'x' }).status, 400, '`cofre` é campo desconhecido');
    assert.equal(guardar({ valor: 'v', cofre_id: 'equipe', desafio_id: 'x' }).status, 404, 'segmento não é id de cofre');
    assert.equal(guardar({ valor: 'v', cofre_id: cofreTime.id, desafio_id: des('titular', { pedido_id: 'pk1', cofre_id: cofreTime.id }) }).json.erro.codigo,
      'auth.desafio_acao_divergente', 'cofre de time exige Nível 3, não titular (CM-27)');
    assert.equal(guardar({ valor: 'v', cofre_id: cofrePessoal.id, desafio_id: des('nivel3', { pedido_id: 'pk1', cofre_id: cofrePessoal.id }) }).json.erro.codigo,
      'auth.desafio_acao_divergente', 'cofre pessoal sem app pede o titular, não Nível 3');
    assert.equal(guardar({ valor: 'v', cofre_id: cofrePessoal.id, desafio_id: des('titular', { pedido_id: 'pk1', cofre_id: 'equipe' }) }).json.erro.codigo,
      'auth.desafio_acao_divergente', 'alvo com o segmento diverge');
    assert.equal(guardar({ valor: 'v', cofre_id: cofreTime.id, desafio_id: des('nivel3', { pedido_id: 'pk1', cofre_id: cofreTime.id }) }).status, 201);
  });

  test('rede: ação e alvo de c11_rede.rs', async () => {
    const { desafioRede } = await import(pathToFileURL(js('lazy/n4t-rede.js')).href);
    assert.deepEqual(desafioRede('PUT', '/api/v1/config/rede', { escudo_l7: 'ligado', etag_base: 'e', desafio_id: 'x' }, 'rede_escudo_ligar'),
      { acao_codigo: 'rede.config.atualizar', alvo: { escudo_l7: 'ligado', etag_base: 'e' } });
    assert.deepEqual(desafioRede('POST', '/api/v1/config/rede/bloqueios', { cidr: '10.0.0.0/8', camada: 'ambas', motivo: 'm' }, 'rede_bloqueio_amplo'),
      { acao_codigo: 'rede.bloqueio.criar', alvo: { cidr: '10.0.0.0/8', camada: 'ambas', motivo: 'm' } });
    assert.deepEqual(desafioRede('DELETE', '/api/v1/config/rede/bloqueios/b7', {}, 'rede_desbloquear_amplo'),
      { acao_codigo: 'rede.bloqueio.remover', alvo: { id: 'b7' } });
  });
});

describe('#3853: as 6 rotas no caminho e corpo do api-v1.schema.json, desafio do consumidor do Rust', () => {
  const b64 = (t) => Buffer.from(t).toString('base64url');
  function novoMundo() {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    m.perfil = 'admin';
    const pedir = (metodo, caminho, corpo = {}) => m.responderN4({ metodo, caminho, busca: '', corpo });
    const des = (tipo, acao_codigo, alvo) => {
      const base = `/api/v1/auth/${tipo}/desafios`;
      const id = pedir('POST', base, { acao_codigo, alvo }).json.desafio_id;
      const conf = (corpo) => pedir('POST', `${base}/${id}/confirmar`, corpo);
      const { challenge } = conf({ metodo: 'passkey' }).json.opcoes_webauthn;
      conf({ metodo: 'passkey', resposta_webauthn: { credentialIdB64url: b64('c'), clientDataJsonB64url: b64(JSON.stringify({ challenge })), authenticatorDataB64url: b64('a'), signatureB64url: b64('s') } });
      return id;
    };
    return { m, pedir, des };
  }

  test('o validador do mundo pega o formato antigo das 6 rotas e aceita o do esquema', () => {
    const antigos = [
      ['DELETE', '/api/v1/apps/achados/chaves', { nome: 'X', desafio_id: 'd' }],
      ['DELETE', '/api/v1/apps/achados', { desafio_id: 'd' }],
      ['PATCH', '/api/v1/config/conta', { senha: { atual: 'a', nova: 'b' }, desafio_id: 'd' }],
      ['POST', '/api/v1/config/conta/dois-passos', { acao: 'iniciar', desafio_id: 'd' }],
      ['DELETE', '/api/v1/conexoes/chaves', { nome: 'X', cofre: 'equipe', desafio_id: 'd' }],
    ];
    for (const [metodo, caminho, corpo] of antigos) assert.ok(conferirEsquema(metodo, caminho, corpo), `${metodo} ${caminho} devia divergir`);
    const d32 = 'd'.repeat(32);
    const novos = [
      ['DELETE', '/api/v1/apps/achados/chaves/API_TOKEN', { desafio_id: d32 }],
      ['POST', '/api/v1/apps/achados/apagar/preparar', { apagar_dados: false, desafio_id: d32 }],
      ['DELETE', '/api/v1/apps/achados', { confirmacao_codigo: 'c', confirmar_slug: 'achados', apagar_dados: false, desafio_id: d32 }],
      ['POST', '/api/v1/config/conta/senha', { senha_nova: 'x'.repeat(12), desafio_id: d32 }],
      ['POST', '/api/v1/config/conta/dois-passos/iniciar', {}],
      ['POST', '/api/v1/config/conta/dois-passos/confirmar', { codigo: '123456' }],
      ['POST', '/api/v1/config/conta/dois-passos/codigos-recuperacao/regenerar', { desafio_id: d32 }],
      ['DELETE', '/api/v1/conexoes/chaves/ch_1', { desafio_id: d32 }],
      ['POST', '/api/v1/conexoes/cofres', { nome: 'n', provedor: 'local_hkdf', escopo: 'time', lista_acesso: [], desafio_id: d32 }],
    ];
    for (const [metodo, caminho, corpo] of novos) assert.equal(conferirEsquema(metodo, caminho, corpo), null, `${metodo} ${caminho}`);
    assert.match(conferirEsquema('POST', '/api/v1/config/conta/senha', { senha_nova: 'curta' }).motivo, /minLength/);
    const { m, pedir } = novoMundo();
    assert.equal(pedir('DELETE', '/api/v1/conexoes/chaves', { nome: 'OPENAI_KEY' }).json.erro.codigo, 'requisicao.fora_do_esquema');
    assert.equal(m.divergencias.length, 1, 'a divergência fica registrada para o Playwright reprovar');
  });

  test('apps (c4_apps.rs, revisão #3922): chaves, apagar e publicar dão 501 depois do Nível 3; parar e acessos com alvo do Rust', () => {
    const { m, pedir, des } = novoMundo();
    assert.equal(pedir('DELETE', '/api/v1/apps/achados/chaves/API_TOKEN', { desafio_id: des('nivel3', 'apps.chaves.remover', { app: 'achados', nome: 'OUTRA' }) }).json.erro.codigo, 'auth.desafio_acao_divergente');
    assert.equal(pedir('DELETE', '/api/v1/apps/achados/chaves/API_TOKEN', { desafio_id: des('nivel3', 'apps.chaves.remover', { app: 'achados', nome: 'API_TOKEN' }) }).status, 501);
    assert.equal(pedir('POST', '/api/v1/apps/achados/chaves', { nome: 'X', valor: 'v', desafio_id: des('nivel3', 'apps.chaves.gravar', { app: 'achados', nome: 'X' }) }).json.erro.codigo, 'servidor.nao_ligado');
    const alvo = { app: 'achados', apagar_dados: false };
    assert.equal(pedir('POST', '/api/v1/apps/achados/apagar/preparar', { apagar_dados: false, desafio_id: des('nivel3', 'apps.apagar.preparar', alvo) }).status, 501);
    assert.equal(pedir('POST', '/api/v1/apps/achados/publicar', { desafio_id: des('nivel3', 'apps.publicar', { app: 'achados' }) }).status, 501);
    // parar: sempre Nível 3 com {app}.
    assert.equal(pedir('POST', '/api/v1/apps/achados/parar', {}).status, 403);
    assert.equal(pedir('POST', '/api/v1/apps/achados/parar', { desafio_id: des('nivel3', 'apps.parar', { app: 'achados' }) }).status, 200);
    assert.equal(m.appParado, 'achados');
    // acessos: CorpoAcessos; o alvo leva papel_custom null.
    const ps = [{ pessoa: 'bia', papel_app: 'leitura', papel_custom: null }];
    assert.equal(pedir('PUT', '/api/v1/apps/achados/acessos', { usuario: 'completo', etag_base: 'e' }).json.erro.codigo, 'requisicao.fora_do_esquema', 'formato antigo reprova');
    assert.equal(pedir('PUT', '/api/v1/apps/achados/acessos', { pessoas: ps, desafio_id: des('nivel3', 'apps.acessos', { app: 'achados', pessoas: [{ pessoa: 'bia', papel_app: 'leitura' }] }) }).json.erro.codigo, 'auth.desafio_acao_divergente', 'sem papel_custom:null no alvo diverge');
    assert.equal(pedir('PUT', '/api/v1/apps/achados/acessos', { pessoas: ps, desafio_id: des('nivel3', 'apps.acessos', { app: 'achados', pessoas: ps }) }).status, 200);
    assert.equal(pedir('PUT', '/api/v1/apps/achados/acessos', { palco_liberado: true, pessoas: ps }).status, 501);
    assert.equal(pedir('PUT', '/api/v1/apps/achados/acessos', { pessoas: [] }).status, 400);
    assert.deepEqual(m.acessosApp, { app: 'achados', pessoas: ps });
  });

  test('conta: senha e códigos com prova do titular (alvo {}); iniciar sem prova quando não há fator', () => {
    const { pedir, des } = novoMundo();
    const nova = 'senha-nova-longa-1';
    assert.equal(pedir('POST', '/api/v1/config/conta/senha', { senha_nova: nova, desafio_id: des('nivel3', 'conta.senha_trocar', {}) }).json.erro.codigo, 'auth.desafio_acao_divergente', 'Nível 3 não vale pelo titular');
    assert.equal(pedir('POST', '/api/v1/config/conta/senha', { senha_nova: nova, desafio_id: des('titular', 'conta.senha_trocar', {}) }).status, 200);
    const ini = pedir('POST', '/api/v1/config/conta/dois-passos/iniciar', {});
    assert.ok(ini.json.otpauth_uri && ini.json.segredo_manual && !ini.json.qr_modulos);
    assert.equal(pedir('POST', '/api/v1/config/conta/dois-passos/confirmar', { codigo: '123456' }).json.codigos_recuperacao.length, 8);
    assert.equal(pedir('POST', '/api/v1/config/conta/dois-passos/codigos-recuperacao/regenerar', { desafio_id: des('titular', 'conta.codigos_regenerar', {}) }).json.codigos_recuperacao.length, 8);
  });

  test('conexões: chave pelo id com prova do escopo; cofre no formato CorpoCriarCofre', () => {
    const { m, pedir, des } = novoMundo();
    const id = m.chaves[0].id;
    assert.equal(pedir('DELETE', `/api/v1/conexoes/chaves/${id}`, { desafio_id: des('titular', 'conexoes.chaves.remover', { chave_id: id }) }).json.erro.codigo, 'auth.desafio_acao_divergente', 'chave do time pede Nível 3');
    assert.equal(pedir('DELETE', `/api/v1/conexoes/chaves/${id}`, { desafio_id: des('nivel3', 'conexoes.chaves.remover', { chave_id: id }) }).status, 200);
    const corpo = { nome: 'Projetos', provedor: 'local_hkdf', escopo: 'pessoal', lista_acesso: [] };
    assert.equal(pedir('POST', '/api/v1/conexoes/cofres', { acao: 'conectar', nome: 'x', tipo: 'externo' }).status, 400, 'formato antigo');
    assert.equal(pedir('POST', '/api/v1/conexoes/cofres', { ...corpo, desafio_id: des('nivel3', 'conexoes.cofres.criar', corpo) }).json.erro.codigo, 'auth.desafio_acao_divergente', 'cofre pessoal pede o titular');
    assert.equal(pedir('POST', '/api/v1/conexoes/cofres', { ...corpo, desafio_id: des('titular', 'conexoes.cofres.criar', corpo) }).status, 201);
  });

  test('telas: corpoBorda manda versao_base e o alvo só nos tipos da Cloudflare; o mundo responde a borda', async () => {
    const { corpoBorda, ROTA_BORDA, ROTA_BORDA_CONFIG } = await import(jsUrl('lazy/n4t-borda.js'));
    const v = { host: ' portal.exemplo.com ', nome_tunel: 'portal', origem: '', app_access: '', conta: '', zona: '' };
    assert.deepEqual(corpoBorda('cloudflare_tunel', v, 3, true),
      { tipo: 'cloudflare_tunel', versao_base: 3, host: 'portal.exemplo.com', nome_tunel: 'portal', origem: null, app_access: null, conta: null, zona: null });
    assert.deepEqual(corpoBorda('tailscale', v, undefined, false), { tipo: 'tailscale', versao_base: 0 });
    const { m } = novoMundo();
    const g = m.responderN4({ metodo: 'GET', caminho: ROTA_BORDA, busca: '', corpo: {} });
    assert.equal(g.status, 200);
    assert.equal(g.json.config.tipo, 'nenhuma');
    const p = m.responderN4({ metodo: 'PUT', caminho: ROTA_BORDA_CONFIG, busca: '', corpo: corpoBorda('cloudflare_tunel', v, 0, true) });
    assert.equal(p.status, 200);
    assert.equal(m.rede.borda.host, 'portal.exemplo.com');
    assert.equal(m.responderN4({ metodo: 'PUT', caminho: ROTA_BORDA_CONFIG, busca: '', corpo: corpoBorda('nenhuma', v, 0, false) }).status, 409, 'versao_base velha');
  });

  test('a tela N4 não chama mais o formato antigo e os botões sem consumidor ficam fora de onda', () => {
    const ler = (f) => readFileSync(js(`lazy/${f}`), 'utf8');
    const telas = ['n4t-apps.js', 'n4t-config-a.js', 'n4t-config-b.js', 'n4t-conexoes.js', 'n4t-rede.js'].map(ler).join('\n');
    for (const velho of ["'DELETE', `/api/v1/apps/${id}/chaves`", "`/api/v1/apps/${enc(a.slug || a.id)}`, { desafio_id", "acao: 'iniciar'", "acao: 'novos_codigos'", "acao: 'confirmar'", 'senha: { atual', "acao: 'conectar'", "acao: 'sincronizar'"]) {
      assert.ok(!telas.includes(velho), `ainda chama ${velho}`);
    }
    const fora = new Set([...telas.matchAll(/nome: '([a-z0-9_]+)'(?:,\s*motivo: [A-Z_]+)?\s*\}\)/g)].map((x) => x[1]));
    const motivoDe = (n) => { const x = new RegExp(`nome: '${n}'(?:,\\s*motivo: ([A-Z_]+))?\\s*\\}\\)`).exec(telas); return x ? x[1] || 'MOTIVO_FORA_DE_ONDA' : null; };
    // : perfil é o escopo_acesso e espera o ajudante.
    assert.equal(motivoDe('pessoa_perfil'), 'MOTIVO_AJUDANTE');
    for (const n of ['instalacao_exportar', 'instalacao_apagar', 'chave_revogar_agente']) assert.equal(motivoDe(n), 'MOTIVO_EM_BREVE', `${n} fora desta onda: Em breve`);
    // Leo: rota que existe mas dá 501 porque o efeito é do ajudante (c4_apps.rs `sem_ajudante`,
    // c11_rede.rs `duas_fases_sem_ajudante`) diz isso; restaurar (c3_admin.rs) diz o que falta.
    for (const n of ['app_publicar', 'app_apagar', 'app_chave_gravar', 'app_chave_remover', 'rede_porta_abrir', 'rede_porta_remover', 'rede_banda_classes']) assert.equal(motivoDe(n), 'MOTIVO_AJUDANTE', n);
    assert.equal(motivoDe('instalacao_restaurar'), 'MOTIVO_RESTAURAR');
    assert.equal(motivoDe('chave_trocar_externa'), 'MOTIVO_COFRE_EXTERNO', 'só a chave de cofre externo (501) fica desligada');
    // instalacao_endereco e instalacao_modo agora têm rota real (PUT /api/v1/config/instalacao/{endereco,modo}) com Nível 3.
    assert.ok(!fora.has('instalacao_endereco'), 'instalacao_endereco já ligado');
    assert.ok(!ler('n4t-config-b.js').includes("'data-fora-de-onda': id !== modo ? 'instalacao_transicao'"), 'instalacao_transicao já ligado');
    //  N12: mover é real; só a chave de cofre externo (501) fica desligada.
    assert.equal(motivoDe('chave_mover_externa'), 'MOTIVO_COFRE_EXTERNO');
    //  N13: rotas que o Rust não tem.
    for (const n of ['conector_adicionar', 'conector_testar', 'conector_reconectar', 'integracao_adicionar', 'integracao_reconectar', 'integracao_editar', 'integracao_remover']) assert.equal(motivoDe(n), 'MOTIVO_SEM_ROTA', n);
    assert.equal(motivoDe('rede_fechar_exposicao'), 'MOTIVO_AJUDANTE', '#4550: POST /config/rede/portas {acao:"fechar"} dá 501 sem o ajudante');
    assert.ok(!fora.has('instalacao_copia_agora'), 'backup agora ligado em /api/v1/config/backup/agora');
    for (const n of ['chave_revogar_agente', 'chave_mover_externa', 'instalacao_restaurar',
      'instalacao_exportar', 'instalacao_apagar', 'atualizacao_voltar',
      'rede_porta_abrir', 'rede_porta_remover', 'rede_fechar_exposicao', 'rede_banda_classes',
      'pessoa_perfil', 'app_publicar', 'app_apagar', 'app_chave_gravar', 'app_chave_remover']) {
      assert.ok(fora.has(n), `${n} fora de onda`);
    }
    // Leo: pedidos de conector e trocar chave viraram ação de verdade.
    for (const n of ['conector_permitir', 'conector_negar', 'chave_trocar', 'chave_mover', 'aparelho_parear_admin', 'navegador_pedido_dispensar']) assert.ok(!fora.has(n), `${n} já ligado`);
    // : o que o c4_apps.rs/c4_ponte.rs ainda responde 501 fica desligado com o motivo.
    // : Abrir link é real em página (foto e ao vivo) ligada; desligada ou programa/serviço, o motivo.
    assert.ok(telas.includes("nome: 'publicado_abrir', motivo: ehPagina(p) ? MOTIVO_ABRIR_DESLIGADO : MOTIVO_PROGRAMA }"), 'publicado_abrir com motivo por modo');
    // : ligar ao vivo é real; o motivo velho saiu da tela.
    assert.ok(!fora.has('publicado_ligar'), 'publicado_ligar já ligado');
    for (const velho of ['MOTIVO_LIGAR', 'MOTIVO_ABRIR ', "MOTIVO_ABRIR =", 'aovivo_nao_servido']) assert.ok(!telas.includes(velho), `tela ainda tem ${velho}`);
    assert.ok(!fora.has('publicado_republicar'), 'publicado_republicar ocultado em ao vivo');
    for (const [n, mot] of [['publicado_ligar_processo', 'MOTIVO_PROGRAMA'], ['publicado_republicar_processo', 'MOTIVO_PROGRAMA'], ['publicado_programa', 'MOTIVO_PROGRAMA'], ['publicado_apagar_processo', 'MOTIVO_PROGRAMA'], ['publicado_titulo_porta', 'MOTIVO_TITULO_PORTA']]) assert.equal(motivoDe(n), mot, n);
    const apps = ler('n4t-apps.js');
    for (const velho of ["quem_ve: 'senha'", 'editar({ ligado', 'pasta: pasta.value.trim(), tipo', '/republicar`, {}', 'p.id || p.slug', '{ dominio: d }', '/dominio`, {}']) assert.ok(!apps.includes(velho), `Publicados ainda manda ${velho}`);
    // T1 (onda das ações): estas três saíram da onda e viraram ação de verdade.
    for (const n of ['pessoa_revogar', 'publicado_abrir_publico', 'rede_banda_limite_criar', 'rede_banda_limite_remover', 'pessoa_projetos']) assert.ok(!fora.has(n), `${n} já ligado`);
    for (const acao of ['chave_trocar', 'chave_revogar_agente', 'chave_mover', 'conector_permitir', 'pessoa_revogar', 'aparelho_parear_admin', 'instalacao_restaurar', 'instalacao_exportar', 'instalacao_apagar', 'atualizacao_', 'rede_porta_', 'rede_banda_', 'rede_fechar_exposicao']) {
      assert.ok(!new RegExp(`obterDesafio\\([^)]*acao_codigo: '${acao}`).test(telas), `${acao} não pede desafio`);
    }
    const principal = readFileSync(js('main.js'), 'utf8');
    assert.ok(!principal.includes('Ainda não disponível no núcleo novo'), 'nada disso no main.js (C-33)');
  });
});

describe('#3861 (Z14): contas de agente com a prova da casa', () => {
  const b64 = (t) => Buffer.from(t).toString('base64url');
  function novoMundo() {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    m.perfil = 'admin';
    const pedir = (metodo, caminho, corpo = {}) => m.responderN4({ metodo, caminho, busca: '', corpo });
    const des = (tipo, acao_codigo, alvo) => {
      const base = `/api/v1/auth/${tipo}/desafios`;
      const id = pedir('POST', base, { acao_codigo, alvo }).json.desafio_id;
      const conf = (corpo) => pedir('POST', `${base}/${id}/confirmar`, corpo);
      const { challenge } = conf({ metodo: 'passkey' }).json.opcoes_webauthn;
      conf({ metodo: 'passkey', resposta_webauthn: { credentialIdB64url: b64('c'), clientDataJsonB64url: b64(JSON.stringify({ challenge })), authenticatorDataB64url: b64('a'), signatureB64url: b64('s') } });
      return id;
    };
    return { m, pedir, des };
  }
  const R = '/api/v1/config/agentes';

  test('a tabela do mundo tem as 15 ações da #3861', () => {
    assert.deepEqual(Object.keys(CAMPOS_ALVO_AG).sort(), ['agente_conta.acessos', 'agente_conta.adotar', 'agente_conta.chave', 'agente_conta.criar', 'agente_conta.editar',
      'agente_conta.importar', 'agente_conta.materializar', 'agente_conta.provedor_liberar', 'agente_conta.provedor_provar', 'agente_conta.reautenticar',
      'agente_conta.regras', 'agente_conta.remover', 'agente_conta.residuo_resolver', 'agente_conta.verificacao', 'agente_login.assumir']);
  });

  test('sem desafio: 403 com detalhes {acao, tipo}; desconhecido: expirado; alvo com campo a mais: divergente', () => {
    const { m, pedir, des } = novoMundo();
    const conta = m.contas.find((x) => x.conta_id === 'ct_time1');
    // reautenticar: o esquema deixa o desafio_id opcional, então o pedido sem ele chega à prova.
    const sem = pedir('POST', `${R}/contas/ct_time1/reautenticar`, { no_id: 'no-estacao' });
    assert.equal(sem.status, 403);
    assert.equal(sem.json.erro.codigo, 'auth.nivel3_obrigatorio');
    assert.deepEqual(sem.json.erro.detalhes, { acao: 'agente_conta.reautenticar', tipo: 'admin_nivel3' });
    const pes = pedir('POST', `${R}/contas/ct_pessoal1/reautenticar`, { no_id: 'no-estacao' });
    assert.equal(pes.json.erro.codigo, 'auth.reauth_titular_obrigatoria', 'conta pessoal pede o titular');
    assert.deepEqual(pes.json.erro.detalhes, { acao: 'agente_conta.reautenticar', tipo: 'titular_reauth' });
    assert.equal(m.divergencias.length, 0);
    assert.equal(pedir('DELETE', `${R}/contas/ct_time1`, { etag_base: conta.etag, desafio_id: `ds_${'9'.repeat(32)}` }).json.erro.codigo, 'auth.desafio_expirado');
    assert.equal(pedir('DELETE', `${R}/contas/ct_time1`, { etag_base: conta.etag, desafio_id: des('nivel3', 'agente_conta.remover', { conta_id: 'ct_time1', etag_base: conta.etag }) }).json.erro.codigo,
      'auth.desafio_acao_divergente', 'resumo antigo com campo a mais diverge');
    assert.equal(pedir('DELETE', `${R}/contas/ct_time1`, { etag_base: conta.etag, desafio_id: des('titular', 'agente_conta.remover', { conta_id: 'ct_time1' }) }).json.erro.codigo,
      'auth.desafio_acao_divergente', 'titular não vale pelo Nível 3');
    m.divergencias.length = 0;
    assert.equal(pedir('DELETE', `${R}/contas/ct_time1`, { etag_base: conta.etag, desafio_id: des('nivel3', 'agente_conta.remover', { conta_id: 'ct_time1' }) }).status, 202);
  });

  test('alvos exatos: editar só com os campos que vieram (apelido aparado), acessos, reautenticar admin×time, liberar 409', () => {
    const { m, pedir, des } = novoMundo();
    const t = m.contas.find((x) => x.conta_id === 'ct_time1');
    assert.equal(pedir('PATCH', `${R}/contas/ct_time1`, { apelido: ' Novo ', etag_base: t.etag, desafio_id: des('nivel3', 'agente_conta.editar', { conta_id: 'ct_time1', apelido: 'Novo' }) }).status, 200);
    assert.equal(pedir('PATCH', `${R}/contas/ct_time1`, { pausada: true, etag_base: t.etag }).status, 200, 'pausar no time não pede prova');
    assert.equal(pedir('PUT', `${R}/contas/ct_time1/acessos`, { quem_usa: 'lista', acessos: ['bia'], etag_base: t.etag, desafio_id: des('nivel3', 'agente_conta.acessos', { conta_id: 'ct_time1', quem_usa: 'lista', acessos: ['bia'] }) }).status, 200);
    assert.equal(pedir('POST', `${R}/contas/ct_time1/reautenticar`, { no_id: 'no-estacao', desafio_id: des('titular', 'agente_conta.reautenticar', { conta_id: 'ct_time1', no_id: 'no-estacao' }) }).json.erro.codigo,
      'auth.desafio_acao_divergente', 'admin em conta do time prova Nível 3');
    assert.equal(pedir('POST', `${R}/contas/ct_time1/reautenticar`, { no_id: 'no-estacao', desafio_id: des('nivel3', 'agente_conta.reautenticar', { conta_id: 'ct_time1', no_id: 'no-estacao' }) }).status, 202);
    m.perfil = 'membro';
    assert.equal(pedir('POST', `${R}/contas/ct_time1/materializar`, { no_id: 'no-estacao', desafio_id: des('titular', 'agente_conta.materializar', { conta_id: 'ct_time1', no_id: 'no-estacao' }) }).status, 202, 'membro: titular');
    m.perfil = 'admin';
    assert.equal(pedir('POST', `${R}/contas/ct_time1/verificacao`, { desafio_id: des('nivel3', 'agente_conta.verificacao', { conta_id: 'ct_time1' }) }).status, 200, 'no_id só se veio');
    m.liberacaoInvalida = true;
    assert.equal(pedir('POST', `${R}/provedores/claude/liberar`, { no_id: 'no-estacao', desafio_id: des('nivel3', 'agente_conta.provedor_liberar', { provedor: 'claude', no_id: 'no-estacao' }) }).json.erro.codigo, 'provedor.liberacao_invalida');
  });

  test('a tela repete uma vez no 403 de prova e no desafio vencido; divergente e 503 não repetem', async () => {
    const desf = instalarDomFalso();
    try {
      const { provaAg, textoErroAg } = await import(pathToFileURL(js('lazy/n4t-config-agentes.js')).href);
      const pedidos = [];
      const pedir = async (tipo, acao, alvo) => { pedidos.push({ tipo, acao, alvo }); return `ds_${pedidos.length}`; };
      const falhas = (lista) => { let i = 0; return async (d) => { const f = lista[i++]; if (f) throw f; return { d }; }; };
      // tipo null (pausar) e o servidor pede Nível 3: pede a prova do tipo dos detalhes e repete.
      let r = await provaAg(null, 'agente_conta.editar', { conta_id: 'c' }, falhas([{ codigo: 'auth.nivel3_obrigatorio', detalhes: { acao: 'agente_conta.editar', tipo: 'admin_nivel3' } }]), pedir);
      assert.deepEqual(r, { d: 'ds_1' });
      assert.equal(pedidos[0].tipo, 'admin_nivel3');
      r = await provaAg('titular_reauth', 'agente_conta.remover', { conta_id: 'c' }, falhas([{ codigo: 'auth.desafio_expirado' }]), pedir);
      assert.deepEqual(r, { d: 'ds_3' }, 'desafio novo, uma vez');
      await assert.rejects(provaAg('titular_reauth', 'agente_conta.remover', {}, falhas([{ codigo: 'auth.desafio_expirado' }, { codigo: 'auth.desafio_expirado' }]), pedir), (e) => e.codigo === 'auth.desafio_expirado', 'só uma vez');
      const antes = pedidos.length;
      await assert.rejects(provaAg('admin_nivel3', 'agente_conta.regras', {}, falhas([{ codigo: 'auth.desafio_acao_divergente' }]), pedir));
      await assert.rejects(provaAg('admin_nivel3', 'agente_conta.regras', {}, falhas([{ codigo: 'servidor.indisponivel', status: 503 }]), pedir));
      assert.equal(pedidos.length, antes + 2, 'sem repetir');
      assert.equal(await provaAg('admin_nivel3', 'x', {}, async () => ({}), async () => null), undefined, 'cancelou');
      for (const c of ['auth.desafio_acao_divergente', 'auth.dominio_desafio_invalido', 'servidor.indisponivel', 'provedor.liberacao_invalida']) {
        assert.ok(!/^Algo deu errado/.test(textoErroAg({ codigo: c, status: c === 'servidor.indisponivel' ? 503 : 403 })), c);
      }
    } finally { if (typeof desf === 'function') desf(); }
  });
});

describe('Mundo N4: GET do desafio e método aparelho (WIRE-1b-a, main 4a3afef)', () => {
  test('metodos_aceitos e acao_hash_sha256 como c3_pessoas.rs; flag do aparelho nasce desligada', () => {
    const m = new MundoN4();
    m.perfil = 'admin';
    const criar = (t) => m.responderN4({ metodo: 'POST', caminho: `/api/v1/auth/${t}/desafios`, busca: '', corpo: { acao_codigo: 'servidor.remover', alvo: { alvo: 'sp' } } }).json.desafio_id;
    const ler = (t, id) => m.responderN4({ metodo: 'GET', caminho: `/api/v1/auth/${t}/desafios/${id}`, busca: '', corpo: {} });
    const n3 = ler('nivel3', criar('nivel3'));
    assert.equal(n3.status, 200);
    assert.deepEqual(n3.json.metodos_aceitos, ['passkey']);
    assert.match(n3.json.acao_hash_sha256, /^[0-9a-f]{64}$/);
    assert.equal(n3.json.acao_codigo, 'servidor.remover');
    assert.deepEqual(ler('titular', criar('titular')).json.metodos_aceitos, ['passkey', 'senha_totp']);
    assert.equal(ler('nivel3', 'ds_inexistente').json.erro.codigo, 'auth.desafio_expirado');
    // Aparelho com a flag desligada: 403 claro antes de qualquer efeito.
    const id = criar('nivel3');
    const r = m.responderN4({ metodo: 'POST', caminho: `/api/v1/auth/nivel3/desafios/${id}/confirmar`, busca: '', corpo: { metodo: 'aparelho' } });
    assert.equal(r.status, 403);
    assert.equal(r.json.erro.codigo, 'auth.metodo_aparelho_desligado');
    m.nivel3PorAparelho = true;
    assert.deepEqual(ler('nivel3', criar('nivel3')).json.metodos_aceitos, ['passkey', 'aparelho']);
  });
});

describe('Pareamento de aparelho no formato de m1_aparelhos.rs (item G, #3870)', () => {
  test('parear {escopo_sugerido} e confirmar {sas, escopo}; {escopo} e nome reprovam', () => {
    assert.equal(conferirEsquema('POST', '/api/v1/aparelhos/parear', { escopo_sugerido: 'operacao' }), null);
    assert.ok(conferirEsquema('POST', '/api/v1/aparelhos/parear', { escopo: 'operacao' }), '{escopo} fora do esquema');
    assert.equal(conferirEsquema('POST', '/api/v1/aparelhos/parear/pa_1/confirmar', { sas: '4821', escopo: 'operacao' }), null);
    assert.ok(conferirEsquema('POST', '/api/v1/aparelhos/parear/pa_1/confirmar', { sas: '4821', escopo: 'operacao', nome: 'x' }), 'nome fora do esquema');
    const m = new MundoN4();
    const r = m.responderN4({ metodo: 'POST', caminho: '/api/v1/aparelhos/parear', busca: '', corpo: { escopo: 'operacao' } });
    assert.equal(r.status, 400, 'a divergência não é mais "conhecida"');
    assert.equal(m.divergenciasConhecidas.length, 0);
    const src = readFileSync(js('lazy/n4t-config-a.js'), 'utf8');
    assert.ok(src.includes("{ escopo_sugerido: escolha }"));
    assert.ok(!/nome: nome\.value/.test(src), 'confirmar sem nome');
  });
});

describe('H (#3874, main f7c8b49): PATCH de pessoa e limites do esquema', () => {
  test('PATCH /config/pessoas: Nível 3 em toda edição, alvo = corpo sem desafio_id + pessoa, sem etag_base', () => {
    const m = new MundoN4();
    m.perfil = 'admin';
    const r = (corpo) => m.responderN4({ metodo: 'PATCH', caminho: '/api/v1/config/pessoas/bia', busca: '', corpo });
    const des = (alvo) => {
      const id = m.responderN4({ metodo: 'POST', caminho: '/api/v1/auth/nivel3/desafios', busca: '', corpo: { acao_codigo: 'pessoas.editar', alvo } }).json.desafio_id;
      m.desafios.get(id).confirmado = true;
      return id;
    };
    assert.equal(r({ papel: 'usuario' }).status, 403, 'rebaixar também pede Nível 3');
    assert.equal(r({ papel: 'administrador', desafio_id: des({ papel: 'administrador', pessoa: 'bia' }), etag_base: 'pb' }).status, 400, 'etag_base fora do esquema');
    assert.equal(r({ papel: 'administrador', desafio_id: des({ papel: 'administrador', etag_base: 'pb', pessoa: 'bia' }) }).json.erro.codigo, 'auth.desafio_acao_divergente');
    assert.equal(r({ papel: 'administrador', desafio_id: des({ papel: 'administrador', pessoa: 'bia' }) }).status, 200);
    assert.equal(r({ perfil: 'operador', desafio_id: des({ perfil: 'operador', pessoa: 'bia' }) }).status, 400, 'perfil não existe no CorpoEditarPessoa');
    assert.deepEqual(m.divergenciasConhecidas, []);
    const src = readFileSync(js('lazy/n4t-config-a.js'), 'utf8');
    assert.ok(!src.includes('etag_base: txt(p.etag)'), 'tela sem etag_base no PATCH de pessoa');
  });

  test('conferirEsquema: minimum/maximum, null e camada "ambas"', () => {
    const P = '/api/v1/config/agentes/contas/ct_1';
    assert.equal(conferirEsquema('PATCH', P, { prioridade: 0 }), null);
    assert.equal(conferirEsquema('PATCH', P, { prioridade: 9999 }), null);
    assert.match(conferirEsquema('PATCH', P, { prioridade: 10000 }).motivo, /maximum 9999/);
    assert.match(conferirEsquema('PATCH', P, { prioridade: -1 }).motivo, /minimum 0/);
    assert.equal(conferirEsquema('PATCH', P, { sessoes_acordadas_max: null }), null);
    assert.match(conferirEsquema('PATCH', P, { sessoes_acordadas_max: 0 }).motivo, /minimum 1/);
    assert.match(conferirEsquema('PATCH', P, { sessoes_acordadas_max: 201 }).motivo, /maximum 200/);
    assert.match(conferirEsquema('PATCH', P, { apelido: null }).motivo, /tipo null/);
    assert.equal(conferirEsquema('POST', '/api/v1/config/rede/bloqueios', { cidr: '203.0.113.0/24', camada: 'ambas', motivo: 'x' }), null);
    assert.equal(FORA_DO_ESQUEMA_CONHECIDO.length, 0);
  });
});

describe('Pareamento: tetos da main a95fd11 (M1-WIRE-1b-b1)', () => {
  test('429 pareamento_pendentes_demais, 409 sas_divergente/pareamento_queimado no mundo e na tela', async () => {
    const m = new MundoN4();
    m.perfil = 'admin';
    const parear = () => m.responderN4({ metodo: 'POST', caminho: '/api/v1/aparelhos/parear', busca: '', corpo: { escopo_sugerido: 'operacao' } });
    const conf = (id, sas) => m.responderN4({ metodo: 'POST', caminho: `/api/v1/aparelhos/parear/${id}/confirmar`, busca: '', corpo: { sas, escopo: 'operacao' } });
    const ids = [1, 2, 3, 4].map(() => parear().json.desafio_id);
    const r429 = parear();
    assert.equal(r429.status, 429);
    assert.equal(r429.json.erro.codigo, 'pareamento_pendentes_demais');
    assert.equal(r429.json.erro.detalhes.teto, 'pessoa');
    assert.equal(conf(ids[0], '0000').json.erro.codigo, 'sas_divergente');
    assert.equal(conf(ids[0], '0000').json.erro.codigo, 'sas_divergente');
    assert.equal(conf(ids[0], '0000').json.erro.codigo, 'pareamento_queimado', 'terceira queima');
    assert.equal(conf(ids[0], '4821').status, 409, 'queimado não volta');
    assert.equal(conf(ids[1], '4821').status, 200);
    m.queimarPareamentos();
    assert.equal(conf(ids[2], '4821').json.erro.codigo, 'pareamento_queimado', '15 falhas em 15 min queimam os pendentes');
    assert.equal(parear().status, 201, 'queimado e confirmado não contam no teto');

    const des = instalarDomFalso();
    try {
      const { erroPareamento } = await import(pathToFileURL(js('lazy/n4t-config-a.js')).href);
      const { ErroApi } = await import(pathToFileURL(js('api.js')).href);
      const e429 = erroPareamento(new ErroApi(429, { codigo: 'pareamento_pendentes_demais', detalhes: { retry_after_s: 95, teto: 'origem' } }));
      assert.match(e429.texto, /desta rede demais/);
      assert.match(e429.texto, /2 min/);
      assert.equal(e429.fechar, true);
      assert.equal(erroPareamento(new ErroApi(409, { codigo: 'sas_divergente' })).fechar, false);
      const q = erroPareamento(new ErroApi(409, { codigo: 'pareamento_queimado' }));
      assert.match(q.texto, /gere outro código/);
      assert.equal(q.fechar, true);
      assert.equal(erroPareamento(new ErroApi(410, { codigo: 'pareamento_vencido' })).fechar, true);
    } finally { des(); }
  });

  test('confirmar do desafio não manda verificacao_usuario (400 desde a a95fd11)', () => {
    for (const f of ['lazy/n4t-desafio.js', 'lazy/servidores-api.js']) {
      let src = '';
      try { src = readFileSync(js(f), 'utf8'); } catch { continue; }
      assert.ok(!src.includes('verificacao_usuario'), f);
    }
    assert.ok(!readFileSync(new URL('./n4t-mundo.mjs', import.meta.url), 'utf8').includes("'verificacao_usuario'"));
  });
});

describe('I (#3891): a tela mostra nome e plataforma do pedido de pareamento', () => {
  test('GET /aparelhos/parear/{id} no mundo cabe no esquema e nunca traz o SAS', () => {
    const m = new MundoN4();
    m.perfil = 'admin';
    const id = m.responderN4({ metodo: 'POST', caminho: '/api/v1/aparelhos/parear', busca: '', corpo: { escopo_sugerido: 'operacao' } }).json.desafio_id;
    const c = `/api/v1/aparelhos/parear/${id}`;
    const r = m.responderN4({ metodo: 'GET', caminho: c, busca: '', corpo: {} });
    assert.equal(r.status, 200);
    assert.equal(conferirResposta('GET', c, r.status, r.json), null);
    assert.equal(r.json.nome, 'Pixel <b>da Bia</b>');
    assert.equal(r.json.plataforma, 'android');
    assert.ok(!('sas' in r.json));
    // A conferência de resposta pega campo faltando e const errado.
    const { nome: _n, ...semNome } = r.json;
    assert.match(conferirResposta('GET', c, 200, semNome), /falta nome/);
    assert.match(conferirResposta('GET', c, 200, { ...r.json, estado: 'aberto' }), /estado: const/);
    m.aparelhoAindaNaoLeu = true;
    const f = m.responderN4({ metodo: 'GET', caminho: c, busca: '', corpo: {} });
    assert.equal(f.json.erro.codigo, 'pareamento_fase_invalida');
    assert.equal(conferirResposta('GET', c, f.status, f.json), null);
    assert.equal(m.responderN4({ metodo: 'GET', caminho: '/api/v1/aparelhos/parear/pa_nao', busca: '', corpo: {} }).status, 404);
  });

  test('a tela lê o pedido, mostra nome e plataforma como texto e o confirmar segue {sas, escopo}', () => {
    const src = readFileSync(js('lazy/n4t-config-a.js'), 'utf8');
    assert.ok(src.includes("ler(`/api/v1/aparelhos/parear/${enc(p.desafio_id)}`)"));
    assert.ok(src.includes("seguro(d.nome, 'sem nome')") && src.includes("seguro(d.plataforma, 'desconhecida')"), 'texto de fora por seguro (M-73)');
    assert.ok(src.includes('{ sas: sas.value.trim(), escopo: escolha }'));
    assert.ok(!/innerHTML|insertAdjacentHTML/.test(src));
  });
});

describe('J (#3900, main 0ecf891, WIRE-1b-b2)', () => {
  const b64u = (t) => Buffer.from(t).toString('base64url');
  test('login: segundo passo no lazy, 401 genérico e 429 com Retry-After trava o botão até o fim', async () => {
    const pedidos = [];
    let n = 0;
    const resp = (dados, status = 200, cab = {}) => new Response(JSON.stringify(dados), { status, headers: { 'content-type': 'application/json', ...cab } });
    const erroS44 = (status, codigo, cab) => resp({ ok: false, erro: { codigo, mensagem: codigo, pode_repetir: status === 429 } }, status, cab);
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = async (url, opts = {}) => {
      const caminho = new URL(String(url), 'http://x').pathname;
      const corpo = opts.body ? JSON.parse(opts.body) : {};
      pedidos.push({ caminho, corpo });
      if (caminho === '/api/v1/sessao-web/entrar') return resp({ ok: true, requer_dois_passos: true, desafio_id: 'pw_' + 'a'.repeat(40), expira_em: 0, metodos: ['totp', 'recuperacao'] });
      if (caminho === '/api/v1/sessao-web/dois-passos/verificar') {
        n += 1;
        if (n === 1) return erroS44(401, 'auth.credenciais_invalidas');
        if (n === 2) return erroS44(429, 'acesso.taxa_excedida', { 'retry-after': '2' });
        return resp({ ok: true, pessoa: 'ana', nome: 'Ana', papel: 'administrador', versao_ativos: 'x' });
      }
      return erroS44(404, 'rota.inexistente');
    };
    const des = instalarDomFalso();
    try {
      // Os formatos que a tela espera cabem no esquema (Erro com pode_repetir; 429 declarado).
      assert.equal(conferirResposta('POST', '/api/v1/sessao-web/dois-passos/verificar', 429, { ok: false, erro: { codigo: 'acesso.taxa_excedida', mensagem: 'x', pode_repetir: true } }), null);
      assert.equal(conferirEsquema('POST', '/api/v1/sessao-web/dois-passos/verificar', { desafio_id: 'pw_1', codigo_totp: '123456' }), null);
      const L = await import(pathToFileURL(js('lazy/login-dois-passos.js')).href);
      const { h } = await import(pathToFileURL(js('dom.js')).href);
      assert.deepEqual(L.corpoVerificar('d1', ' 123 456 '), { desafio_id: 'd1', codigo_totp: '123456' });
      assert.deepEqual(L.corpoVerificar('d1', 'abcd-efgh'), { desafio_id: 'd1', codigo_recuperacao: 'abcd-efgh' });
      assert.equal(L.textoEspera(65), '1 min 05 s');
      assert.equal(L.textoEspera(40), '40 s');
      const caixa = h('div');
      document.body.append(caixa);
      const pessoa = h('input'); pessoa.value = 'ana';
      const senha = h('input'); senha.value = 'senha-bem-longa';
      const bt = h('button');
      const alerta = h('div');
      const form = h('form');
      caixa.append(form, alerta);
      let iniciou = 0;
      await L.entrar(form, alerta, pessoa, senha, bt, async () => { iniciou += 1; });
      assert.equal(iniciou, 0, 'sem cookie ainda: não inicia a sessão');
      assert.equal(form.hidden, true);
      assert.equal(senha.value, '', 'senha zerada');
      const f2 = caixa.querySelector('[data-login="dois-passos"]');
      assert.ok(f2, 'formulário do código');
      const cod = f2.querySelector('input[name="codigo-2p"]');
      const ok2 = f2.querySelector('[data-acao="entrar-2p"]');
      const enviar = async (v) => { cod.value = v; f2.dispatch('submit', { preventDefault() {} }); for (let i = 0; i < 20; i++) await new Promise((r) => setTimeout(r, 1)); };
      await enviar('111111');
      assert.match(alerta.textContent, /Código não confere/);
      assert.equal(form.hidden, true, '401 não derruba o formulário (aoNaoAutenticado fora)');
      await enviar('222222');
      assert.equal(ok2.disabled, true, '429 trava o botão');
      assert.match(alerta.textContent, /Tente de novo em 2 s/);
      await enviar('333333');
      assert.equal(pedidos.filter((p) => p.caminho.endsWith('/verificar')).length, 2, 'travado: não manda');
      await new Promise((r) => setTimeout(r, 2300));
      assert.equal(ok2.disabled, false, 'destrava quando o Retry-After acaba');
      await enviar('444444');
      assert.equal(iniciou, 1, 'cookie veio: inicia a sessão');
      assert.deepEqual(pedidos.filter((p) => p.caminho.endsWith('/verificar')).map((p) => p.corpo.codigo_totp), ['111111', '222222', '444444']);
      assert.ok(pedidos.every((p) => !p.caminho.endsWith('/verificar') || p.corpo.desafio_id === 'pw_' + 'a'.repeat(40)));
    } finally { des(); globalThis.fetch = fetchOrig; }
    const principal = readFileSync(js('main.js'), 'utf8');
    assert.ok(principal.includes("import('./lazy/login-dois-passos.js')") && !principal.includes('Pessoa ou senha incorretas'), 'login fora do pacote inicial (C-33)');
  });

  test('autorizados: 403 no.isolamento_usuario_so com texto claro; sino marca aviso de segurança', async () => {
    assert.equal(conferirResposta('PUT', '/api/v1/nos/no-1/autorizados', 403, { ok: false, erro: { codigo: 'no.isolamento_usuario_so', mensagem: 'x', pode_repetir: false } }), null);
    const des = instalarDomFalso();
    try {
      const { textoErroAutorizados } = await import(pathToFileURL(js('lazy/nos.js')).href);
      const { ErroApi } = await import(pathToFileURL(js('api.js')).href);
      assert.match(textoErroAutorizados(new ErroApi(403, { codigo: 'no.isolamento_usuario_so', mensagem: 'x' })), /usuário do sistema de outra pessoa.*nem para administrador/);
      assert.match(textoErroAutorizados(new ErroApi(403, { codigo: 'acesso.negado', mensagem: 'Só o dono.' })), /acesso\.negado/);
      const { cartaoAviso } = await import(pathToFileURL(js('lazy/n3a-porti.js')).href);
      // Formato de visao_linha (c6_avisos.rs) para o aviso de m1_primeira_entrada.rs.
      const aviso = { id: 'av1', ref: 'r1', titulo: 'Aparelho novo entrou na sua conta', detalhe: 'Um aparelho novo entrou com senha e código de dois passos, só com leitura. Se não foi você, revogue o aparelho e troque a senha.', gravidade: 'critico', categoria: 'aviso', origem_tipo: 'seguranca', origem_id: 'ap_1', rota_destino: null, area_id: null, ocorrencias: 1, lido: false, lido_em: null, sinais_texto: [], criado_em: 0, atualizado_em: 0 };
      const el = cartaoAviso({ render() {} }, aviso);
      assert.ok(el.textContent.includes('Aparelho novo entrou na sua conta') && el.textContent.includes('revogue o aparelho'));
      const selo = el.querySelector('.selo');
      assert.equal(selo.textContent, 'segurança');
      assert.ok(selo.classList.contains('erro'));
    } finally { des(); }
    void b64u;
  });
});

describe('Revisão #3922: segundo passo do login nunca prende a pessoa', () => {
  async function montar(expiraEm) {
    let n401 = 0;
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = async (url) => {
      const caminho = new URL(String(url), 'http://x').pathname;
      const r = (dados, status = 200) => new Response(JSON.stringify(dados), { status, headers: { 'content-type': 'application/json' } });
      if (caminho === '/api/v1/sessao-web/entrar') return r({ ok: true, requer_dois_passos: true, desafio_id: 'pw_1', expira_em: expiraEm, metodos: ['totp'] });
      n401 += 1;
      return r({ ok: false, erro: { codigo: 'auth.credenciais_invalidas', mensagem: 'x', pode_repetir: false } }, 401);
    };
    const des = instalarDomFalso();
    const L = await import(pathToFileURL(js('lazy/login-dois-passos.js')).href);
    const { h } = await import(pathToFileURL(js('dom.js')).href);
    const caixa = h('div'); document.body.append(caixa);
    const pessoa = h('input'); pessoa.value = 'ana';
    const senha = h('input'); senha.value = 'senha-bem-longa';
    const form = h('form'); const alerta = h('div');
    caixa.append(form, alerta);
    await L.entrar(form, alerta, pessoa, senha, h('button'), async () => {});
    const f2 = caixa.querySelector('[data-login="dois-passos"]');
    const fim = () => { des(); globalThis.fetch = fetchOrig; };
    const enviar = async (v) => { f2.querySelector('input[name="codigo-2p"]').value = v; f2.dispatch('submit', { preventDefault() {} }); for (let i = 0; i < 20; i++) await new Promise((r) => setTimeout(r, 1)); };
    return { L, caixa, form, alerta, f2, enviar, fim, n: () => n401 };
  }

  test('botão "Voltar para a senha" sempre visível e 5 recusas seguidas voltam sozinhas', async () => {
    const a = await montar(0);
    try {
      assert.ok(a.f2.querySelector('[data-acao="voltar-senha"]'), 'botão visível desde o início');
      for (let i = 0; i < a.L.FALHAS_ATE_QUEIMAR - 1; i++) await a.enviar('111111');
      assert.equal(a.form.hidden, true, 'ainda no código');
      await a.enviar('111111');
      assert.equal(a.form.hidden, false, 'na 5ª volta para a senha');
      assert.equal(a.caixa.querySelector('[data-login="dois-passos"]'), null);
      assert.match(a.alerta.textContent, /Entre de novo com a senha/);
      assert.equal(a.n(), 5);
    } finally { a.fim(); }
    const b = await montar(0);
    try {
      b.f2.querySelector('[data-acao="voltar-senha"]').dispatch('click');
      assert.equal(b.form.hidden, false);
      assert.equal(b.caixa.querySelector('[data-login="dois-passos"]'), null);
    } finally { b.fim(); }
  });

  test('vencido o expira_em, volta para a senha sozinho', async () => {
    const a = await montar(Math.floor(Date.now() / 1000) + 1);
    try {
      assert.equal(a.form.hidden, true);
      await new Promise((r) => setTimeout(r, 1300));
      assert.equal(a.form.hidden, false);
      assert.match(a.alerta.textContent, /venceu/);
    } finally { a.fim(); }
  });
});

describe('T1 (#3971, onda das ações): revogar pessoa, abrir publicado ao público e limites de banda', () => {
  const b64 = (t) => Buffer.from(t).toString('base64url');
  function novoMundo() {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    const pedir = (metodo, caminho, corpo = {}, busca = '') => m.responderN4({ metodo, caminho, busca, corpo });
    const des = (acao_codigo, alvo) => {
      const base = '/api/v1/auth/nivel3/desafios';
      const id = pedir('POST', base, { acao_codigo, alvo }).json.desafio_id;
      const conf = (corpo) => pedir('POST', `${base}/${id}/confirmar`, corpo);
      const { challenge } = conf({ metodo: 'passkey' }).json.opcoes_webauthn;
      conf({ metodo: 'passkey', resposta_webauthn: { credentialIdB64url: b64('c'), clientDataJsonB64url: b64(JSON.stringify({ challenge })), authenticatorDataB64url: b64('a'), signatureB64url: b64('s') } });
      return id;
    };
    return { m, pedir, des };
  }

  test('pessoa_revogar no mundo como c3_pessoas.rs: impacto, suspender só com desafio_id, Nível 3 {pessoa}, 409', () => {
    const { m, pedir, des } = novoMundo();
    const imp = pedir('GET', '/api/v1/config/pessoas/bia/impacto-desativacao');
    assert.equal(imp.status, 200);
    assert.deepEqual(Object.keys(imp.json.impacto).sort(), ['agenda_itens_ligados', 'aparelhos_ativos', 'apps', 'areas', 'chaves_para_rotacionar', 'contas_agente_pessoais', 'contas_agente_time_em_nos_da_pessoa', 'sessoes_web_ativas']);
    assert.equal(pedir('GET', '/api/v1/config/pessoas/ninguem/impacto-desativacao').status, 404);
    const S = '/api/v1/config/pessoas/bia/suspender';
    assert.equal(pedir('POST', S, { motivo: 'x' }).json.erro.codigo, 'contrato.campo_invalido', 'corpo só com desafio_id');
    assert.equal(pedir('POST', S, {}).status, 403, 'sem prova');
    assert.equal(pedir('POST', S, { desafio_id: des('pessoas.suspender', { pessoa: 'ana' }) }).json.erro.codigo, 'auth.desafio_acao_divergente');
    assert.equal(pedir('POST', S, { desafio_id: des('pessoas.editar', { pessoa: 'bia' }) }).json.erro.codigo, 'auth.desafio_acao_divergente');
    const r = pedir('POST', S, { desafio_id: des('pessoas.suspender', { pessoa: 'bia' }) });
    assert.equal(r.status, 200);
    assert.equal(r.json.pessoa.estado, 'suspensa');
    assert.deepEqual(Object.keys(r.json.cascata).sort(), ['agenda', 'apps', 'areas_derrubadas', 'navegador', 'pendencias', 'ptys_encerrados', 'sessoes_web_derrubadas', 'terminais']);
    assert.equal(m.pessoas.find((p) => p.pessoa === 'bia').estado, 'suspensa');
    assert.equal(pedir('POST', S, { desafio_id: des('pessoas.suspender', { pessoa: 'bia' }) }).json.erro.codigo, 'conta.ja_suspensa');
    m.perfil = 'membro';
    assert.equal(pedir('POST', '/api/v1/config/pessoas/ana/suspender', {}).status, 403, 'só administrador');
    assert.deepEqual(m.divergencias.filter((d) => d.esquema), [], 'nada fora do esquema');
  });

  test('publicado_abrir_publico no mundo como c4_apps.rs: PATCH {etag_base, visibilidade} e liberar com config_hash_sha256', () => {
    const { m, pedir, des } = novoMundo();
    const p = m.publicados[0];
    const P = `/api/v1/publicados/${p.slug}`;
    assert.equal(pedir('PATCH', P, { etag_base: p.etag, visibilidade: 'publico', desafio_id: 'd'.repeat(32) }).json.erro.codigo, 'requisicao.fora_do_esquema', 'PATCH não leva desafio_id');
    m.divergencias.length = 0;
    assert.equal(pedir('PATCH', P, { etag_base: 'velho', visibilidade: 'publico' }).json.erro.codigo, 'publicado.etag_conflito');
    const r = pedir('PATCH', P, { etag_base: p.etag, visibilidade: 'publico' });
    assert.equal(r.status, 200);
    assert.equal(r.json.pendente_liberacao, true);
    const hash = r.json.publicado.config_hash_sha256;
    assert.match(hash, /^[0-9a-f]{64}$/);
    const L = `${P}/liberar`;
    assert.equal(pedir('POST', L, { config_hash_sha256: 'ABC' }).json.erro.codigo, 'requisicao.fora_do_esquema', 'hash fora do pattern do esquema (o Rust: 400)');
    m.divergencias.length = 0;
    assert.equal(pedir('POST', L, { config_hash_sha256: hash }).status, 403, 'sem Nível 3');
    assert.equal(pedir('POST', L, { config_hash_sha256: hash, desafio_id: des('publicados.liberar', { publicado: p.slug }) }).json.erro.codigo, 'auth.desafio_acao_divergente', 'alvo sem o hash diverge');
    m.mudarConfigAntesDeLiberar = true;
    assert.equal(pedir('POST', L, { config_hash_sha256: hash, desafio_id: des('publicados.liberar', { publicado: p.slug, config_hash_sha256: hash }) }).json.erro.codigo, 'publicado.hash_divergente');
    const novo = p.config_hash_sha256;
    const ok = pedir('POST', L, { config_hash_sha256: novo, desafio_id: des('publicados.liberar', { publicado: p.slug, config_hash_sha256: novo }) });
    assert.equal(ok.status, 200);
    assert.equal(ok.json.pendente_liberacao, false);
    assert.deepEqual(respostaNoEsquema('POST', '/api/v1/publicados/{slug}/liberar', ok.status, ok.json), []);
    assert.equal(p.visibilidade, 'publico');
    assert.equal(m.liberacoes, 1);
    m.perfil = 'membro';
    assert.equal(pedir('POST', L, { config_hash_sha256: novo }).status, 403);
    assert.deepEqual(m.divergencias.filter((d) => d.esquema), [], 'nada fora do esquema (a divergência de alvo acima é proposital)');
  });

  test('rede_banda_limite_* no mundo como c11_rede.rs: POST sem desafio_id → 201 {limite}; DELETE ?id= → 200 {id}', () => {
    const { m, pedir } = novoMundo();
    const L = '/api/v1/config/rede/banda/limites';
    const base = { alvo_tipo: 'app', alvo_ref: 'garimpo', classe: 'servicos', teto_saida_kbit: 1024 };
    assert.equal(pedir('POST', L, { ...base, desafio_id: 'd'.repeat(32) }).json.erro.codigo, 'requisicao.fora_do_esquema', 'EntradaLimiteItem não aceita desafio_id');
    m.divergencias.length = 0;
    assert.equal(pedir('POST', L, { ...base, classe: 'interativo' }).json.erro.codigo, 'rede.item_interativo');
    assert.equal(pedir('POST', L, { ...base, teto_saida_kbit: 100 }).json.erro.codigo, 'rede.entrada_invalida');
    assert.equal(pedir('POST', L, { ...base, cota_acao: 'limitar' }).json.erro.codigo, 'rede.entrada_invalida');
    const r = pedir('POST', L, base);
    assert.equal(r.status, 201);
    assert.equal(r.json.limite.alvo_ref, 'garimpo');
    assert.equal(r.json.limite.cota_acao, 'avisar', 'cota_acao padrão avisar');
    assert.match(r.json.limite.id, /^[A-Za-z0-9_-]{8,64}$/);
    assert.ok(!('etag' in r.json.limite), 'LinhaLimiteBanda não tem etag');
    const id = r.json.limite.id;
    const velho = pedir('DELETE', `${L}/${id}`);
    assert.ok(velho === null || velho.status === 404, '/limites/{id} não existe no Rust');
    assert.ok(m.rede.limites.some((x) => x.id === id), 'e não remove nada');
    assert.equal(pedir('DELETE', L, {}, '').json.erro.codigo, 'rede.entrada_invalida', 'sem ?id=');
    const d = pedir('DELETE', L, {}, `id=${encodeURIComponent(id)}`);
    assert.equal(d.status, 200);
    assert.equal(d.json.id, id);
    assert.deepEqual(respostaNoEsquema('DELETE', L, d.status, d.json), []);
    // O esquema da integração já declara o 201 do POST (limite_gravar_impl).
    assert.deepEqual(respostaNoEsquema('POST', L, r.status, r.json), []);
    assert.equal(pedir('DELETE', L, {}, `id=${encodeURIComponent(id)}`).status, 404);
    m.rede.limites = Array.from({ length: 64 }, (_, i) => ({ ...base, id: `lim-${String(i).padStart(16, '0')}` }));
    assert.equal(pedir('POST', L, base).json.erro.codigo, 'rede.limites_maximo');
    assert.deepEqual(m.divergencias, []);
  });

  test('telas: corpoLimite com as travas do validar_limite_item, prévia do impacto e repetição única do desafio', async () => {
    const { corpoLimite } = await import(jsUrl('lazy/n4t-rede.js'));
    const f = { alvo_tipo: 'app', alvo_ref: ' garimpo ', classe: 'servicos', teto_saida: '1024', teto_entrada: '', cota_gib: '', cota_acao: 'avisar', cota_limitar: '' };
    assert.deepEqual(corpoLimite(f), { alvo_tipo: 'app', alvo_ref: 'garimpo', classe: 'servicos', teto_saida_kbit: 1024, cota_acao: 'avisar' });
    assert.deepEqual(corpoLimite({ ...f, teto_saida: '', cota_gib: '2', cota_acao: 'limitar', cota_limitar: '512' }),
      { alvo_tipo: 'app', alvo_ref: 'garimpo', classe: 'servicos', cota_mensal_bytes: 2 * 1024 ** 3, cota_acao: 'limitar', cota_limitar_kbit: 512 });
    assert.throws(() => corpoLimite({ ...f, classe: 'interativo' }), /interativo/);
    assert.throws(() => corpoLimite({ ...f, alvo_ref: 'a b' }), /Item/);
    assert.throws(() => corpoLimite({ ...f, teto_saida: '100' }), /256/);
    assert.throws(() => corpoLimite({ ...f, teto_saida: '', cota_gib: '0.05' }), /100 MiB/);
    assert.throws(() => corpoLimite({ ...f, cota_acao: 'limitar' }), /cota/);
    assert.throws(() => corpoLimite({ ...f, teto_saida: '' }), /teto ou uma cota/);
    const { m } = novoMundo();
    assert.equal(m.responderN4({ metodo: 'POST', caminho: '/api/v1/config/rede/banda/limites', busca: '', corpo: corpoLimite(f) }).status, 201, 'o corpo da tela passa no mundo');

    const { resumoImpacto, textoSuspensao, comNivel3Cfg } = await import(jsUrl('lazy/n4t-config-a.js'));
    const imp = resumoImpacto(m.responderN4({ metodo: 'GET', caminho: '/api/v1/config/pessoas/bia/impacto-desativacao', busca: '', corpo: {} }).json);
    assert.ok(imp.linhas[0].includes('2 sessão') && imp.linhas[0].includes('1 aparelho'));
    assert.ok(imp.linhas.some((l) => l.includes('achados')) && imp.linhas.some((l) => l.includes('3 item')));
    assert.deepEqual(imp.chaves, ['OPENAI_KEY']);
    assert.deepEqual(resumoImpacto({}).chaves, []);
    assert.match(textoSuspensao('Bia', { cascata: { sessoes_web_derrubadas: 2, pendencias: ['c5:x'] } }), /Bia suspenso: 2 .*c5:x/);

    const { comNivel3, visibilidadeDe } = await import(jsUrl('lazy/n4t-apps.js'));
    assert.equal(visibilidadeDe({ visibilidade: 'time' }), 'time');
    assert.equal(visibilidadeDe({ visibilidade: 'publico' }), 'publico');
    assert.equal(visibilidadeDe({ quem_ve: 'senha' }), 'time', 'formato antigo não conta');
    for (const fn of [comNivel3Cfg, comNivel3]) {
      const pedidos = [];
      const obter = async (tipo, corpo) => { pedidos.push([tipo, corpo]); return `ds_${pedidos.length}`; };
      let n = 0;
      const r = await fn('x.y', { a: 1 }, async (d) => { if (++n === 1) throw { codigo: 'auth.desafio_expirado' }; return { d }; }, obter);
      assert.deepEqual(r, { d: 'ds_2' }, 'repete uma vez com desafio novo');
      assert.deepEqual(pedidos.map((x) => x[0]), ['admin_nivel3', 'admin_nivel3']);
      await assert.rejects(fn('x.y', {}, async () => { throw { codigo: 'auth.desafio_expirado' }; }, obter), (e) => e.codigo === 'auth.desafio_expirado', 'só uma vez');
      assert.equal(await fn('x.y', {}, async () => ({}), async () => null), null, 'cancelou');
    }
  });
});

describe('T2 (#3978, decisão #1620): projetos da pessoa são as áreas', () => {
  const b64 = (t) => Buffer.from(t).toString('base64url');
  function novoMundo() {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    const pedir = (metodo, caminho, corpo = {}) => m.responderN4({ metodo, caminho, busca: '', corpo });
    const des = (acao_codigo, alvo) => {
      const base = '/api/v1/auth/nivel3/desafios';
      const id = pedir('POST', base, { acao_codigo, alvo }).json.desafio_id;
      const conf = (corpo) => pedir('POST', `${base}/${id}/confirmar`, corpo);
      const { challenge } = conf({ metodo: 'passkey' }).json.opcoes_webauthn;
      conf({ metodo: 'passkey', resposta_webauthn: { credentialIdB64url: b64('c'), clientDataJsonB64url: b64(JSON.stringify({ challenge })), authenticatorDataB64url: b64('a'), signatureB64url: b64('s') } });
      return id;
    };
    return { m, pedir, des };
  }

  test('PUT /areas/{id}/membros no mundo como c3_admin.rs (A4): CorpoMembros com etag_base, área, contas, CAS e Nível 3 {etag_base, membros, area}', () => {
    const { m, pedir, des } = novoMundo();
    assert.ok(ehRotaN4('/api/v1/areas/clientes/membros', 'PUT') && !ehRotaN4('/api/v1/areas', 'GET') && !ehRotaN4('/api/v1/areas/clientes/membros', 'GET'));
    const P = '/api/v1/areas/clientes/membros';
    const membros = [{ pessoa: 'ana', papel_area: 'administrador' }, { pessoa: 'bia', papel_area: 'operador' }];
    const etag = m.detalheArea('clientes').json.area.etag_membros;
    assert.match(etag, /^[0-9a-f]{32}$/);
    assert.equal(pedir('PUT', P, { membros }).json.erro.codigo, 'requisicao.fora_do_esquema', 'etag_base é obrigatório (A4)');
    assert.equal(pedir('PUT', P, { etag_base: etag, membros, extra: 1 }).json.erro.codigo, 'requisicao.fora_do_esquema');
    m.divergencias.length = 0;
    assert.equal(pedir('PUT', P, { etag_base: etag, membros: [{ pessoa: 'bia', papel_area: 'admin' }] }).json.erro.codigo, 'requisicao.fora_do_esquema', 'nunca "admin"');
    m.divergencias.length = 0;
    assert.equal(pedir('PUT', '/api/v1/areas/nada/membros', { etag_base: etag, membros }).json.erro.codigo, 'area.nao_encontrada');
    assert.equal(pedir('PUT', P, { etag_base: etag, membros: [{ pessoa: 'zeca', papel_area: 'operador' }] }).json.erro.codigo, 'conta.nao_encontrada');
    const velho = pedir('PUT', P, { etag_base: 'velho', membros, desafio_id: des('areas.membros_definir', { etag_base: 'velho', membros, area: 'clientes' }) });
    assert.equal(velho.status, 409);
    assert.equal(velho.json.erro.codigo, 'area.conflito_versao');
    assert.equal(velho.json.erro.detalhes.etag_atual, etag, '409 traz o etag atual');
    assert.equal(pedir('PUT', P, { etag_base: etag, membros }).status, 403, 'sem prova');
    assert.equal(pedir('PUT', P, { etag_base: etag, membros, desafio_id: des('areas.membros_definir', { membros, area: 'clientes' }) }).json.erro.codigo, 'auth.desafio_acao_divergente', 'alvo sem o etag_base diverge');
    m.divergencias.length = 0;
    // outra escrita entre a prova e o commit: 409 depois da prova, nada gravado do pedido
    m.pessoas.push({ pessoa: 'davi', nome: 'Davi', estado: 'ativa', escopo_acesso: 'completo', papel: 'usuario', etag: 'pd' });
    m.conflitoMembrosDepoisDaProva = { pessoa: 'davi', papel_area: 'operador' };
    const depois = pedir('PUT', P, { etag_base: etag, membros, desafio_id: des('areas.membros_definir', { etag_base: etag, membros, area: 'clientes' }) });
    assert.equal(depois.json.erro.codigo, 'area.conflito_versao');
    assert.deepEqual(m.areasMembros.get('clientes').membros.map((x) => x.pessoa), ['ana', 'davi'], 'só a escrita da outra aba ficou');
    const e2 = depois.json.erro.detalhes.etag_atual;
    const m2 = [...membros, { pessoa: 'davi', papel_area: 'operador' }];
    const r = pedir('PUT', P, { etag_base: e2, membros: m2, desafio_id: des('areas.membros_definir', { etag_base: e2, membros: m2, area: 'clientes' }) });
    assert.equal(r.status, 200);
    assert.equal(r.json.ajudante, 'pendente');
    assert.match(r.json.etag_membros, /^[0-9a-f]{32}$/);
    assert.notEqual(r.json.etag_membros, e2, 'etag novo vale para a próxima gravação');
    assert.equal(r.json.etag_membros, m.detalheArea('clientes').json.area.etag_membros);
    assert.deepEqual(respostaNoEsquema('PUT', '/api/v1/areas/{id}/membros', r.status, r.json), []);
    assert.deepEqual(m.areasMembros.get('clientes').membros.map((x) => x.pessoa), ['ana', 'bia', 'davi']);
    m.pessoas.find((p) => p.pessoa === 'bia').escopo_acesso = 'so_apps';
    assert.equal(pedir('PUT', P, { etag_base: r.json.etag_membros, membros }).json.erro.codigo, 'area.so_apps_proibido');
    m.areasMembros.get('clientes').arquivada = true;
    assert.equal(pedir('PUT', P, { etag_base: r.json.etag_membros, membros }).json.erro.codigo, 'recurso.conflito');
    // GET /areas do servidor simulado + membros só para administrador.
    const lista = () => ({ ok: true, areas: [{ id: 'trabalho', nome: 'Trabalho', arquivada: false }, { id: 'nova', nome: 'Nova', arquivada: false }] });
    const adm = m.complementarAreas(lista());
    assert.deepEqual(adm.areas[0].membros.map((x) => x.pessoa), ['ana', 'bia']);
    assert.match(adm.areas[0].etag_membros, /^[0-9a-f]{32}$/, 'etag_membros só para administrador');
    assert.deepEqual(adm.areas[1].membros, [], 'área nova sem membros entra no mundo');
    m.perfil = 'membro';
    assert.ok(!('membros' in m.complementarAreas(lista()).areas[0]), 'membro não vê a lista');
    assert.ok(!('etag_membros' in m.complementarAreas(lista()).areas[0]), 'nem o etag_membros');
    assert.ok(!('etag_membros' in m.detalheArea('trabalho').json.area));
    assert.deepEqual(m.divergencias.filter((d) => d.esquema), []);
  });

  test('tela: áreas da pessoa e plano de PUT por área (entra, sai, troca de papel, arquivada fica de fora)', async () => {
    const { areasDaPessoa, planoProjetos, PAPEIS_AREA } = await import(jsUrl('lazy/n4t-config-a.js'));
    assert.deepEqual(PAPEIS_AREA.map((x) => x[0]), ['operador', 'somente_leitura', 'administrador']);
    const areas = [
      { id: 'trabalho', nome: 'Trabalho', membros: [{ pessoa: 'ana', papel_area: 'administrador' }, { pessoa: 'BIA', papel_area: 'operador' }] },
      { id: 'clientes', nome: 'Clientes', membros: [{ pessoa: 'ana', papel_area: 'administrador' }] },
      { id: 'velha', nome: 'Velha', arquivada: true, membros: [{ pessoa: 'bia', papel_area: 'operador' }] },
    ];
    const bia = { pessoa: 'bia' };
    assert.deepEqual(areasDaPessoa(areas, bia), [{ id: 'trabalho', nome: 'Trabalho', papel_area: 'operador' }]);
    assert.deepEqual(planoProjetos(areas, bia, new Map([['trabalho', 'operador'], ['clientes', null], ['velha', null]])), [], 'nada mudou');
    assert.deepEqual(planoProjetos(areas, bia, new Map([['trabalho', null], ['clientes', 'somente_leitura']])), [
      { area: 'trabalho', nome: 'Trabalho', membros: [{ pessoa: 'ana', papel_area: 'administrador' }] },
      { area: 'clientes', nome: 'Clientes', membros: [{ pessoa: 'ana', papel_area: 'administrador' }, { pessoa: 'bia', papel_area: 'somente_leitura' }] },
    ]);
    assert.deepEqual(planoProjetos(areas, bia, new Map([['trabalho', 'administrador']])), [
      { area: 'trabalho', nome: 'Trabalho', membros: [{ pessoa: 'ana', papel_area: 'administrador' }, { pessoa: 'BIA', papel_area: 'administrador' }] },
    ], 'troca de papel mantém a chave gravada');
    const { m, des, pedir } = novoMundo();
    const [passo] = planoProjetos(areas, bia, new Map([['clientes', 'operador']]));
    const etag_base = m.detalheArea('clientes').json.area.etag_membros;
    assert.equal(pedir('PUT', `/api/v1/areas/${passo.area}/membros`, { etag_base, membros: passo.membros, desafio_id: des('areas.membros_definir', { etag_base, membros: passo.membros, area: passo.area }) }).status, 200, 'o plano da tela passa no mundo');
  });
});

describe('Publicados (#3989): tela e mundo como c4_apps.rs (slug no caminho, corpo e prova de cada rota)', () => {
  const b64 = (t) => Buffer.from(t).toString('base64url');
  function novoMundo() {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    const pedir = (metodo, caminho, corpo = {}, busca = '') => m.responderN4({ metodo, caminho, busca, corpo });
    const des = (acao_codigo, alvo) => {
      const base = '/api/v1/auth/nivel3/desafios';
      const id = pedir('POST', base, { acao_codigo, alvo }).json.desafio_id;
      const conf = (corpo) => pedir('POST', `${base}/${id}/confirmar`, corpo);
      const { challenge } = conf({ metodo: 'passkey' }).json.opcoes_webauthn;
      conf({ metodo: 'passkey', resposta_webauthn: { credentialIdB64url: b64('c'), clientDataJsonB64url: b64(JSON.stringify({ challenge })), authenticatorDataB64url: b64('a'), signatureB64url: b64('s') } });
      return id;
    };
    const noEsquema = (metodo, modelo, r) => assert.deepEqual(respostaNoEsquema(metodo, modelo, r.status, r.json), [], `${metodo} ${modelo} ${r.status}`);
    return { m, pedir, des, noEsquema };
  }
  const CAMPOS = ['acessos_total', 'area_id', 'arquivos_permitidos', 'atualizado_em', 'config_hash_sha256', 'criado_em', 'criado_por', 'descricao', 'dominio_proprio',
    'dominio_tls_estado', 'erro_sanitizado', 'estado', 'etag', 'modo', 'origem_alterada', 'origem_rel', 'pendente_liberacao', 'permitir_embed_midia', 'permitir_indexacao',
    'slug', 'titulo', 'ultimo_acesso_em', 'visibilidade', 'visibilidade_exibida'];

  test('ajudantes da tela: slug, pasta de origem e corpo do POST cabem no CorpoCriarPublicado', async () => {
    const { slugDeTitulo, RE_SLUG_PUB, origemPub, corpoNovoPublicado, visibilidadeDe } = await import(jsUrl('lazy/n4t-apps.js'));
    assert.equal(slugDeTitulo('Proposta Ação — Cliente 2027!'), 'proposta-acao-cliente-2027');
    assert.equal(slugDeTitulo('x'.repeat(40)).length, 32);
    for (const s of ['a', 'proposta-1', '0x']) assert.ok(RE_SLUG_PUB.test(s), s);
    for (const s of ['', '-a', 'a-', 'Maiusc', 'a_b', 'x'.repeat(33)]) assert.ok(!RE_SLUG_PUB.test(s), s);
    assert.equal(origemPub('docs/proposta/'), 'docs/proposta');
    for (const o of ['docs', '/docs/x', 'docs/../x', '../x/y', './x/y', 'docs/.git', '']) assert.equal(origemPub(o), null, o);
    const c = corpoNovoPublicado({ titulo: 'T', slug: 't', area_id: 'trabalho', origem_rel: 'docs/proposta', visibilidade: 'time', senha: 'ignorada' });
    // : a pasta inteira (`["*"]`), como o modo ao vivo serve a pasta publicada.
    assert.deepEqual(c, { slug: 't', titulo: 'T', modo: 'aovivo', area_id: 'trabalho', origem_rel: 'docs/proposta', arquivos_permitidos: ['*'], visibilidade: 'time' });
    assert.deepEqual(conferirCorpo('POST', '/api/v1/publicados', c), []);
    assert.deepEqual(conferirCorpo('POST', '/api/v1/publicados', corpoNovoPublicado({ ...c, visibilidade: 'senha', senha: '12345678' })), []);
    assert.notDeepEqual(conferirCorpo('POST', '/api/v1/publicados', { nome: 'P', pasta: 'docs', tipo: 'pagina', quem_ve: 'equipe' }), [], 'formato antigo fora do esquema');
    assert.equal(visibilidadeDe({ visibilidade: 'senha' }), 'senha');
  });

  test('GET devolve publicado_json (sem senha nem aprovação) só para quem vê', () => {
    const { m, pedir, noEsquema } = novoMundo();
    const r = pedir('GET', '/api/v1/publicados');
    noEsquema('GET', '/api/v1/publicados', r);
    assert.deepEqual(r.json.publicados.map((p) => p.slug), ['proposta', 'metabase', 'grafana']);
    for (const p of r.json.publicados) assert.deepEqual(Object.keys(p).sort(), CAMPOS);
    m.perfil = 'membro';
    assert.equal(pedir('GET', '/api/v1/publicados').json.publicados.length, 3, 'membro da área vê');
    m.perfil = 'so_apps';
    assert.equal(pedir('GET', '/api/v1/publicados').json.publicados.length, 0, 'fora da área e não criou: não vê');
    assert.equal(pedir('PATCH', '/api/v1/publicados/proposta', { etag_base: 'p1', visibilidade: 'time' }).status, 404, 'sem oráculo de existência');
  });

  test('POST: só aovivo, área com escrita, pasta da área, senha 8..256 e 201 no esquema', () => {
    const { m, pedir, noEsquema } = novoMundo();
    const base = { slug: 'relatorio', titulo: 'Relatório', modo: 'aovivo', area_id: 'trabalho', origem_rel: 'docs/relatorio' };
    for (const modo of ['foto', 'docker', 'porta']) assert.equal(pedir('POST', '/api/v1/publicados', { ...base, modo }).status, 501, modo);
    assert.equal(pedir('POST', '/api/v1/publicados', { ...base, slug: 'Mau_Slug' }).json.erro.codigo, 'pedido.invalido');
    assert.equal(pedir('POST', '/api/v1/publicados', { ...base, origem_rel: 'docs/nao-existe' }).json.erro.codigo, 'publicado.origem_invalida');
    assert.equal(pedir('POST', '/api/v1/publicados', { ...base, visibilidade: 'senha' }).json.erro.codigo, 'publicado.senha_invalida');
    assert.equal(pedir('POST', '/api/v1/publicados', { ...base, visibilidade: 'senha', senha: 'curta' }).json.erro.codigo, 'publicado.senha_invalida');
    assert.equal(pedir('POST', '/api/v1/publicados', { ...base, senha: '12345678' }).json.erro.codigo, 'pedido.invalido', 'senha sem visibilidade senha');
    assert.equal(pedir('POST', '/api/v1/publicados', { ...base, slug: 'proposta' }).json.erro.codigo, 'publicado.colisao_slug');
    const r = pedir('POST', '/api/v1/publicados', { ...base, visibilidade: 'senha', senha: '12345678' });
    assert.equal(r.status, 201);
    noEsquema('POST', '/api/v1/publicados', r);
    assert.equal(r.json.pendente_liberacao, true, 'senha é exposição externa: espera liberar');
    assert.equal(r.json.publicado.criado_por, 'ana');
    m.perfil = 'membro';
    assert.equal(pedir('POST', '/api/v1/publicados', { ...base, slug: 'x1', area_id: 'clientes', origem_rel: 'entregas/acme' }).status, 404, 'área de que não é membro');
    assert.equal(pedir('POST', '/api/v1/publicados', { nome: 'P', pasta: 'docs', tipo: 'pagina', quem_ve: 'equipe' }).json.erro.codigo, 'requisicao.fora_do_esquema');
    m.divergencias.length = 0;
  });

  test('PATCH: dono ou admin, porta 501, senha obrigatória ao passar a senha, porta pede confirmação, formato antigo fora', () => {
    const { m, pedir, noEsquema } = novoMundo();
    const P = '/api/v1/publicados/proposta';
    assert.equal(pedir('PATCH', P, { etag_base: 'p1', ligado: false }).json.erro.codigo, 'requisicao.fora_do_esquema');
    assert.equal(pedir('PATCH', P, { etag_base: 'p1', quem_ve: 'senha' }).json.erro.codigo, 'requisicao.fora_do_esquema');
    m.divergencias.length = 0;
    assert.equal(pedir('PATCH', P, { etag_base: 'p1', porta_local: 8080 }).status, 501, 'porta segue 501');
    assert.equal(pedir('PATCH', P, { etag_base: 'p1', visibilidade: 'senha' }).json.erro.codigo, 'publicado.senha_invalida');
    assert.equal(pedir('PATCH', P, { etag_base: 'p1', visibilidade: 'senha', senha: '1234567' }).json.erro.codigo, 'publicado.senha_invalida');
    const r = pedir('PATCH', P, { etag_base: 'p1', visibilidade: 'senha', senha: '12345678' });
    assert.equal(r.status, 200);
    noEsquema('PATCH', '/api/v1/publicados/{slug}', r);
    assert.equal(r.json.pendente_liberacao, true);
    const volta = pedir('PATCH', P, { etag_base: r.json.publicado.etag, visibilidade: 'time' });
    assert.equal(volta.json.pendente_liberacao, false, 'voltar à equipe não espera liberação');
    m.perfil = 'membro';
    assert.equal(pedir('PATCH', P, { etag_base: volta.json.publicado.etag, visibilidade: 'time' }).status, 403, 'membro não criou');
    const M = '/api/v1/publicados/metabase';
    assert.equal(pedir('PATCH', M, { etag_base: 'p2', visibilidade: 'publico' }).json.erro.codigo, 'publicado.confirmacao_servico_obrigatoria');
    assert.equal(pedir('PATCH', M, { etag_base: 'p2', visibilidade: 'publico', confirmar_servico_proprio_ou_publico: true }).status, 200, 'a dona do modo porta muda');
  });

  test('domínio: PUT/DELETE com etag_base; quem administra prova com Nível 3 do alvo do Rust e sai aprovado', () => {
    const { m, pedir, des, noEsquema } = novoMundo();
    const D = '/api/v1/publicados/proposta/dominio';
    assert.equal(pedir('PUT', D, { dominio: 'status.exemplo.com.br' }).json.erro.codigo, 'requisicao.fora_do_esquema', 'sem etag_base');
    m.divergencias.length = 0;
    const errado = pedir('PUT', D, { dominio: 'status.exemplo.com.br', etag_base: 'p1', desafio_id: des('publicados.dominio.definir', { publicado: 'proposta' }) });
    assert.equal(errado.json.erro.codigo, 'auth.desafio_acao_divergente');
    m.divergencias.length = 0;
    const r = pedir('PUT', D, { dominio: 'Status.Exemplo.com.br.', etag_base: 'p1', desafio_id: des('publicados.dominio.definir', { publicado: 'proposta', dominio: 'status.exemplo.com.br' }) });
    assert.equal(r.status, 200);
    noEsquema('PUT', '/api/v1/publicados/{slug}/dominio', r);
    assert.equal(r.json.publicado.dominio_proprio, 'status.exemplo.com.br');
    assert.equal(r.json.pendente_liberacao, false, 'com Nível 3 a aprovação fica gravada');
    const sem = pedir('DELETE', D, { etag_base: r.json.publicado.etag });
    assert.equal(sem.status, 200, 'dono sem desafio_id remove sem Nível 3');
    noEsquema('DELETE', '/api/v1/publicados/{slug}/dominio', sem);
    assert.equal(pedir('DELETE', D, { etag_base: sem.json.publicado.etag }).status, 404, 'sem domínio');
    const pend = pedir('PUT', D, { dominio: 'status.exemplo.com.br', etag_base: sem.json.publicado.etag });
    assert.equal(pend.json.pendente_liberacao, true, 'dono sem Nível 3: pendente de liberar');
    const M = '/api/v1/publicados/metabase/dominio';
    assert.equal(pedir('PUT', M, { dominio: 'mb.exemplo.com.br', etag_base: 'p2' }).status, 403, 'admin que não é dono precisa de Nível 3');
    const tira = pedir('DELETE', D, { etag_base: pend.json.publicado.etag, desafio_id: des('publicados.dominio.remover', { publicado: 'proposta' }) });
    assert.equal(tira.status, 200);
    assert.deepEqual(m.divergencias.filter((d) => d.esquema), []);
  });

  test('DELETE: confirmar_slug, docker/porta 501, Nível 3 só se público ou com domínio; ligar/republicar como c4_apps.rs', () => {
    const { m, pedir, des, noEsquema } = novoMundo();
    const P = '/api/v1/publicados/proposta';
    assert.equal(pedir('DELETE', P, { desafio_id: 'x' }).json.erro.codigo, 'requisicao.fora_do_esquema', 'formato antigo sem confirmar_slug');
    m.divergencias.length = 0;
    assert.equal(pedir('DELETE', P, { confirmar_slug: 'outro' }).json.erro.codigo, 'publicado.confirmacao_divergente');
    assert.equal(pedir('DELETE', '/api/v1/publicados/metabase', { confirmar_slug: 'metabase' }).status, 501);
    const pub = pedir('PATCH', P, { etag_base: 'p1', visibilidade: 'publico' });
    assert.equal(pub.status, 200);
    assert.equal(pedir('DELETE', P, { confirmar_slug: 'proposta' }).status, 403, 'público pede Nível 3');
    const r = pedir('DELETE', P, { confirmar_slug: 'proposta', desafio_id: des('publicados.remover', { publicado: 'proposta' }) });
    assert.equal(r.status, 200);
    noEsquema('DELETE', '/api/v1/publicados/{slug}', r);
    assert.deepEqual(r.json, { ok: true, slug: 'proposta', removido: true });
    pedir('POST', '/api/v1/publicados', { slug: 'eq', titulo: 'Eq', modo: 'aovivo', area_id: 'trabalho', origem_rel: 'docs/relatorio' });
    assert.equal(pedir('DELETE', '/api/v1/publicados/eq', { confirmar_slug: 'eq' }).status, 200, 'só da equipe: sem Nível 3');
    // ligar/republicar (c4_apps.rs): o corpo do esquema é obrigatório; programa e serviço dão 501
    // modo_exige_ajudante; ao vivo liga e desliga de verdade (CAS por etag) e republicar dá 422 republicar_so_foto.
    assert.equal(pedir('POST', '/api/v1/publicados/metabase/ligar').json.erro.codigo, 'requisicao.fora_do_esquema', 'sem ligado/etag_base');
    m.divergencias.length = 0;
    for (const [x, corpo] of [['ligar', { ligado: false, etag_base: 'p2' }], ['republicar', { etag_base: 'p2' }]]) {
      const n = pedir('POST', `/api/v1/publicados/metabase/${x}`, corpo);
      assert.equal(n.status, 501, x);
      assert.equal(n.json.erro.detalhes.motivo, 'publicado.modo_exige_ajudante', x);
      noEsquema('POST', `/api/v1/publicados/{slug}/${x}`, n);
    }
    const av = pedir('POST', '/api/v1/publicados', { slug: 'av', titulo: 'Av', modo: 'aovivo', area_id: 'trabalho', origem_rel: 'docs/relatorio', arquivos_permitidos: ['*'] });
    assert.equal(av.status, 201);
    assert.deepEqual(av.json.publicado.arquivos_permitidos, ['*']);
    assert.equal(pedir('POST', '/api/v1/publicados', { slug: 'av2', titulo: 'Av', modo: 'aovivo', area_id: 'trabalho', origem_rel: 'docs/relatorio', arquivos_permitidos: ['*', 'img'] }).json.erro.codigo, 'publicado.origem_invalida', '"*" só vale sozinho');
    assert.equal(pedir('POST', '/api/v1/publicados/av/ligar', { ligado: false, etag_base: 'qualquer' }).json.erro.codigo, 'publicado.etag_conflito');
    const aoVivoL = pedir('POST', '/api/v1/publicados/av/ligar', { ligado: false, etag_base: av.json.publicado.etag });
    assert.deepEqual([aoVivoL.status, aoVivoL.json.mudou, aoVivoL.json.publicado.estado], [200, true, 'desligado']);
    noEsquema('POST', '/api/v1/publicados/{slug}/ligar', aoVivoL);
    const aoVivoL2 = pedir('POST', '/api/v1/publicados/av/ligar', { ligado: true, etag_base: aoVivoL.json.publicado.etag });
    assert.deepEqual([aoVivoL2.status, aoVivoL2.json.publicado.estado], [200, 'ativo']);
    const aoVivoR = pedir('POST', '/api/v1/publicados/av/republicar', { etag_base: 'qualquer' });
    assert.deepEqual([aoVivoR.status, aoVivoR.json.erro.codigo], [422, 'publicado.republicar_so_foto']);
    noEsquema('POST', '/api/v1/publicados/{slug}/republicar', aoVivoR);
    assert.deepEqual(m.divergencias.filter((d) => d.esquema), []);
  });

  test('ligar/republicar da cópia (foto) como c4_apps.rs: CAS por etag, mudou, Nível 3 ao religar exposto, foto nova', () => {
    const { m, pedir, des, noEsquema } = novoMundo();
    m.publicados.push({ ...m.publicados[0], slug: 'catalogo', titulo: 'Catálogo', modo: 'foto', etag: 'f1', origem_alterada: true });
    const L = '/api/v1/publicados/catalogo/ligar';
    const des1 = pedir('POST', L, { ligado: false, etag_base: 'f1' });
    assert.equal(des1.status, 200);
    noEsquema('POST', '/api/v1/publicados/{slug}/ligar', des1);
    assert.deepEqual([des1.json.mudou, des1.json.publicado.estado], [true, 'desligado']);
    assert.notEqual(des1.json.publicado.etag, 'f1', 'etag novo a cada mudança');
    const velho = pedir('POST', L, { ligado: false, etag_base: 'f1' });
    assert.deepEqual([velho.status, velho.json.erro.codigo, velho.json.erro.detalhes.etag_atual], [409, 'publicado.etag_conflito', des1.json.publicado.etag]);
    const igual = pedir('POST', L, { ligado: false, etag_base: des1.json.publicado.etag });
    assert.deepEqual([igual.status, igual.json.mudou, igual.json.publicado.etag], [200, false, des1.json.publicado.etag], 'mesmo estado: não grava');
    // Exposto (público): religar pede Nível 3 `publicados.ligar` { publicado }; desligar não pede.
    const pub = pedir('PATCH', '/api/v1/publicados/catalogo', { etag_base: des1.json.publicado.etag, visibilidade: 'publico' });
    assert.equal(pub.status, 200);
    assert.equal(pedir('POST', L, { ligado: true, etag_base: pub.json.publicado.etag }).status, 403, 'sem prova');
    const lig = pedir('POST', L, { ligado: true, etag_base: pub.json.publicado.etag, desafio_id: des('publicados.ligar', { publicado: 'catalogo' }) });
    assert.deepEqual([lig.status, lig.json.mudou, lig.json.publicado.estado], [200, true, 'ativo']);
    const R = '/api/v1/publicados/catalogo/republicar';
    assert.equal(pedir('POST', R, { etag_base: lig.json.publicado.etag, desafio_id: 'x' }).json.erro.codigo, 'requisicao.fora_do_esquema', 'republicar não leva prova');
    m.divergencias.length = 0;
    const rep = pedir('POST', R, { etag_base: lig.json.publicado.etag });
    assert.equal(rep.status, 200);
    noEsquema('POST', '/api/v1/publicados/{slug}/republicar', rep);
    assert.deepEqual([rep.json.publicado.origem_alterada, rep.json.publicado.estado, rep.json.publicado.visibilidade], [false, 'ativo', 'publico'], 'zera origem_alterada; estado e visibilidade ficam');
    assert.deepEqual(Object.keys(rep.json.foto).sort(), ['ignorados', 'itens', 'tamanho_bytes']);
    assert.deepEqual(m.divergencias.filter((d) => d.esquema), []);
  });
});

describe('Revisão de be9f42c (#4025): releitura da área nos projetos e etag novo depois do 409 em Publicados', () => {
  const b64 = (t) => Buffer.from(t).toString('base64url');
  function novoMundo() {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    const pedir = (metodo, caminho, corpo = {}, busca = '') => m.responderN4({ metodo, caminho, busca, corpo });
    const des = (acao_codigo, alvo) => {
      const base = '/api/v1/auth/nivel3/desafios';
      const id = pedir('POST', base, { acao_codigo, alvo }).json.desafio_id;
      const conf = (corpo) => pedir('POST', `${base}/${id}/confirmar`, corpo);
      const { challenge } = conf({ metodo: 'passkey' }).json.opcoes_webauthn;
      conf({ metodo: 'passkey', resposta_webauthn: { credentialIdB64url: b64('c'), clientDataJsonB64url: b64(JSON.stringify({ challenge })), authenticatorDataB64url: b64('a'), signatureB64url: b64('s') } });
      return id;
    };
    return { m, pedir, des };
  }
  const abrir = (m) => m.complementarAreas({ areas: [{ id: 'trabalho', nome: 'Trabalho', arquivada: false }, { id: 'clientes', nome: 'Clientes', arquivada: false }] }).areas;
  const bia = { pessoa: 'bia', nome: 'Bia' };

  test('mudança concorrente entre abrir e confirmar: relê, avisa antes do desafio e o membro da outra aba continua', async () => {
    const { executarProjetos } = await import(jsUrl('lazy/n4t-config-a.js'));
    const { m, pedir, des } = novoMundo();
    const abertas = abrir(m);
    // outra aba inclui o Davi em Clientes depois que o diálogo abriu
    m.pessoas.push({ pessoa: 'davi', nome: 'Davi', estado: 'ativa', escopo_acesso: 'completo', papel: 'usuario', etag: 'pd' });
    m.areasMembros.get('clientes').membros.push({ pessoa: 'davi', papel_area: 'operador', adicionado_em: 1 });
    const ordem = [];
    const feitas = await executarProjetos(abertas, bia, new Map([['clientes', 'somente_leitura']]), {
      reler: async (id) => { ordem.push(`reler:${id}`); const r = m.detalheArea(id); assert.equal(r.status, 200); return r.json.area; },
      avisarMudou: async (n) => { ordem.push(`avisou:${n}`); return true; },
      gravar: async (passo) => {
        ordem.push(`gravar:${passo.area}`);
        const corpo = { etag_base: passo.etag_base, membros: passo.membros };
        const r = pedir('PUT', `/api/v1/areas/${passo.area}/membros`, { ...corpo, desafio_id: des('areas.membros_definir', { ...corpo, area: passo.area }) });
        assert.equal(r.status, 200);
        return r.json;
      },
    });
    assert.deepEqual(feitas, ['Clientes']);
    assert.deepEqual(ordem, ['reler:clientes', 'avisou:Clientes', 'gravar:clientes'], 'relê e avisa antes de pedir o desafio');
    assert.deepEqual(m.areasMembros.get('clientes').membros.map((x) => `${x.pessoa}:${x.papel_area}`), ['ana:administrador', 'davi:operador', 'bia:somente_leitura']);
    assert.deepEqual(m.divergencias, []);
  });

  test('sem mudança não avisa; recusar o aviso não grava; já como a pessoa quer não grava; erro leva as já gravadas', async () => {
    const { executarProjetos } = await import(jsUrl('lazy/n4t-config-a.js'));
    const { m } = novoMundo();
    let avisos = 0;
    let gravacoes = 0;
    const deps = (resp = true) => ({ reler: async (id) => m.detalheArea(id).json.area, avisarMudou: async () => { avisos++; return resp; }, gravar: async () => { gravacoes++; return {}; } });
    assert.deepEqual(await executarProjetos(abrir(m), bia, new Map([['clientes', 'operador']]), deps()), ['Clientes']);
    assert.equal(avisos, 0, 'sem mudança alheia, sem aviso');
    const abertas = abrir(m);
    m.areasMembros.get('clientes').membros.push({ pessoa: 'davi', papel_area: 'operador', adicionado_em: 1 });
    gravacoes = 0;
    await assert.rejects(executarProjetos(abertas, bia, new Map([['clientes', 'somente_leitura']]), deps(false)), (e) => /mudou: confira/.test(e.texto) && e.feitas.length === 0);
    assert.equal(gravacoes, 0, 'recusou: nada gravado');
    const ab2 = abrir(m);
    m.areasMembros.get('clientes').membros.push({ pessoa: 'bia', papel_area: 'somente_leitura', adicionado_em: 1 });
    assert.deepEqual(await executarProjetos(ab2, bia, new Map([['clientes', 'somente_leitura']]), deps()), ['Clientes']);
    assert.equal(gravacoes, 0, 'outra aba já deixou como a pessoa quer');
    const ab3 = abrir(m);
    const falha = { reler: async (id) => m.detalheArea(id).json.area, avisarMudou: async () => true, gravar: async (p) => { if (p.area === 'clientes') throw { codigo: 'x', status: 500 }; return {}; } };
    await assert.rejects(executarProjetos(ab3, bia, new Map([['clientes', null], ['trabalho', 'somente_leitura']]), falha), (e) => e.codigo === 'x' && e.feitas.join() === 'Trabalho');
  });

  test('Publicados: 409 publicado.etag_conflito relê o publicado e a próxima tentativa vai com o etag novo', async () => {
    const { PainelPublicados } = await import(jsUrl('lazy/n4t-apps.js'));
    const { m, pedir } = novoMundo();
    const lido = pedir('GET', '/api/v1/publicados').json.publicados.find((p) => p.slug === 'proposta');
    m.publicados.find((p) => p.slug === 'proposta').etag = 'p-outra-aba';
    const esse = { relerPub: async (slug) => pedir('GET', '/api/v1/publicados').json.publicados.find((p) => p.slug === slug) };
    const ref = { atual: lido };
    const fazer = async (atual) => {
      const r = pedir('PUT', '/api/v1/publicados/proposta/dominio', { dominio: 'status.exemplo.com.br', etag_base: atual.etag });
      if (r.status !== 200) throw { codigo: r.json.erro.codigo, status: r.status };
      return r.json;
    };
    await assert.rejects(PainelPublicados.prototype.comEtagNovo.call(esse, ref, fazer), (e) => typeof e === 'string' && /mudou em outra tela/.test(e));
    assert.equal(ref.atual.etag, 'p-outra-aba', 'o diálogo passa a ter o etag relido');
    const ok = await PainelPublicados.prototype.comEtagNovo.call(esse, ref, fazer);
    assert.equal(ok.publicado.dominio_proprio, 'status.exemplo.com.br', 'a nova tentativa grava');
    await assert.rejects(PainelPublicados.prototype.comEtagNovo.call(esse, ref, async () => { throw { codigo: 'publicado.senha_invalida' }; }), (e) => e.codigo === 'publicado.senha_invalida', 'outro erro passa direto');
    const sumiu = { relerPub: async () => null };
    await assert.rejects(PainelPublicados.prototype.comEtagNovo.call(sumiu, { atual: lido }, fazer), (e) => /não existe mais/.test(e), 'apagado em outra tela');
  });
});

describe('T3 (#4034): nome da conta e título/descrição do publicado como o Rust', () => {
  function novoMundo() {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    const pedir = (metodo, caminho, corpo = {}) => m.responderN4({ metodo, caminho, busca: '', corpo });
    return { m, pedir };
  }

  test('PATCH /config/conta só com nome (1..120, sem controle); etag_base fica fora do esquema; GET no esquema', async () => {
    const { nomeContaValido, NOME_CONTA_MAX } = await import(jsUrl('lazy/n4t-config-a.js'));
    assert.equal(NOME_CONTA_MAX, 120);
    assert.equal(nomeContaValido('  Ana Souza '), 'Ana Souza');
    for (const v of ['', '   ', 'a'.repeat(121), 'Ana\u0007']) assert.equal(nomeContaValido(v), null, JSON.stringify(v));
    assert.equal(nomeContaValido('é'.repeat(120)), 'é'.repeat(120));
    const { m, pedir } = novoMundo();
    const g = pedir('GET', '/api/v1/config/conta');
    assert.deepEqual(respostaNoEsquema('GET', '/api/v1/config/conta', g.status, g.json), []);
    assert.ok(!('etag' in g.json), 'o Rust não manda etag da conta');
    assert.equal(pedir('PATCH', '/api/v1/config/conta', { nome: 'Ana', etag_base: 'ca1' }).json.erro.codigo, 'requisicao.fora_do_esquema', 'o formato antigo dava 400');
    m.divergencias.length = 0;
    assert.deepEqual(conferirCorpo('PATCH', '/api/v1/config/conta', { nome: 'Ana' }), []);
    assert.equal(pedir('PATCH', '/api/v1/config/conta', { nome: '  ' }).status, 400);
    const r = pedir('PATCH', '/api/v1/config/conta', { nome: 'Ana Souza' });
    assert.equal(r.status, 200);
    assert.deepEqual(respostaNoEsquema('PATCH', '/api/v1/config/conta', r.status, r.json), []);
    assert.equal(pedir('GET', '/api/v1/config/conta').json.nome, 'Ana Souza');
    const tela = readFileSync(js('lazy/n4t-config-a.js'), 'utf8');
    assert.ok(tela.includes("mudar('PATCH', `${C}/conta`, { nome })"), 'a tela manda só { nome }');
  });

  test('título 1..80 e descrição até 300 (vazia apaga), sem controle nem invisível; 400 publicado.texto_invalido; não mexe na liberação', async () => {
    const { textosPublicado, TITULO_PUB_MAX, DESCRICAO_PUB_MAX } = await import(jsUrl('lazy/n4t-apps.js'));
    assert.equal(TITULO_PUB_MAX, 80);
    assert.equal(DESCRICAO_PUB_MAX, 300);
    assert.deepEqual(textosPublicado('  Proposta nova ', ' Para o cliente '), { titulo: 'Proposta nova', descricao: 'Para o cliente' });
    assert.deepEqual(textosPublicado('T', ''), { titulo: 'T', descricao: '' });
    for (const [t, d] of [['', ''], ['x'.repeat(81), ''], ['a\u200bb', ''], ['T', 'x'.repeat(301)], ['T', 'linha\u0000']]) assert.throws(() => textosPublicado(t, d), JSON.stringify([t, d]));
    const { m, pedir } = novoMundo();
    const P = '/api/v1/publicados/proposta';
    const corpo = { etag_base: 'p1', ...textosPublicado('Proposta 2027', 'Versão revisada') };
    assert.deepEqual(conferirCorpo('PATCH', '/api/v1/publicados/{slug}', corpo), []);
    assert.equal(pedir('PATCH', P, { etag_base: 'p1', titulo: 'a\u200bb' }).json.erro.codigo, 'publicado.texto_invalido');
    assert.equal(pedir('PATCH', P, { etag_base: 'p1', descricao: 'x'.repeat(300) + 'y' }).json.erro.codigo, 'requisicao.fora_do_esquema', 'acima de 300 o esquema já recusa');
    m.divergencias.length = 0;
    const hash = m.publicados[0].config_hash_sha256;
    const r = pedir('PATCH', P, corpo);
    assert.equal(r.status, 200);
    assert.equal(r.json.publicado.titulo, 'Proposta 2027');
    assert.equal(r.json.publicado.descricao, 'Versão revisada');
    assert.equal(r.json.publicado.config_hash_sha256, hash, 'texto não entra na configuração liberada');
    assert.equal(r.json.pendente_liberacao, false);
    const apaga = pedir('PATCH', P, { etag_base: r.json.publicado.etag, descricao: '' });
    assert.equal(apaga.json.publicado.descricao, '');
    assert.equal(pedir('PATCH', P, { etag_base: r.json.publicado.etag, titulo: 'X' }).json.erro.codigo, 'publicado.etag_conflito');
    const fora = pedir('PATCH', P, { etag_base: apaga.json.publicado.etag, titulo: 'Y', visibilidade: 'senha' });
    assert.equal(fora.json.erro.codigo, 'publicado.senha_invalida');
    assert.equal(m.publicados[0].titulo, 'Proposta 2027', 'recusado: nada gravado');
    assert.deepEqual(respostaNoEsquema('PATCH', '/api/v1/publicados/{slug}', 422, { ok: false, erro: { codigo: 'publicado.confirmacao_servico_obrigatoria', mensagem: 'x', pode_repetir: false } }), [], 'o 422 entrou no esquema');
  });
});

describe('#4064: título de publicado porta exposto e invisíveis do M-73', () => {
  function novoMundo() {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    const pedir = (metodo, caminho, corpo = {}) => m.responderN4({ metodo, caminho, busca: '', corpo });
    return { m, pedir };
  }

  test('porta com visibilidade gravada publico ou senha: Editar título fora de onda, e o PATCH só de título daria 422', async () => {
    const { tituloPedeConfirmacao } = await import(jsUrl('lazy/n4t-apps.js'));
    const { m, pedir } = novoMundo();
    const por = (s) => m.publicados.find((p) => p.slug === s);
    assert.equal(tituloPedeConfirmacao(por('grafana')), true, 'porta + senha');
    assert.equal(tituloPedeConfirmacao({ ...por('grafana'), visibilidade: 'publico' }), true, 'porta + publico');
    assert.equal(tituloPedeConfirmacao(por('metabase')), false, 'porta + time: o Rust aceita');
    assert.equal(tituloPedeConfirmacao(por('proposta')), false, 'aovivo');
    assert.equal(por('grafana').pendente_liberacao, false, 'semente já liberada');
    const tela = readFileSync(js('lazy/n4t-apps.js'), 'utf8');
    assert.ok(tela.includes("pode && !tituloPedeConfirmacao(p) ? botao('Editar título'"), 'o botão ativo só sai sem confirmação pendente');
    const ed = tela.indexOf('  editarTextos(p) {');
    assert.ok(ed > 0 && !tela.slice(ed, tela.indexOf('\n  }\n', ed)).includes('confirmar_servico'), 'editar título nunca confirma exposição sozinho');
    const antes = { titulo: por('grafana').titulo, etag: por('grafana').etag };
    const r = pedir('PATCH', '/api/v1/publicados/grafana', { etag_base: antes.etag, titulo: 'Grafana 2' });
    assert.equal(r.status, 422);
    assert.equal(r.json.erro.codigo, 'publicado.confirmacao_servico_obrigatoria');
    assert.deepEqual(respostaNoEsquema('PATCH', '/api/v1/publicados/{slug}', r.status, r.json), []);
    assert.deepEqual({ titulo: por('grafana').titulo, etag: por('grafana').etag }, antes, 'nada gravado');
    assert.equal(pedir('PATCH', '/api/v1/publicados/metabase', { etag_base: por('metabase').etag, titulo: 'Metabase 2' }).status, 200, 'porta + time: título passa');
  });

  test('U+034F, U+115F, U+1160, U+3164 e U+FFA0 recusados na tela e no mundo, como o Rust', async () => {
    const { textosPublicado, RE_TEXTO_RUIM_PUB } = await import(jsUrl('lazy/n4t-apps.js'));
    const { pedir } = novoMundo();
    let etag = 'p1';
    for (const c of ['\u034F', '\u115F', '\u1160', '\u3164', '\uFFA0']) {
      const nome = `U+${c.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}`;
      assert.ok(RE_TEXTO_RUIM_PUB.test(`a${c}b`), nome);
      assert.throws(() => textosPublicado(`a${c}b`, ''), nome);
      assert.throws(() => textosPublicado('T', `x${c}`), `${nome} na descrição`);
      assert.equal(pedir('PATCH', '/api/v1/publicados/proposta', { etag_base: etag, titulo: `a${c}b` }).json.erro.codigo, 'publicado.texto_invalido', nome);
      assert.equal(pedir('PATCH', '/api/v1/publicados/proposta', { etag_base: etag, descricao: `x${c}` }).json.erro.codigo, 'publicado.texto_invalido', `${nome} na descrição`);
    }
    assert.deepEqual(textosPublicado('Olá — 2027', 'Ç ã é'), { titulo: 'Olá — 2027', descricao: 'Ç ã é' }, 'texto comum passa');
  });

  test('POST /api/v1/publicados e diálogo novo() validam título 1..80, descrição até 300 e origemPub', async () => {
    const { corpoNovoPublicado, origemPub, TITULO_PUB_MAX } = await import(jsUrl('lazy/n4t-apps.js'));
    const { m, pedir } = novoMundo();
    m.origensPub.add('trabalho/playground/demo');
    const base = { slug: 'demo-pub', area_id: 'trabalho', origem_rel: 'playground/demo', visibilidade: 'time' };
    const titulo88 = 'Estudo Antes × Depois — Módulo de Sincronização Fiscal V0078 e Pacote 29–31/12/2026 XXXX';
    assert.ok([...titulo88].length > TITULO_PUB_MAX);
    assert.notDeepEqual(conferirCorpo('POST', '/api/v1/publicados', corpoNovoPublicado({ ...base, titulo: titulo88 })), [], 'título > 80 fora do esquema');
    assert.notDeepEqual(conferirCorpo('POST', '/api/v1/publicados', { ...corpoNovoPublicado({ ...base, titulo: 'Ok' }), descricao: 'd'.repeat(301) }), [], 'descrição > 300 fora do esquema');
    assert.equal(pedir('POST', '/api/v1/publicados', corpoNovoPublicado({ ...base, titulo: titulo88 })).status, 400);
    for (const ruim of ['   ', 'a\u200bb', 'duas\nlinhas']) {
      const r = pedir('POST', '/api/v1/publicados', corpoNovoPublicado({ ...base, titulo: ruim }));
      assert.equal(r.status, 400);
      assert.equal(r.json.erro.codigo, 'publicado.texto_invalido');
    }
    const rDesc = pedir('POST', '/api/v1/publicados', { ...corpoNovoPublicado({ ...base, titulo: 'Ok' }), descricao: 'x\u034Fy' });
    assert.equal(rDesc.status, 400);
    assert.equal(rDesc.json.erro.codigo, 'publicado.texto_invalido');
    const rOk = pedir('POST', '/api/v1/publicados', corpoNovoPublicado({ ...base, titulo: 't'.repeat(80) }));
    assert.equal(rOk.status, 201);
    for (const o of ['docs/a\\b', 'docs/a..b', 'docs/./sub']) assert.equal(origemPub(o), null, o);
    const tela = readFileSync(js('lazy/n4t-apps.js'), 'utf8');
    const iniNovo = tela.indexOf('  async novo() {');
    const blocoNovo = tela.slice(iniNovo, tela.indexOf('\n  }\n', iniNovo));
    assert.ok(blocoNovo.includes('maxlength: String(TITULO_PUB_MAX)'), 'campo título de novo() usa teto de 80');
    assert.ok(!blocoNovo.includes("maxlength: '120'"), 'sem maxlength 120 divergente do banco');
    assert.ok(blocoNovo.includes("textosPublicado(titulo.value, '')"), 'novo() valida título por textosPublicado antes do POST');
  });
});

describe('T3 (#4034, A4): CAS das áreas nos projetos', () => {
  const b64 = (t) => Buffer.from(t).toString('base64url');
  function novoMundo() {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    const pedir = (metodo, caminho, corpo = {}) => m.responderN4({ metodo, caminho, busca: '', corpo });
    const des = (acao_codigo, alvo) => {
      const base = '/api/v1/auth/nivel3/desafios';
      const id = pedir('POST', base, { acao_codigo, alvo }).json.desafio_id;
      const conf = (corpo) => pedir('POST', `${base}/${id}/confirmar`, corpo);
      const { challenge } = conf({ metodo: 'passkey' }).json.opcoes_webauthn;
      conf({ metodo: 'passkey', resposta_webauthn: { credentialIdB64url: b64('c'), clientDataJsonB64url: b64(JSON.stringify({ challenge })), authenticatorDataB64url: b64('a'), signatureB64url: b64('s') } });
      return id;
    };
    // `gravar` como a tela: Nível 3 com alvo {etag_base, membros, area} e PUT com o mesmo etag_base; erro do mundo vira ErroApi.
    const gravar = (log) => async (passo) => {
      const corpo = { etag_base: passo.etag_base, membros: passo.membros };
      log.push(`gravar:${passo.etag_base.slice(0, 6)}`);
      const r = pedir('PUT', `/api/v1/areas/${passo.area}/membros`, { ...corpo, desafio_id: des('areas.membros_definir', { ...corpo, area: passo.area }) });
      if (r.status !== 200) throw { status: r.status, codigo: r.json.erro.codigo, detalhes: r.json.erro.detalhes };
      return r.json;
    };
    m.pessoas.push({ pessoa: 'davi', nome: 'Davi', estado: 'ativa', escopo_acesso: 'completo', papel: 'usuario', etag: 'pd' });
    m.pessoas.push({ pessoa: 'eva', nome: 'Eva', estado: 'ativa', escopo_acesso: 'completo', papel: 'usuario', etag: 'pe' });
    return { m, pedir, des, gravar };
  }
  const abrir = (m) => m.complementarAreas({ areas: [{ id: 'trabalho', nome: 'Trabalho', arquivada: false }, { id: 'clientes', nome: 'Clientes', arquivada: false }] }).areas;
  const bia = { pessoa: 'bia', nome: 'Bia' };

  test('409 depois da prova: relê, pergunta "a área mudou" de novo, pede outra prova e grava sobre a lista atual', async () => {
    const { executarProjetos } = await import(jsUrl('lazy/n4t-config-a.js'));
    const { m, gravar } = novoMundo();
    const abertas = abrir(m);
    const log = [];
    m.conflitoMembrosDepoisDaProva = { pessoa: 'davi', papel_area: 'operador' };
    const feitas = await executarProjetos(abertas, bia, new Map([['clientes', 'somente_leitura']]), {
      reler: async (id) => { log.push('reler'); return m.detalheArea(id).json.area; },
      avisarMudou: async (n) => { log.push(`avisou:${n}`); return true; },
      gravar: gravar(log),
    });
    assert.deepEqual(feitas, ['Clientes']);
    assert.deepEqual(log.map((x) => x.replace(/:[0-9a-f]{6}$/, '')), ['reler', 'gravar', 'reler', 'avisou:Clientes', 'gravar']);
    assert.notEqual(log[1], log[4], 'a 2ª gravação vai com o etag_membros relido');
    assert.deepEqual(m.areasMembros.get('clientes').membros.map((x) => `${x.pessoa}:${x.papel_area}`), ['ana:administrador', 'davi:operador', 'bia:somente_leitura'], 'o Davi da outra escrita fica');
    assert.deepEqual(m.divergencias, []);
  });

  test('409 antes da prova (etag da releitura já velho): não gasta confirmação; recusar o aviso para sem gravar; desiste depois de 3 conflitos', async () => {
    const { executarProjetos, TENTATIVAS_CAS_AREA } = await import(jsUrl('lazy/n4t-config-a.js'));
    assert.equal(TENTATIVAS_CAS_AREA, 3);
    const { m, pedir, gravar } = novoMundo();
    // releitura devolve a área e, logo depois, outra aba muda: o PUT chega com etag velho (409 antes da prova)
    let mudancas = ['davi', 'eva'];
    const log = [];
    const reler = async (id) => {
      const a = m.detalheArea(id).json.area;
      const quem = mudancas.shift();
      if (quem) m.areasMembros.get(id).membros.push({ pessoa: quem, papel_area: 'operador', adicionado_em: 1 });
      return a;
    };
    const antesDesafios = m.desafios.size;
    const pedidosAntes = m.log.length;
    let avisos = 0;
    const feitas = await executarProjetos(abrir(m), bia, new Map([['clientes', 'operador']]), { reler, avisarMudou: async () => { avisos++; return true; }, gravar: async (passo) => {
      const corpo = { etag_base: passo.etag_base, membros: passo.membros };
      log.push('put');
      const r = pedir('PUT', `/api/v1/areas/${passo.area}/membros`, corpo); // sem prova: o CAS responde antes
      if (r.status === 409) throw { status: 409, codigo: r.json.erro.codigo };
      return gravar(log)(passo);
    } });
    assert.deepEqual(feitas, ['Clientes']);
    assert.equal(avisos, 2, 'pergunta a cada releitura que mostrou mudança');
    assert.ok(m.log.slice(pedidosAntes).filter((x) => x.caminho.endsWith('/membros')).slice(0, 2).every((x) => x.status === 409), '409 antes da prova');
    assert.ok(m.desafios.size >= antesDesafios);
    assert.deepEqual(m.areasMembros.get('clientes').membros.map((x) => x.pessoa).sort(), ['ana', 'bia', 'davi', 'eva']);
    // recusar o aviso depois de um 409: nada gravado
    const m2 = novoMundo();
    m2.m.conflitoMembrosDepoisDaProva = { pessoa: 'davi', papel_area: 'operador' };
    await assert.rejects(executarProjetos(abrir(m2.m), bia, new Map([['clientes', 'operador']]), { reler: async (id) => m2.m.detalheArea(id).json.area, avisarMudou: async () => false, gravar: m2.gravar([]) }),
      (e) => /mudou: confira/.test(e.texto) && e.feitas.length === 0);
    assert.ok(!m2.m.areasMembros.get('clientes').membros.some((x) => x.pessoa === 'bia'));
    // conflito sem fim: desiste na 3ª tentativa com o texto claro
    const m3 = novoMundo();
    let n = 0;
    await assert.rejects(executarProjetos(abrir(m3.m), bia, new Map([['clientes', 'operador']]), { reler: async (id) => m3.m.detalheArea(id).json.area, avisarMudou: async () => true, gravar: async () => { n++; throw { status: 409, codigo: 'area.conflito_versao' }; } }),
      (e) => /continua mudando/.test(e.texto));
    assert.equal(n, 3);
  });

  test('sem etag_membros na releitura (não administrador ou servidor sem A4): não grava', async () => {
    const { executarProjetos } = await import(jsUrl('lazy/n4t-config-a.js'));
    const { m } = novoMundo();
    let gravou = false;
    await assert.rejects(executarProjetos(abrir(m), bia, new Map([['clientes', 'operador']]), { reler: async (id) => { const { etag_membros: _e, ...a } = m.detalheArea(id).json.area; return a; }, avisarMudou: async () => true, gravar: async () => { gravou = true; return {}; } }),
      (e) => /Sem a versão da lista/.test(e.texto));
    assert.equal(gravou, false);
  });
});

describe('Leo #3769 (item b): botões que já têm rota, ligados como o Rust', () => {
  const b64 = (t) => Buffer.from(t).toString('base64url');
  /** Mundo + fetch falso que passa método, caminho e corpo de verdade; guarda cabeçalhos e corpo. */
  function montar(perfil = 'admin') {
    const m = new MundoN4({ credencialId: 'c', rpId: 'localhost' });
    m.perfil = perfil;
    const pedir = (metodo, caminho, corpo = {}) => m.responderN4({ metodo, caminho, busca: '', corpo });
    const des = (tipo, acao_codigo, alvo) => {
      const base = `/api/v1/auth/${tipo}/desafios`;
      const id = pedir('POST', base, { acao_codigo, alvo }).json.desafio_id;
      const conf = (corpo) => pedir('POST', `${base}/${id}/confirmar`, corpo);
      const { challenge } = conf({ metodo: 'passkey' }).json.opcoes_webauthn;
      conf({ metodo: 'passkey', resposta_webauthn: { credentialIdB64url: b64('c'), clientDataJsonB64url: b64(JSON.stringify({ challenge })), authenticatorDataB64url: b64('a'), signatureB64url: b64('s') } });
      return id;
    };
    const envios = [];
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = async (url, opts = {}) => {
      const u = new URL(String(url), 'http://x');
      const metodo = (opts.method || 'GET').toUpperCase();
      const corpo = opts.body ? JSON.parse(opts.body) : {};
      const cab = opts.headers || {};
      if (metodo !== 'GET') envios.push({ metodo, caminho: u.pathname, corpo, chave: cab['Idempotency-Key'], acao: cab['X-Nucleo-Acao'] });
      const r = m.responderN4({ metodo, caminho: u.pathname, busca: u.search.slice(1), corpo });
      if (!r) return new Response(JSON.stringify({ ok: false, erro: { codigo: 'rota.inexistente', mensagem: u.pathname } }), { status: 404, headers: { 'content-type': 'application/json' } });
      return new Response(JSON.stringify(r.json), { status: r.status, headers: { 'content-type': 'application/json' } });
    };
    return { m, pedir, des, envios, soltar: () => { globalThis.fetch = fetchOrig; } };
  }
  const assentar = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setTimeout(r, 1)); };
  async function comTela(perfil, eu, fn) {
    const E = await import(jsUrl('estado.js'));
    const mundo = montar(perfil);
    const desf = instalarDomFalso();
    const avisos = document.createElement('div');
    avisos.setAttribute('id', 'avisos');
    document.body.append(avisos);
    const antes = E.estado.eu;
    E.estado.eu = eu;
    try { return await fn({ ...mundo, E, avisos }); } finally { E.estado.eu = antes; mundo.soltar(); desf(); }
  }
  const ANA = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
  const BIA = { pessoa: 'bia', nome: 'Bia', papel: 'usuario', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
  const SVC = { pessoa: 'svc', nome: 'Robô', papel: 'administrador', tipo_ator: 'servico', escopo_acesso: 'completo' };
  async function painel(Classe, opcoes = {}) {
    const { limpar } = await import(jsUrl('dom.js'));
    const raiz = document.createElement('section');
    document.body.append(raiz);
    const p = new Classe({ aoMudar: () => limpar(raiz, p.render()), ...opcoes });
    limpar(raiz, p.render());
    await assentar();
    return { p, raiz };
  }

  test('mundo: pedidos de conector como c7_conectores.rs (lista, quem 422, corpo 400, resumo 409, decidido 409, serviço 403)', () => {
    const { m, pedir, soltar } = montar();
    try {
      const g = pedir('GET', '/api/v1/conexoes/conectores/pedidos');
      assert.equal(g.status, 200);
      assert.deepEqual(respostaNoEsquema('GET', '/api/v1/conexoes/conectores/pedidos', g.status, g.json), []);
      const [p] = g.json.pedidos;
      const R = `/api/v1/conexoes/conectores/pedidos/${p.pedido_id}/responder`;
      const q = pedir('POST', R, { decisao: 'permitir', resumo: p.resumo, quem: 'ana' });
      assert.equal(q.status, 422, 'quem vem da sessão (S-24)');
      assert.equal(q.json.erro.codigo, 'contrato.campo_proibido');
      assert.equal(pedir('POST', R, { decisao: 'aprovar', resumo: p.resumo }).status, 400);
      m.divergencias.length = 0;
      assert.equal(pedir('POST', R, { decisao: 'permitir', resumo: p.resumo, motivo: 'm' }).json.erro.codigo, 'pedido.invalido', 'motivo só com negar');
      assert.equal(pedir('POST', R, { decisao: 'negar', resumo: p.resumo, pedido_id: '99' }).json.erro.codigo, 'pedido.invalido', 'pedido_id do corpo ≠ caminho');
      const div = pedir('POST', R, { decisao: 'permitir', resumo: `${p.resumo} ` });
      assert.equal(div.status, 409);
      assert.equal(div.json.erro.codigo, 'conector.resumo_divergente');
      const okr = pedir('POST', R, { decisao: 'permitir', resumo: p.resumo, pedido_id: p.pedido_id });
      assert.equal(okr.status, 200);
      assert.deepEqual(respostaNoEsquema('POST', '/api/v1/conexoes/conectores/pedidos/{id}/responder', okr.status, okr.json), []);
      assert.deepEqual(okr.json.pedido, { pedido_id: p.pedido_id, decisao: 'permitir', estado: 'feito', entregue: true });
      assert.equal(pedir('POST', R, { decisao: 'permitir', resumo: p.resumo }).json.erro.codigo, 'conector.pedido_ja_decidido');
      assert.equal(pedir('POST', '/api/v1/conexoes/conectores/pedidos/999/responder', { decisao: 'negar', resumo: 'x' }).json.erro.codigo, 'conector.pedido_nao_encontrado');
      m.perfil = 'servico';
      assert.equal(pedir('GET', '/api/v1/conexoes/conectores/pedidos').status, 403, 'serviço não vê (S-24)');
      m.perfil = 'so_apps';
      assert.equal(pedir('GET', '/api/v1/conexoes/conectores/pedidos').json.erro.codigo, 'acesso.somente_apps');
    } finally { soltar(); }
  });

  test('Permitir: lista os pedidos de verdade com o resumo exato, responde com Idempotency-Key e some da tela', async () => {
    await comTela('admin', ANA, async ({ m, envios, avisos }) => {
      const { PainelConectores } = await import(jsUrl('lazy/n4t-conexoes.js'));
      const { raiz } = await painel(PainelConectores);
      const cartoes = raiz.querySelectorAll('article.n4t-pedido');
      assert.equal(cartoes.length, 2, 'os dois pendentes do mundo');
      assert.match(raiz.textContent, /Pedidos de conector \(2\)/);
      const c41 = cartoes.find((c) => c.getAttribute('data-pedido-conector') === '41');
      assert.ok(c41.textContent.includes('criar_issue em github · 9f2c4e1a7b3d5c60'), 'o resumo exato aparece');
      assert.ok(c41.textContent.includes('Corrigir login') && c41.textContent.includes('@dev'));
      assert.equal(raiz.querySelector('section[data-pedidos="conectores"]').querySelectorAll('[data-fora-de-onda]').length, 0, 'nada fora de onda nos pedidos');
      c41.querySelector('button[data-acao="permitir-conector"]').dispatch('click');
      await assentar();
      assert.equal(envios.length, 1);
      const [e] = envios;
      assert.equal(e.caminho, '/api/v1/conexoes/conectores/pedidos/41/responder');
      assert.deepEqual(e.corpo, { decisao: 'permitir', resumo: 'criar_issue em github · 9f2c4e1a7b3d5c60', pedido_id: '41' });
      assert.ok(e.chave && e.acao === '1', 'Idempotency-Key e X-Nucleo-Acao');
      assert.deepEqual(m.decisoesConector.map((x) => `${x.pedido_id}:${x.decisao}`), ['41:permitir']);
      const depois = raiz.querySelectorAll('article.n4t-pedido');
      assert.deepEqual(depois.map((c) => c.getAttribute('data-pedido-conector')), ['42'], 'a lista relida mostra só o que falta');
      assert.match(avisos.textContent, /Permitido/);
      assert.deepEqual(m.divergencias, []);
    });
  });

  test('Negar: diálogo com motivo opcional vai no corpo; resumo velho dá 409, relê e avisa', async () => {
    await comTela('admin', ANA, async ({ m, envios, avisos }) => {
      const { PainelConectores } = await import(jsUrl('lazy/n4t-conexoes.js'));
      const { raiz } = await painel(PainelConectores);
      const c42 = raiz.querySelectorAll('article.n4t-pedido').find((c) => c.getAttribute('data-pedido-conector') === '42');
      c42.querySelector('button[data-acao="negar-conector"]').dispatch('click');
      const dlg = document.body.querySelector('dialog[open]');
      assert.ok(dlg, 'abre o diálogo');
      dlg.querySelector('textarea').value = '  não agora  ';
      dlg.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();
      assert.deepEqual(envios.at(-1).corpo, { decisao: 'negar', resumo: 'fechar_issue em github · 0a1b2c3d4e5f6071', pedido_id: '42', motivo: 'não agora' });
      assert.deepEqual(m.decisoesConector.map((x) => `${x.pedido_id}:${x.decisao}:${x.motivo}`), ['42:negar:não agora']);
      assert.ok(!document.body.querySelector('dialog[open]'), 'fecha o diálogo');
      // o servidor mudou o pedido entre a leitura e o clique: 409 resumo_divergente, relê e avisa
      m.pedidosConector[0].resumo = 'criar_issue em github · ffffffffffffffff';
      raiz.querySelectorAll('article.n4t-pedido')[0].querySelector('button[data-acao="permitir-conector"]').dispatch('click');
      await assentar();
      assert.equal(m.log.filter((x) => x.metodo === 'POST').at(-1).status, 409, 'o responder deu 409');
      assert.match(avisos.textContent, /não é mais o que a tela mostrou/);
      assert.ok(raiz.textContent.includes('ffffffffffffffff'), 'a lista foi relida com o resumo novo');
      assert.deepEqual(m.decisoesConector.length, 1, 'nada decidido no 409');
    });
  });

  test('perfis: serviço não vê a seção; área só leitura mostra o pedido sem botões; contador da aba Conectores', async () => {
    await comTela('servico', SVC, async ({ envios }) => {
      const { PainelConectores } = await import(jsUrl('lazy/n4t-conexoes.js'));
      const { raiz } = await painel(PainelConectores);
      assert.equal(raiz.querySelectorAll('section.n4t-pedidos').length, 0);
      assert.equal(envios.length, 0);
    });
    await comTela('membro', BIA, async ({ m }) => {
      m.pedidosConector[0].pode_responder = false;
      const { PainelConectores, lerContadores } = await import(jsUrl('lazy/n4t-conexoes.js'));
      const { raiz } = await painel(PainelConectores);
      const [c41, c42] = raiz.querySelectorAll('article.n4t-pedido');
      assert.equal(c41.querySelectorAll('button').length, 0, 'sem escrita na área: sem Permitir nem Negar');
      assert.match(c41.textContent, /só lê/);
      assert.equal(c42.querySelectorAll('button[data-acao="permitir-conector"]').length, 1);
      assert.deepEqual(await lerContadores(), { chaves: 1, conectores: 2 });
    });
  });

  test('mundo: PUT /conexoes/chaves/{id} (trocar) como c5_cofres.rs — prova pelo escopo, CAS, externo 501, membro 403', () => {
    const { m, pedir, des, soltar } = montar();
    try {
      const ch = m.chaves[0];
      const P = `/api/v1/conexoes/chaves/${ch.id}`;
      assert.equal(pedir('PUT', P, { valor: 'x', cofre_id: 'cf', etag_base: ch.etag }).json.erro.codigo, 'pedido.invalido', 'valor e cofre_id juntos');
      assert.equal(pedir('PUT', P, { etag_base: ch.etag }).json.erro.codigo, 'pedido.invalido', 'sem valor nem cofre');
      assert.equal(pedir('PUT', P, { valor: 'novo-1234', etag_base: 'velho' }).json.erro.codigo, 'chave.conflito_versao', 'CAS antes da prova');
      assert.equal(pedir('PUT', P, { valor: 'novo-1234', etag_base: ch.etag }).status, 403, 'sem prova');
      assert.equal(pedir('PUT', P, { valor: 'novo-1234', etag_base: ch.etag, desafio_id: des('titular', 'conexoes.chaves.trocar', { chave_id: ch.id }) }).json.erro.codigo, 'auth.desafio_acao_divergente', 'chave do time pede Nível 3');
      m.divergencias.length = 0;
      const r = pedir('PUT', P, { valor: 'novo-1234', etag_base: ch.etag, desafio_id: des('nivel3', 'conexoes.chaves.trocar', { chave_id: ch.id }) });
      assert.equal(r.status, 200);
      assert.equal(r.json.chave.sufixo_mascarado, '••••1234');
      assert.ok(!JSON.stringify(r.json).includes('novo-1234'), 'o valor nunca volta');
      m.chaves.push({ id: 'ch_ext1', nome: 'PROTON_TOKEN', escopo: 'pessoal', tipo_valor: 'referencia_externa', etag: 'x1' });
      assert.equal(pedir('PUT', '/api/v1/conexoes/chaves/ch_ext1', { valor: 'v', etag_base: 'x1' }).status, 501, 'cofre externo');
      m.perfil = 'membro';
      assert.equal(pedir('PUT', P, { valor: 'v', etag_base: m.chaves[0].etag }).json.erro.codigo, 'acesso.requer_nivel3_admin');
      assert.deepEqual(m.divergencias, []);
    } finally { soltar(); }
  });

  test('Trocar chave: cartão seguro, desafio do escopo com alvo {chave_id}, PUT com etag_base e a tela mostra o fim novo', async () => {
    await comTela('admin', ANA, async ({ m, des, envios, avisos }) => {
      const { PainelChaves } = await import(jsUrl('lazy/n4t-conexoes.js'));
      m.chaves.push(chaveMeta({ id: 'ch_ext1', nome: 'PROTON_TOKEN', escopo: 'pessoal', dono_ou_app_id: 'ana', cofre_id: 'cf_9Lp4pess0002', tipo_valor: 'referencia_externa', sufixo_mascarado: '••••zz', criado_em: 1, rotacionado_em: 1, etag: 'x1' }));
      const pedidosDesafio = [];
      const obter = async (tipo, corpo) => { pedidosDesafio.push({ tipo, ...corpo }); return des(tipo === 'titular_reauth' ? 'titular' : 'nivel3', corpo.acao_codigo, corpo.alvo); };
      const { raiz } = await painel(PainelChaves, { obter });
      const cartao = raiz.querySelectorAll('article.n4t-chave').find((c) => c.getAttribute('data-chave') === 'OPENAI_KEY');
      const ext = raiz.querySelectorAll('article.n4t-chave').find((c) => c.getAttribute('data-chave') === 'PROTON_TOKEN');
      const bExt = ext.querySelector('button[data-fora-de-onda="chave_trocar_externa"]');
      assert.ok(bExt && bExt.disabled, 'cofre externo: Trocar desligado');
      assert.match(ext.textContent, /troque o valor no próprio cofre/);
      const bt = cartao.querySelector('button[data-acao="trocar-chave"]');
      assert.ok(bt && !bt.hasAttribute('data-fora-de-onda') && !bt.disabled, 'Trocar ligado');
      bt.dispatch('click');
      const dlg = document.body.querySelector('dialog[open]');
      const campo = dlg.querySelector('input[data-segredo="1"]');
      assert.equal(campo.getAttribute('type'), 'password');
      dlg.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();
      assert.equal(envios.length, 0, 'sem valor: não pede desafio nem chama');
      campo.value = 'sk-novo-9z8y';
      dlg.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();
      assert.deepEqual(pedidosDesafio, [{ tipo: 'admin_nivel3', acao_codigo: 'conexoes.chaves.trocar', alvo: { chave_id: 'ch_4Kd8time0001' } }]);
      const put = envios.find((x) => x.metodo === 'PUT');
      assert.equal(put.caminho, '/api/v1/conexoes/chaves/ch_4Kd8time0001');
      assert.deepEqual(Object.keys(put.corpo).sort(), ['desafio_id', 'etag_base', 'valor']);
      assert.equal(put.corpo.etag_base, 'c1');
      assert.ok(put.chave, 'Idempotency-Key');
      assert.equal(campo.value, '', 'o campo foi zerado');
      assert.equal(m.chavesTrocadas, 1);
      assert.match(avisos.textContent, /OPENAI_KEY trocada/);
      const novo = raiz.querySelectorAll('article.n4t-chave').find((c) => c.getAttribute('data-chave') === 'OPENAI_KEY');
      assert.ok(novo.textContent.includes('••••9z8y'), 'a lista relida mostra o fim do valor novo');
      assert.ok(!raiz.textContent.includes('sk-novo'), 'o valor não aparece');
      assert.deepEqual(m.divergencias, []);
    });
  });

  test('Trocar chave: membro não vê Trocar em chave do time (403 no Rust); vê na pessoal', async () => {
    await comTela('membro', BIA, async ({ m }) => {
      m.chaves.push(chaveMeta({ id: 'ch_pess1', nome: 'MEU_TOKEN', escopo: 'pessoal', dono_ou_app_id: 'bia', cofre_id: 'cf_bia1', sufixo_mascarado: '••••aa', criado_em: 1, rotacionado_em: 1, etag: 'p1' }));
      const { PainelChaves } = await import(jsUrl('lazy/n4t-conexoes.js'));
      const { raiz } = await painel(PainelChaves, { obter: async () => null });
      const por = (n) => raiz.querySelectorAll('article.n4t-chave').find((c) => c.getAttribute('data-chave') === n);
      assert.equal(por('OPENAI_KEY').querySelectorAll('button[data-acao="trocar-chave"]').length, 0);
      assert.equal(por('MEU_TOKEN').querySelectorAll('button[data-acao="trocar-chave"]').length, 1);
    });
  });

  test('#4550 navegador: pedidos de ajuda vêm em `ajudas`; Dispensar em dois cliques chama resolver {acao:"recusar"} e o cartão some', async () => {
    await comTela('admin', ANA, async ({ m, envios, avisos }) => {
      const { PainelNavegadores } = await import(jsUrl('lazy/n4t-conexoes.js'));
      const { raiz } = await painel(PainelNavegadores);
      const c = raiz.querySelectorAll('article.n4t-pedido').find((x) => x.getAttribute('data-pedido-navegador') === 'aj1');
      assert.ok(c, 'o pedido aberto aparece (antes a tela lia `pedidos_ajuda` e nunca mostrava)');
      assert.ok(c.textContent.includes('loja.teste') && c.textContent.includes('CAPTCHA'));
      const b = c.querySelector('button[data-acao="dispensar-ajuda"]');
      assert.ok(!b.hasAttribute('data-fora-de-onda'));
      b.dispatch('click');
      await assentar();
      assert.equal(envios.length, 0, 'o primeiro clique só arma');
      b.dispatch('click');
      await assentar();
      assert.deepEqual(envios.map((e) => [e.caminho, JSON.stringify(e.corpo), !!e.chave]), [['/api/v1/conexoes/navegadores/ajudas/aj1/resolver', '{"acao":"recusar"}', true]]);
      assert.equal(m.ajudas[0].estado, 'recusada');
      assert.equal(raiz.querySelectorAll('article.n4t-pedido').length, 0, 'recusada sai da lista relida');
      assert.match(avisos.textContent, /dispensado/);
      const rep = m.responderN4({ metodo: 'POST', caminho: '/api/v1/conexoes/navegadores/ajudas/aj1/resolver', busca: '', corpo: { acao: 'recusar' } });
      assert.equal(rep.json.repetido, true, 'repetir a mesma decisão dá 200 repetido, como o Rust');
      assert.equal(m.responderN4({ metodo: 'POST', caminho: '/api/v1/conexoes/navegadores/ajudas/aj1/resolver', busca: '', corpo: { acao: 'devolver' } }).status, 409);
      assert.deepEqual(m.divergencias, []);
    });
  });

  test('#4550 parear: Administração só para administrador; confirmar leva desafio_nivel3_id com a ação e o alvo do GET', async () => {
    const { pedir, des, m, soltar } = montar();
    try {
      // Mundo como m1_aparelhos.rs: parear não leva prova; confirmar admin sem prova = 403; alvo divergente = 403.
      const id = pedir('POST', '/api/v1/aparelhos/parear', { escopo_sugerido: 'admin' }).json.desafio_id;
      const lido = pedir('GET', `/api/v1/aparelhos/parear/${id}`).json;
      assert.deepEqual(Object.keys(lido.nivel3.alvos).sort(), ['admin', 'leitura', 'operacao'], 'nasceu admin: todo escopo exige Nível 3');
      const C = `/api/v1/aparelhos/parear/${id}/confirmar`;
      assert.equal(pedir('POST', C, { sas: '4821', escopo: 'admin' }).json.erro.codigo, 'auth.nivel3_obrigatorio');
      assert.equal(pedir('POST', C, { sas: '4821', escopo: 'admin', desafio_nivel3_id: des('nivel3', 'aparelhos.parear', lido.nivel3.alvos.operacao) }).json.erro.codigo, 'auth.desafio_acao_divergente');
      m.divergencias.length = 0;
      const id2 = pedir('POST', '/api/v1/aparelhos/parear', { escopo_sugerido: 'operacao' }).json.desafio_id;
      assert.deepEqual(Object.keys(pedir('GET', `/api/v1/aparelhos/parear/${id2}`).json.nivel3.alvos), ['admin'], 'operação: só admin exige');
    } finally { soltar(); }

    for (const [perfil, eu, temAdmin] of [['membro', BIA, false], ['admin', ANA, true]]) {
      await comTela(perfil, eu, async ({ m, des, envios, avisos }) => {
        const { PainelAvisos } = await import(jsUrl('lazy/n4t-config-a.js'));
        const provas = [];
        const obter = async (tipo, corpo) => { provas.push({ tipo, ...corpo }); return des('nivel3', corpo.acao_codigo, corpo.alvo); };
        const { p } = await painel(PainelAvisos, { obter });
        const fim = p.parear();
        const d1 = document.body.querySelector('dialog[open]');
        const seg = d1.querySelectorAll('button[data-valor="admin"]');
        assert.equal(seg.length, temAdmin ? 1 : 0, `${perfil}: opção Administração`);
        if (!temAdmin) { d1.close(); await fim; return; }
        assert.ok(d1.querySelector('p[data-aviso="parear-admin"]').hidden, 'aviso escondido em Operação');
        seg[0].dispatch('click');
        assert.ok(!d1.querySelector('p[data-aviso="parear-admin"]').hidden, 'aviso de Nível 3 ao escolher Administração');
        d1.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
        await assentar();
        assert.deepEqual(envios[0].corpo, { escopo_sugerido: 'admin' });
        const d2 = document.body.querySelectorAll('dialog').filter((x) => x.open).at(-1);
        const sas = d2.querySelectorAll('input').find((x) => x.getAttribute('inputmode') === 'numeric');
        sas.value = '4821';
        sas.dispatch('input');
        await assentar();
        d2.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
        await assentar();
        const pid = envios[0] && [...m.pareamentos.keys()].at(-1);
        assert.equal(provas.length, 1);
        assert.equal(provas[0].tipo, 'admin_nivel3');
        assert.equal(provas[0].acao_codigo, 'aparelhos.parear');
        assert.deepEqual(provas[0].alvo, m.alvoPareamento(pid, m.pareamentos.get(pid), 'admin'), 'alvo exato do GET');
        const conf = envios.find((e) => /\/confirmar$/.test(e.caminho));
        assert.deepEqual(Object.keys(conf.corpo).sort(), ['desafio_nivel3_id', 'escopo', 'sas']);
        assert.equal(conf.corpo.escopo, 'admin');
        assert.equal(m.pareamentos.get(pid).estado, 'confirmado');
        assert.equal(m.pareamentos.get(pid).escopo, 'admin');
        assert.match(avisos.textContent, /Aparelho pareado/);
        assert.deepEqual(m.divergencias, []);
        await fim;
      });
    }
  });

  test('#4550/#6352 publicados: Abrir link em página ligada, cópia e ao vivo (lançador real); desligado e programa ficam desligados com motivo', async () => {
    await comTela('admin', ANA, async ({ m }) => {
      const { PainelPublicados, abreLink } = await import(jsUrl('lazy/n4t-apps.js'));
      assert.equal(abreLink({ modo: 'foto', estado: 'ativo' }), true);
      assert.equal(abreLink({ modo: 'foto', estado: 'hibernado' }), true);
      assert.equal(abreLink({ modo: 'foto', estado: 'desligado' }), false);
      assert.equal(abreLink({ modo: 'aovivo', estado: 'ativo' }), true, '#6352: ao vivo é servido');
      assert.equal(abreLink({ modo: 'aovivo', estado: 'desligado' }), false);
      assert.equal(abreLink({ modo: 'porta', estado: 'ativo' }), false, 'programa/serviço: ajudante');
      m.publicados.push({ ...m.publicados[0], slug: 'vivo-off', titulo: 'Desligada', modo: 'aovivo', estado: 'desligado', etag: 'p8' });
      m.publicados.push({ ...m.publicados[0], slug: 'catalogo', titulo: 'Catálogo', modo: 'foto', etag: 'p9' });
      const { raiz } = await painel(PainelPublicados, { aoAbrirPasta: () => {} });
      const cartao = (slug) => raiz.querySelectorAll('[data-publicado]').find((x) => x.getAttribute('data-publicado') === slug);
      const a = cartao('catalogo').querySelector('a[data-acao="abrir-publicado"]');
      assert.ok(a, 'foto: link real');
      assert.equal(a.getAttribute('href'), '/publicados/catalogo/abrir');
      assert.equal(a.getAttribute('target'), '_blank');
      assert.equal(a.getAttribute('rel'), 'noopener noreferrer');
      const av = cartao('proposta').querySelector('a[data-acao="abrir-publicado"]');
      assert.ok(av, 'ao vivo: link real');
      assert.equal(av.getAttribute('href'), '/publicados/proposta/abrir');
      assert.ok(!cartao('proposta').querySelector('button[data-fora-de-onda="publicado_abrir"]'));
      const b = cartao('vivo-off').querySelector('button[data-fora-de-onda="publicado_abrir"]');
      assert.ok(b && b.disabled, 'ao vivo desligado: desligado');
      assert.match(cartao('vivo-off').textContent, /Só abre publicado ligado/);
      const bp = cartao('metabase').querySelector('button[data-fora-de-onda="publicado_abrir"]');
      assert.ok(bp && bp.disabled, 'serviço: desligado');
      assert.match(cartao('metabase').textContent, /dependem do ajudante/);
      assert.ok(!/ao vivo ainda não é servida/.test(raiz.textContent), 'motivo velho saiu');
    });
  });

  test('publicados: Ligar/Desligar de verdade na cópia e no ao vivo, Republicar na cópia (corpo exato do esquema, Nível 3 ao religar exposto); republicar ao vivo e processo seguem desligados', async () => {
    await comTela('admin', ANA, async ({ m, des, envios, avisos }) => {
      const { PainelPublicados } = await import(jsUrl('lazy/n4t-apps.js'));
      m.publicados.push({ ...m.publicados[0], slug: 'catalogo', titulo: 'Catálogo', modo: 'foto', etag: 'f1', visibilidade: 'publico', origem_alterada: true });
      const provas = [];
      const obter = async (tipo, corpo) => { provas.push({ tipo, ...corpo }); return des('nivel3', corpo.acao_codigo, corpo.alvo); };
      const { raiz } = await painel(PainelPublicados, { aoAbrirPasta: () => {}, obter });
      const cartao = (slug) => raiz.querySelectorAll('[data-publicado]').find((x) => x.getAttribute('data-publicado') === slug);
      const confirmar = async () => { document.body.querySelectorAll('dialog[open]').at(-1).querySelector('button[data-confirmar]').dispatch('click'); await assentar(); };
      // republicar fica oculto em ao vivo; controles de processo seguem desligados com o motivo do modo
      assert.ok(!cartao('proposta').querySelector('button[data-fora-de-onda="publicado_republicar"]'), 'proposta: republicar oculto em ao vivo');
      assert.ok(!cartao('proposta').querySelector('button[data-acao="republicar-publicado"]'), 'proposta: sem botão republicar ativo em ao vivo');
      for (const [slug, nomes] of [['metabase', ['publicado_ligar_processo', 'publicado_republicar_processo']]]) {
        for (const n of nomes) assert.ok(cartao(slug).querySelector(`button[data-fora-de-onda="${n}"]`).disabled, `${slug}: ${n} desligado`);
      }
      assert.ok(!cartao('proposta').querySelector('[data-fora-de-onda="publicado_ligar"]'), '#6352: ligar ao vivo não está fora de onda');
      // : ao vivo desliga (confirma, POST { ligado: false, etag_base }, sem prova) e religa (time: sem prova).
      const btVivo = cartao('proposta').querySelector('button[data-acao="ligar-publicado"]');
      assert.ok(btVivo && !btVivo.disabled && !btVivo.hasAttribute('data-fora-de-onda'));
      assert.equal(btVivo.textContent, 'Desligar');
      btVivo.dispatch('click');
      await assentar();
      assert.match(document.body.querySelectorAll('dialog[open]').at(-1).textContent, /A pasta fica como está/);
      await confirmar();
      const v1 = envios.find((x) => x.caminho === '/api/v1/publicados/proposta/ligar');
      assert.deepEqual(v1.corpo, { ligado: false, etag_base: 'p1' });
      assert.equal(m.publicados.find((x) => x.slug === 'proposta').estado, 'desligado');
      await assentar();
      const etagVivo = m.publicados.find((x) => x.slug === 'proposta').etag;
      cartao('proposta').querySelector('button[data-acao="ligar-publicado"]').dispatch('click');
      await assentar();
      const v2 = envios.filter((x) => x.caminho === '/api/v1/publicados/proposta/ligar').at(-1);
      assert.deepEqual(v2.corpo, { ligado: true, etag_base: etagVivo });
      assert.equal(m.publicados.find((x) => x.slug === 'proposta').estado, 'ativo');
      assert.equal(provas.length, 0, 'ao vivo time: sem Nível 3');
      await assentar();
      // Desligar: confirma, POST /ligar { ligado: false, etag_base }, sem prova
      const btDes = cartao('catalogo').querySelector('button[data-acao="ligar-publicado"]');
      assert.ok(btDes && !btDes.disabled && !btDes.hasAttribute('data-fora-de-onda'));
      assert.equal(btDes.textContent, 'Desligar');
      btDes.dispatch('click');
      await assentar();
      await confirmar();
      const e1 = envios.find((x) => x.caminho === '/api/v1/publicados/catalogo/ligar');
      assert.deepEqual(e1.corpo, { ligado: false, etag_base: 'f1' });
      assert.ok(e1.chave && e1.acao === '1', 'Idempotency-Key e X-Nucleo-Acao');
      assert.equal(provas.length, 0, 'desligar não pede Nível 3');
      assert.equal(m.publicados.find((x) => x.slug === 'catalogo').estado, 'desligado');
      await assentar();
      // Ligar o que fica público: Nível 3 `publicados.ligar` { publicado }
      const btLig = cartao('catalogo').querySelector('button[data-acao="ligar-publicado"]');
      assert.equal(btLig.textContent, 'Ligar');
      const etagDesligado = m.publicados.find((x) => x.slug === 'catalogo').etag;
      btLig.dispatch('click');
      await assentar();
      assert.deepEqual(provas, [{ tipo: 'admin_nivel3', acao_codigo: 'publicados.ligar', alvo: { publicado: 'catalogo' } }]);
      const e2 = envios.filter((x) => x.caminho === '/api/v1/publicados/catalogo/ligar').at(-1);
      assert.deepEqual(Object.keys(e2.corpo).sort(), ['desafio_id', 'etag_base', 'ligado']);
      assert.deepEqual([e2.corpo.ligado, e2.corpo.etag_base], [true, etagDesligado]);
      assert.equal(m.publicados.find((x) => x.slug === 'catalogo').estado, 'ativo');
      await assentar();
      // Republicar: confirma, POST /republicar { etag_base } e nada mais
      const etagAtivo = m.publicados.find((x) => x.slug === 'catalogo').etag;
      cartao('catalogo').querySelector('button[data-acao="republicar"]').dispatch('click');
      await assentar();
      await confirmar();
      const e3 = envios.find((x) => x.caminho === '/api/v1/publicados/catalogo/republicar');
      assert.deepEqual(e3.corpo, { etag_base: etagAtivo });
      assert.match(avisos.textContent, /Republicado: 3 arquivos/);
      assert.equal(m.publicados.find((x) => x.slug === 'catalogo').origem_alterada, false);
      assert.ok(!envios.some((x) => /\/publicados\/(proposta\/republicar|metabase\/(ligar|republicar))$/.test(x.caminho)), 'republicar ao vivo e porta: nenhuma chamada');
      assert.deepEqual(m.divergencias, []);
    });
  });

  test('o que dá 501 no Rust fica desligado com motivo de produto e sem chamada (backup, portas, banda, apps, publicados)', async () => {
    const C = await import(jsUrl('lazy/n4t-comum.js'));
    assert.equal(C.MOTIVO_AJUDANTE, 'Depende do ajudante do sistema, que não está ligado neste servidor.');
    assert.match(C.MOTIVO_RESTAURAR, /não está ligado neste servidor/);
    assert.match(C.MOTIVO_COPIA_AGORA, /não está ligado neste servidor/);
    const ler = (f) => readFileSync(js(`lazy/${f}`), 'utf8');
    assert.ok(!ler('n4t-config-b.js').includes('/instalacao/copias`, {'), '#4550: Fazer agora não chama (501 em /config/backup/agora; /instalacao/copias não existe no Rust)');
    for (const f of ['n4t-config-b.js', 'n4t-rede.js', 'n4t-apps.js']) {
      const src = ler(f);
      for (const rota of ['/config/backup/restaurar', '/config/rede/portas`, {', "'/api/v1/config/rede/portas', {", '/banda/classes`, {', "'/api/v1/config/rede/banda/classes', {", '/apagar/preparar`', '/chaves`, {']) {
        assert.ok(!src.includes(rota), `${f} não chama ${rota}`);
      }
    }
    // ligar existe no Rust para página (cópia e ao vivo) e republicar para a cópia: a tela chama só ali (teste próprio).
    for (const f of ['n4t-config-b.js', 'n4t-rede.js']) for (const rota of ['/ligar`', '/republicar`']) assert.ok(!ler(f).includes(rota), `${f} não chama ${rota}`);
    // Mundo: o que o Rust dá 501 continua 501 (ninguém liga por engano).
    const { pedir, des, soltar } = montar();
    try {
      // ao vivo: republicar 422 (republicar_so_foto), como c4_apps.rs; ligar é real (teste acima).
      assert.equal(pedir('POST', '/api/v1/publicados/proposta/republicar', { etag_base: 'p1' }).status, 422);
      assert.equal(pedir('POST', '/api/v1/apps/achados/apagar/preparar', { apagar_dados: false, desafio_id: des('nivel3', 'apps.apagar.preparar', { app: 'achados', apagar_dados: false }) }).status, 501);
      assert.equal(pedir('DELETE', '/api/v1/apps/achados/chaves/API_TOKEN', { desafio_id: des('nivel3', 'apps.chaves.remover', { app: 'achados', nome: 'API_TOKEN' }) }).status, 501);
    } finally { soltar(); }
  });

  // ------------------------------------------------------------------ (N10–N13)
  test('#4570 N10: cartão de chave lê a projeção do servidor (expira_em, cofre_id → nome, rotacionado_em) e esconde "Onde é usada" sem agentes', async () => {
    await comTela('admin', ANA, async ({ m }) => {
      const { PainelChaves } = await import(jsUrl('lazy/n4t-conexoes.js'));
      const ch = m.chaves[0];
      assert.deepEqual(Object.keys(ch).sort(), ['cofre_id', 'criado_em', 'criado_por', 'dono_ou_app_id', 'escopo', 'etag', 'expira_em', 'finalidade', 'id', 'nome', 'rotacionado_em', 'servico', 'sufixo_mascarado', 'tipo_valor'], 'semente com os campos de ChaveMetadados');
      const { raiz } = await painel(PainelChaves, { obter: async () => null });
      const cartao = raiz.querySelectorAll('article.n4t-chave').find((c) => c.getAttribute('data-chave') === 'OPENAI_KEY');
      const selo = cartao.querySelector('span[data-cofre-chave="cf_7Hq2time0001"]');
      assert.equal(selo.textContent, 'Equipe', 'nome do cofre pelo cofre_id');
      assert.ok(cartao.querySelector('p[data-vence="1"]'), 'expira_em em 5 dias: aviso de vencimento');
      assert.match(cartao.textContent, /Vence em \d/);
      assert.ok(!/Trocada em —/.test(cartao.textContent), 'rotacionado_em lido');
      assert.equal(cartao.querySelectorAll('button[data-acao="onde-chave"]').length, 0, 'sem `agentes` do servidor: sem "Onde é usada"');
      assert.equal(cartao.querySelectorAll('button[data-fora-de-onda="chave_revogar_agente"]').length, 0);
      const linha = raiz.querySelectorAll('tr').find((x) => x.getAttribute('data-cofre') === 'cf_7Hq2time0001');
      assert.match(linha.textContent, /Local/);
      assert.match(linha.textContent, /Equipe.*Local.*1/, 'contagem pela lista de chaves');
      // sem expira_em e com rotacionado_em: nada de aviso
      m.chaves[0] = chaveMeta({ ...ch, expira_em: undefined });
      const { PainelChaves: P2 } = await import(jsUrl('lazy/n4t-conexoes.js'));
      const { raiz: r2 } = await painel(P2, { obter: async () => null });
      const c2 = r2.querySelectorAll('article.n4t-chave').find((c) => c.getAttribute('data-chave') === 'OPENAI_KEY');
      assert.equal(c2.querySelectorAll('p[data-vence="1"]').length, 0);
      const fonte = readFileSync(js('lazy/n4t-conexoes.js'), 'utf8');
      for (const velho of ['c.vence_em', 'c.rotacionada_em', 'txt(c.cofre)', 'v.chaves_qtd', 'v.sincronizado_em']) assert.ok(!fonte.includes(velho), `não lê ${velho}`);
    });
  });

  test('#4570 N12 mundo: mover como c5_cofres.rs (um por pedido, destino visível, CAS, amplia 409, prova pelo par de escopos)', () => {
    const { m, pedir, des, soltar } = montar();
    try {
      const ch = m.chaves[0];
      const P = `/api/v1/conexoes/chaves/${ch.id}`;
      assert.equal(pedir('PUT', P, { cofre_id: 'cf_nada', etag_base: ch.etag }).status, 404);
      assert.equal(pedir('PUT', P, { cofre_id: ch.cofre_id, etag_base: ch.etag }).json.erro.codigo, 'chave.mover_mesmo_cofre');
      assert.equal(pedir('PUT', P, { cofre_id: 'cf_9Lp4pess0002', etag_base: 'velho' }).json.erro.codigo, 'chave.conflito_versao');
      const alvo = { chave_id: ch.id, cofre_origem_id: 'cf_7Hq2time0001', cofre_destino_id: 'cf_9Lp4pess0002', ampliar_acesso: false };
      assert.equal(pedir('PUT', P, { cofre_id: 'cf_9Lp4pess0002', etag_base: ch.etag, desafio_id: des('titular', 'conexoes.chaves.mover', alvo) }).json.erro.codigo, 'auth.desafio_acao_divergente', 'time → pessoal pede Nível 3');
      m.divergencias.length = 0;
      const r = pedir('PUT', P, { cofre_id: 'cf_9Lp4pess0002', etag_base: ch.etag, ampliar_acesso: false, desafio_id: des('nivel3', 'conexoes.chaves.mover', alvo) });
      assert.equal(r.status, 200);
      assert.equal(r.json.chave.cofre_id, 'cf_9Lp4pess0002');
      assert.equal(r.json.chave.escopo, 'pessoal');
      // pessoal → time amplia: sem a confirmação, 409 antes da prova
      const P2 = { cofre_id: 'cf_7Hq2time0001', etag_base: m.chaves[0].etag };
      assert.equal(pedir('PUT', P, P2).json.erro.codigo, 'chave.mover_amplia_acesso');
      m.perfil = 'membro';
      assert.equal(pedir('PUT', P, { cofre_id: 'cf_9Lp4pess0002', etag_base: m.chaves[0].etag }).status, 404, 'cofre pessoal de outra pessoa não é visível');
      assert.deepEqual(m.divergencias, []);
    } finally { soltar(); }
  });

  test('#4570 N12 tela: Mover de cofre manda {cofre_id, etag_base, ampliar_acesso, desafio_id} com a prova certa; amplia pede a caixa', async () => {
    await comTela('admin', ANA, async ({ m, des, envios, avisos }) => {
      const { PainelChaves, destinosMover } = await import(jsUrl('lazy/n4t-conexoes.js'));
      m.chaves.push(chaveMeta({ id: 'ch_ext1', nome: 'PROTON_TOKEN', escopo: 'pessoal', dono_ou_app_id: 'ana', cofre_id: 'cf_9Lp4pess0002', tipo_valor: 'referencia_externa', sufixo_mascarado: '••••zz', criado_em: 1, rotacionado_em: 1, etag: 'x1' }));
      const pedidosDesafio = [];
      const obter = async (tipo, corpo) => { pedidosDesafio.push({ tipo, ...corpo }); return des(tipo === 'titular_reauth' ? 'titular' : 'nivel3', corpo.acao_codigo, corpo.alvo); };
      const { raiz } = await painel(PainelChaves, { obter });
      const por = (n) => raiz.querySelectorAll('article.n4t-chave').find((c) => c.getAttribute('data-chave') === n);
      const ext = por('PROTON_TOKEN').querySelector('button[data-fora-de-onda="chave_mover_externa"]');
      assert.ok(ext && ext.disabled, 'cofre externo: Mover desligado');
      const bt = por('OPENAI_KEY').querySelector('button[data-acao="mover-chave"]');
      assert.ok(bt && !bt.disabled && !bt.hasAttribute('data-fora-de-onda'), 'Mover ligado');
      bt.dispatch('click');
      let dlg = document.body.querySelector('dialog[open]');
      const sel = dlg.querySelector('select[data-campo="cofre-destino"]');
      assert.deepEqual(sel.querySelectorAll('option').map((o) => o.value), ['cf_9Lp4pess0002'], 'só outro cofre local');
      sel.value = 'cf_9Lp4pess0002';
      dlg.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();
      assert.deepEqual(pedidosDesafio, [{ tipo: 'admin_nivel3', acao_codigo: 'conexoes.chaves.mover', alvo: { chave_id: 'ch_4Kd8time0001', cofre_origem_id: 'cf_7Hq2time0001', cofre_destino_id: 'cf_9Lp4pess0002', ampliar_acesso: false } }]);
      const put = envios.find((x) => x.metodo === 'PUT');
      assert.deepEqual(put.corpo.cofre_id, 'cf_9Lp4pess0002');
      assert.deepEqual(Object.keys(put.corpo).sort(), ['ampliar_acesso', 'cofre_id', 'desafio_id', 'etag_base']);
      assert.equal(put.corpo.etag_base, 'c1');
      assert.ok(put.chave, 'Idempotency-Key');
      assert.equal(m.chavesMovidas, 1);
      assert.match(avisos.textContent, /OPENAI_KEY foi para Pessoal/);
      // Agora pessoal → time: amplia acesso. Sem a caixa, o 409 vira texto de produto no diálogo.
      por('OPENAI_KEY').querySelector('button[data-acao="mover-chave"]').dispatch('click');
      dlg = document.body.querySelectorAll('dialog[open]').at(-1);
      dlg.querySelector('select[data-campo="cofre-destino"]').value = 'cf_7Hq2time0001';
      dlg.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();
      assert.match(dlg.textContent, /mais gente passa a ler esta chave\. Marque a caixa/);
      assert.equal(m.chavesMovidas, 1);
      dlg.querySelector('input[data-campo="ampliar-acesso"]').checked = true;
      dlg.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();
      assert.equal(m.chavesMovidas, 2);
      assert.deepEqual(pedidosDesafio.at(-1).alvo, { chave_id: 'ch_4Kd8time0001', cofre_origem_id: 'cf_9Lp4pess0002', cofre_destino_id: 'cf_7Hq2time0001', ampliar_acesso: true });
      assert.deepEqual(m.divergencias, []);
      // destinos: membro só pessoal → pessoal; chave de app só para cofre do time
      const cofres = [cofreMeta({ id: 'a', nome: 'A', escopo: 'pessoal' }), cofreMeta({ id: 'b', nome: 'B', escopo: 'time' }), cofreMeta({ id: 'c', nome: 'C', escopo: 'pessoal', provedor: 'onepassword' })];
      assert.deepEqual(destinosMover({ escopo: 'pessoal', cofre_id: 'x' }, cofres, false).map((v) => v.id), ['a']);
      assert.deepEqual(destinosMover({ escopo: 'time', cofre_id: 'b' }, cofres, false).map((v) => v.id), ['a'].filter(() => false));
      assert.deepEqual(destinosMover({ escopo: 'app', cofre_id: 'x' }, cofres, true).map((v) => v.id), ['b']);
    });
  });

  test('#4570 N12 tela: membro move chave pessoal entre cofres pessoais com a prova do titular; sem outro cofre, o botão não aparece', async () => {
    await comTela('membro', BIA, async ({ m, des, envios }) => {
      m.cofres.push(cofreMeta({ id: 'cf_bia1', nome: 'Meu', escopo: 'pessoal', dono_pessoa: 'bia', criado_em: 1 }));
      m.chaves.push(chaveMeta({ id: 'ch_pess1', nome: 'MEU_TOKEN', escopo: 'pessoal', dono_ou_app_id: 'bia', cofre_id: 'cf_bia1', sufixo_mascarado: '••••aa', criado_em: 1, rotacionado_em: 1, etag: 'p1' }));
      const { PainelChaves } = await import(jsUrl('lazy/n4t-conexoes.js'));
      let r = await painel(PainelChaves, { obter: async () => null });
      const por = (raiz, n) => raiz.querySelectorAll('article.n4t-chave').find((c) => c.getAttribute('data-chave') === n);
      assert.equal(por(r.raiz, 'MEU_TOKEN').querySelectorAll('button[data-acao="mover-chave"]').length, 0, 'só um cofre pessoal: sem destino');
      assert.equal(por(r.raiz, 'OPENAI_KEY').querySelectorAll('button[data-acao="mover-chave"]').length, 0, 'chave do time: membro não move');
      m.cofres.push(cofreMeta({ id: 'cf_bia2', nome: 'Projetos', escopo: 'pessoal', dono_pessoa: 'bia', criado_em: 1 }));
      const pedidosDesafio = [];
      const obter = async (tipo, corpo) => { pedidosDesafio.push(tipo); return des(tipo === 'titular_reauth' ? 'titular' : 'nivel3', corpo.acao_codigo, corpo.alvo); };
      r = await painel(PainelChaves, { obter });
      por(r.raiz, 'MEU_TOKEN').querySelector('button[data-acao="mover-chave"]').dispatch('click');
      const dlg = document.body.querySelectorAll('dialog[open]').at(-1);
      dlg.querySelector('select[data-campo="cofre-destino"]').value = 'cf_bia2';
      dlg.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();
      assert.deepEqual(pedidosDesafio, ['titular_reauth']);
      assert.equal(m.chaves.find((x) => x.id === 'ch_pess1').cofre_id, 'cf_bia2');
      assert.equal(envios.filter((x) => x.metodo === 'PUT').length, 1);
      assert.deepEqual(m.divergencias, []);
    });
  });

  test('#4570 N11: compositor grava com CorpoCriarChave {nome, escopo, cofre_id, valor, desafio_id}, prova pelo escopo do cofre, e o valor não fica guardado', async () => {
    await comTela('admin', ANA, async ({ m, des, envios }) => {
      const { protegerSegredos, cofresGravaveis } = await import(jsUrl('lazy/n3a-compositor.js'));
      const SEG = 'sk-ant-api03-' + 'q'.repeat(40);
      const pedidosDesafio = [];
      const obter = async (tipo, corpo) => { pedidosDesafio.push({ tipo, ...corpo }); return des(tipo === 'titular_reauth' ? 'titular' : 'nivel3', corpo.acao_codigo, corpo.alvo); };
      const prom = protegerSegredos(`usa ${SEG} no deploy`, { obter });
      await assentar();
      const dlg = document.body.querySelectorAll('dialog[open]').at(-1);
      const sel = dlg.querySelector('select[data-campo="cofre"]');
      assert.deepEqual(sel.querySelectorAll('option').map((o) => o.value), ['cf_7Hq2time0001', 'cf_9Lp4pess0002'], 'só cofres reais, sem "cofre padrão" vazio');
      sel.value = '';
      dlg.querySelector('button[data-acao="segredo-cofre"]').dispatch('click');
      await assentar();
      assert.match(dlg.textContent, /Escolha o cofre/);
      assert.equal(envios.length, 0, 'sem cofre: nada sai');
      sel.value = 'cf_9Lp4pess0002';
      dlg.querySelector('button[data-acao="segredo-cofre"]').dispatch('click');
      const texto = await prom;
      const nome = texto.match(/<([A-Z0-9_]+)>/)[1];
      assert.equal(texto, `usa <${nome}> no deploy`);
      assert.deepEqual(pedidosDesafio, [{ tipo: 'titular_reauth', acao_codigo: 'conexoes.chaves.criar', alvo: { nome, escopo: 'pessoal', cofre_id: 'cf_9Lp4pess0002', dono_ou_app_id: null } }]);
      const post = envios.find((x) => x.metodo === 'POST' && x.caminho === '/api/v1/conexoes/chaves');
      assert.deepEqual(Object.keys(post.corpo).sort(), ['cofre_id', 'desafio_id', 'escopo', 'nome', 'valor']);
      assert.equal(post.corpo.valor, SEG);
      assert.ok(post.chave, 'Idempotency-Key');
      const criada = m.chaves.find((x) => x.nome === nome);
      assert.ok(criada && criada.cofre_id === 'cf_9Lp4pess0002' && criada.escopo === 'pessoal');
      assert.ok(!JSON.stringify(m.chaves).includes(SEG), 'o mundo guarda só o sufixo');
      assert.ok(!document.documentElement.textContent.includes(SEG) && !document.documentElement.querySelectorAll('input').some((i) => String(i.value).includes(SEG)), 'o valor não fica no DOM');
      assert.ok(!JSON.stringify(globalThis.localStorage || {}).includes(SEG) && !JSON.stringify(globalThis.sessionStorage || {}).includes(SEG), 'nem no storage');
      assert.deepEqual(m.divergencias, []);
      // membro só grava em cofre pessoal; Proton Pass (escrita direta) entra para admin e outros externos ficam de fora
      const lista = [
        cofreMeta({ id: 'p', escopo: 'pessoal' }),
        cofreMeta({ id: 't', escopo: 'time' }),
        cofreMeta({ id: 'pr', escopo: 'time', provedor: 'proton_pass' }),
        cofreMeta({ id: 'x', escopo: 'time', provedor: 'onepassword' }),
      ];
      assert.deepEqual(cofresGravaveis(lista, false).map((c) => c.id), ['p']);
      assert.deepEqual(cofresGravaveis(lista, true).map((c) => c.id), ['p', 't', 'pr']);
      const fonte = readFileSync(js('lazy/n3a-compositor.js'), 'utf8');
      assert.ok(!fonte.includes('corpo.cofre ='), 'não manda mais `cofre`');
    });
  });

  test('#4570 N13: as 6 ações sem rota no servidor ficam desligadas com motivo e não chamam nada; no mundo, 404 como o Rust', async () => {
    await comTela('admin', ANA, async ({ m, envios }) => {
      m.estadoConector = 'reautenticar';
      const { PainelConectores, PainelIntegracoes, MOTIVO_SEM_ROTA } = await import(jsUrl('lazy/n4t-conexoes.js'));
      assert.equal(MOTIVO_SEM_ROTA, 'Este servidor ainda não faz isso.');
      const { raiz: rc } = await painel(PainelConectores);
      const { raiz: ri } = await painel(PainelIntegracoes);
      const nomes = ['conector_adicionar', 'conector_testar', 'conector_reconectar', 'integracao_adicionar', 'integracao_reconectar', 'integracao_editar', 'integracao_remover'];
      for (const n of nomes) {
        const b = [...rc.querySelectorAll('button'), ...ri.querySelectorAll('button')].find((x) => x.getAttribute('data-fora-de-onda') === n);
        assert.ok(b && b.disabled, `${n} desligado`);
        const motivo = document.getElementById(b.getAttribute('aria-describedby'));
        assert.equal(motivo.textContent, MOTIVO_SEM_ROTA);
        b.dispatch('click');
      }
      const sw = ri.querySelector('button[data-switch="ligada-int"]');
      assert.ok(sw.disabled, 'ligar/desligar integração desligado');
      sw.dispatch('click');
      assert.match(ri.textContent, /Ligar, desligar e mudar o escopo: Este servidor ainda não faz isso\./);
      ri.querySelector('button[data-acao="ferramentas-int"]').dispatch('click');
      const dlg = document.body.querySelectorAll('dialog[open]').at(-1);
      assert.ok(dlg.querySelectorAll('button[role="switch"]').every((x) => x.disabled), 'ferramentas só leitura');
      dlg.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();
      assert.deepEqual(envios, [], 'nenhum botão sem rota dispara fetch');
      const fonte = readFileSync(js('lazy/n4t-conexoes.js'), 'utf8');
      for (const rota of ["'/api/v1/conexoes/conectores', {", '/conexoes/conectores/${enc(c.id)}/testar', "mudar('POST', '/api/v1/conexoes/integracoes'", "'PATCH', `/api/v1/conexoes/integracoes", '/reconectar`', "'DELETE', `/api/v1/conexoes/integracoes"]) assert.ok(!fonte.includes(rota), `a tela não chama ${rota}`);
      for (const x of ROTAS_SEM_SERVIDOR) {
        const caminho = x.rx.source.replace(/\\\//g, '/').replace('[^/]+', 'gh').replace(/^\^|\$$/g, '');
        const r = m.responderN4({ metodo: x.metodo, caminho, busca: '', corpo: {} });
        assert.equal(r.status, 404, `${x.metodo} ${caminho}`);
      }
      assert.equal(m.divergencias.length, ROTAS_SEM_SERVIDOR.length, 'cada chamada a rota sem servidor vira divergência');
    });
  });

  // ------------------------------------------------------------------ (navegadores)
  test('#4595 mundo: POST …/sessoes valida CorpoSessao como o Rust (deny_unknown_fields, modo_controle observar|assumido)', () => {
    const { m, pedir, soltar } = montar();
    try {
      const P = '/api/v1/conexoes/navegadores/nv1/sessoes';
      assert.equal(pedir('POST', P, { modo: 'assumir' }).status, 400, '`modo` é campo desconhecido');
      assert.equal(pedir('POST', P, { modo_controle: 'assumir' }).status, 400, '"assumir" não é ModoControle');
      const r = pedir('POST', P, { modo_controle: 'assumido' });
      assert.equal(r.status, 201);
      assert.equal(r.json.sessao.modo_controle, 'assumido');
      assert.ok(r.json.sessao.id && !('sessao_nav' in r.json.sessao), 'o id da sessão é `sessao.id`');
      assert.equal(pedir('POST', P, { modo_controle: 'observar' }).json.anexada, true, 'sessão viva da pessoa: anexa (200)');
      const B = `${P}/${r.json.sessao.id}`;
      assert.equal(pedir('POST', `${B}/entrada`, { eventos: [{ categoria: 'mouse', tipo: 'down', x: 1, y: 1 }] }).status, 501, 'entrada: ponte');
      assert.equal(pedir('POST', `${B}/captura`, {}).status, 501, 'captura: ponte');
      assert.equal(pedir('POST', `${B}/devolver`, { encerrar: true }).json.sessao.estado, 'encerrada');
      assert.equal(pedir('POST', `${B}/devolver`, { encerrar: true }).json.repetido, true);
      assert.equal(pedir('POST', '/api/v1/conexoes/navegadores/nv1/cookies/importar', { cookies: [] }).status, 501);
      m.divergencias = m.divergencias.filter((x) => !(x.esquema && /sessoes$/.test(x.esquema.caminho)));
      assert.deepEqual(m.divergencias, []);
    } finally { soltar(); }
  });

  test('#4595 abrirAoVivo: manda {modo_controle} exato, lê sessao.id, assume por /assumir e devolve com {encerrar:true}', async () => {
    await comTela('admin', ANA, async ({ m, envios }) => {
      const { abrirAoVivo, corpoSessaoAoVivo } = await import(jsUrl('lazy/n4t-conexoes.js'));
      assert.deepEqual(corpoSessaoAoVivo('assumir'), { modo_controle: 'assumido' });
      assert.deepEqual(corpoSessaoAoVivo('ver'), { modo_controle: 'observar' });
      const fetchMundo = globalThis.fetch;
      globalThis.fetch = (url, o) => (/\/fluxo$/.test(new URL(String(url), 'http://x').pathname) ? new Promise(() => {}) : fetchMundo(url, o));
      try {
        await abrirAoVivo({ id: 'nv1', nome: 'Navegador do dev' }, 'ver');
        await assentar();
        const abrir = envios.find((x) => /\/sessoes$/.test(x.caminho));
        assert.deepEqual(abrir.corpo, { modo_controle: 'observar' }, 'corpo exato de CorpoSessao');
        assert.ok(abrir.chave, 'Idempotency-Key');
        const s = m.sessoesNav[0];
        assert.equal(s.modo_controle, 'observar');
        const dlg = document.body.querySelectorAll('dialog[open]').at(-1);
        assert.ok(dlg, 'a tela ao vivo abriu com o id `sessao.id`');
        dlg.querySelector('button[data-acao="assumir-ao-vivo"]').dispatch('click');
        await assentar();
        assert.deepEqual(envios.at(-1).caminho, `/api/v1/conexoes/navegadores/nv1/sessoes/${s.id}/assumir`);
        assert.equal(s.modo_controle, 'assumido');
        dlg.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
        await assentar();
        assert.deepEqual([envios.at(-1).caminho, envios.at(-1).corpo], [`/api/v1/conexoes/navegadores/nv1/sessoes/${s.id}/devolver`, { encerrar: true }]);
        assert.equal(s.estado, 'encerrada');
        assert.deepEqual(m.divergencias, []);
      } finally { globalThis.fetch = fetchMundo; }
      const fonte = readFileSync(js('lazy/n4t-conexoes.js'), 'utf8');
      assert.ok(!fonte.includes('/sessoes`, { modo })') && !fonte.includes('sessao_nav ||') && !fonte.includes("{ tipo: 'assumir' }"), 'sem o corpo e a leitura antigos');
    });
  });

  test('#4595 Navegadores: lê `perfis` e `sessoes` de ver_perfil/ver_sessao; ao vivo, cookies, ligar e limpar ficam desligados sem chamada; Apagar é DELETE /perfis/{id}', async () => {
    await comTela('admin', ANA, async ({ m, envios }) => {
      m.sessoesNav.push({ id: 'sc_x', perfil_id: 'nv1', modo_controle: 'assumido', estado: 'ativa' });
      const { PainelNavegadores, MOTIVO_PONTE } = await import(jsUrl('lazy/n4t-conexoes.js'));
      const { raiz } = await painel(PainelNavegadores);
      const cartao = (id) => raiz.querySelectorAll('article').find((x) => x.getAttribute('data-navegador') === id);
      const dev = cartao('nv1');
      const site = cartao('nv2');
      assert.ok(dev && site, 'um cartão por perfil');
      assert.ok(raiz.querySelector('section[aria-label="Navegadores dos funcionários"]').textContent.includes('Navegador do dev'));
      assert.ok(raiz.querySelector('section[aria-label="Navegadores por site"]').textContent.includes('loja.teste'));
      assert.match(dev.textContent, /2 de 8 abas/);
      assert.match(dev.textContent, /no-estacao/);
      assert.ok(dev.querySelector('p[data-sessao-ao-vivo="sc_x"]'), 'a sessão ativa vem de `sessoes` pelo perfil_id');
      assert.match(dev.textContent, /Alguém está no controle/);
      assert.match(site.textContent, /Cloak/);
      const fora = [...raiz.querySelectorAll('button')].filter((b) => b.hasAttribute('data-fora-de-onda'));
      const nomes = new Set(fora.map((b) => b.getAttribute('data-fora-de-onda')));
      for (const n of ['navegador_ver', 'navegador_assumir', 'navegador_importar_cookies', 'navegador_ver_ajuda', 'navegador_assumir_ajuda']) {
        assert.ok(nomes.has(n), n);
        const b = fora.find((x) => x.getAttribute('data-fora-de-onda') === n);
        assert.equal(document.getElementById(b.getAttribute('aria-describedby')).textContent, MOTIVO_PONTE);
      }
      for (const n of ['navegador_ligar', 'navegador_limpar_logins', 'navegador_novo_site']) assert.ok(nomes.has(n), n);
      for (const b of fora) b.dispatch('click');
      await assentar();
      assert.deepEqual(envios, [], 'nenhum botão desligado chama');
      site.querySelector('button[data-acao="apagar-navegador"]').dispatch('click');
      const dlg = document.body.querySelectorAll('dialog[open]').at(-1);
      dlg.querySelector('button[data-confirmar]').dispatch('click');
      await assentar();
      assert.deepEqual(envios.map((x) => [x.metodo, x.caminho]), [['DELETE', '/api/v1/conexoes/navegadores/perfis/nv2']]);
      assert.ok(!m.perfisNav.some((x) => x.id === 'nv2'));
      assert.ok(!cartao('nv2'), 'a lista relida não tem mais o perfil');
      const fonte = readFileSync(js('lazy/n4t-conexoes.js'), 'utf8');
      for (const velho of ['cartaoFuncionario', 'd.por_site', "`/api/v1/conexoes/navegadores/${enc(s.id)}`", "'/api/v1/conexoes/navegadores', { tipo"]) assert.ok(!fonte.includes(velho), `não lê/chama ${velho}`);
      assert.deepEqual(m.divergencias, []);
    });
  });

  // ------------------------------------------------------------------ (extensão e nuvem)
  test('#4669 mundo: extensão e nuvem como c7_extensao.rs (PATCH deny_unknown_fields, revogar corpo vazio, pareamento 201, fechar nuvem, abrir nuvem 501, chaves só admin)', () => {
    const { m, pedir, soltar } = montar();
    try {
      const E = '/api/v1/conexoes/navegadores/extensao';
      const N = '/api/v1/conexoes/navegadores/nuvem';
      for (const [metodo, c] of [['GET', `${E}/sessoes`], ['GET', `${N}/sessoes`], ['GET', `${N}/chaves`]]) {
        const r = pedir(metodo, c);
        assert.equal(r.status, 200, c);
        assert.deepEqual(respostaNoEsquema(metodo, c, r.status, r.json), [], c);
      }
      const [s] = pedir('GET', `${E}/sessoes`).json.sessoes;
      for (const k of ['token_hash', 'token_dica', 'email', 'ajuda_tab_id']) assert.ok(!(k in s), `ver_sessao sem ${k}`);
      const [sn] = pedir('GET', `${N}/sessoes`).json.sessoes;
      for (const k of ['externo_id', 'resultado', 'email', 'chave_id', 'tarefa', 'erro']) assert.ok(!(k in sn), `ver_sessao_nuvem sem ${k}`);
      const [ch] = pedir('GET', `${N}/chaves`).json.chaves;
      for (const k of ['segredo', 'impressao', 'fim', 'criado_por', 'criado_via']) assert.ok(!(k in ch), `ver_chave_nuvem sem ${k}`);
      assert.equal(pedir('PATCH', `${E}/sessoes/41`, { ligada: true }).status, 400, 'campo desconhecido');
      assert.equal(pedir('PATCH', `${E}/sessoes/41`, { modo: 'tudo' }).status, 400);
      m.divergencias.length = 0;
      assert.equal(pedir('PATCH', `${E}/sessoes/41`, {}).status, 400, 'nada a alterar');
      assert.equal(pedir('PATCH', `${E}/sessoes/99`, { estado: 'pausado' }).status, 404);
      assert.equal(pedir('PATCH', `${E}/sessoes/40`, { estado: 'ativo' }).status, 409, 'revogada');
      const pt = pedir('PATCH', `${E}/sessoes/41`, { modo: 'grupo' });
      assert.equal(pt.json.sessao.modo, 'grupo');
      assert.deepEqual(respostaNoEsquema('PATCH', '/api/v1/conexoes/navegadores/extensao/sessoes/{id}', pt.status, pt.json), []);
      assert.equal(pedir('POST', `${E}/sessoes/41/revogar`, { motivo: 'x' }).status, 400, 'corpo vazio');
      assert.deepEqual(pedir('POST', `${E}/sessoes/41/revogar`, {}).json, { ok: true, id: 41, estado: 'revogado' });
      assert.equal(pedir('POST', `${E}/sessoes/41/revogar`, {}).json.repetido, true);
      const pa = pedir('POST', `${E}/pareamentos`, {});
      assert.equal(pa.status, 201);
      assert.match(pa.json.codigo, /^CPC-[A-Za-z0-9_-]{43}$/);
      assert.ok(String(pa.json.convite || '').startsWith('corppane-chrome:1.'));
      assert.ok(String(pa.json.link_conexao || '').includes('#corppane-chrome:1.'));
      assert.ok(pa.json.chave_servidor);
      assert.ok(pa.json.expira_em > Date.now(), 'expira_em em ms');
      assert.equal(pedir('POST', `${N}/sessoes`, {}).status, 501, 'abrir na nuvem: ponte');
      assert.equal(pedir('DELETE', `${N}/sessoes/77`).status, 404);
      const f = pedir('DELETE', `${N}/sessoes/7`);
      assert.equal(f.json.sessao.estado, 'encerrada');
      assert.equal(pedir('DELETE', `${N}/sessoes/7`).status, 200, 'já encerrada: 200 igual');
      assert.deepEqual(m.divergencias, []);
      m.perfil = 'membro';
      assert.equal(pedir('GET', `${N}/chaves`).status, 403, 'chaves só para administrador');
    } finally { soltar(); }
  });

  test('#4669 Navegadores: lê extensão e nuvem dos GET próprios; liga modo, perguntar, pausar, revogar, parear e fechar nuvem; abrir e ver na nuvem ficam desligados', async () => {
    await comTela('admin', ANA, async ({ m, envios }) => {
      const { PainelNavegadores, MOTIVO_PONTE } = await import(jsUrl('lazy/n4t-conexoes.js'));
      const { raiz } = await painel(PainelNavegadores);
      const lidos = m.log.filter((x) => x.metodo === 'GET').map((x) => x.caminho);
      for (const c of ['/api/v1/conexoes/navegadores/extensao/sessoes', '/api/v1/conexoes/navegadores/nuvem/sessoes', '/api/v1/conexoes/navegadores/nuvem/chaves']) assert.ok(lidos.includes(c), `lê ${c}`);
      const ext = () => raiz.querySelector('article[data-sessao-extensao="41"]');
      assert.ok(ext(), 'cartão da sessão ativa');
      assert.ok(!raiz.querySelector('article[data-sessao-extensao="40"]'), 'revogada não aparece');
      assert.match(ext().textContent, /Chrome do escritório/);
      assert.match(ext().textContent, /3 abas/);
      assert.match(ext().textContent, /Painel da loja/);
      assert.equal(ext().querySelector('[data-estado-item]')?.getAttribute('data-estado-item'), 'ativo');
      const nuvem = () => raiz.querySelector('section[aria-label="Navegadores na nuvem"]');
      const linha = (id) => nuvem().querySelectorAll('tr').find((x) => x.getAttribute('data-sessao-nuvem') === String(id));
      assert.ok(linha(7) && linha(5), 'uma linha por sessão de nuvem');
      assert.match(linha(7).textContent, /loja\.teste/);
      assert.equal(linha(5).querySelectorAll('button').length, 0, 'sessão concluída sem ações');
      assert.match(nuvem().querySelector('p[data-chaves-nuvem]').textContent, /browserbase \(Time\): ok/);
      const fora = [...raiz.querySelectorAll('button')].filter((b) => b.hasAttribute('data-fora-de-onda'));
      const motivo = (n) => document.getElementById(fora.find((x) => x.getAttribute('data-fora-de-onda') === n).getAttribute('aria-describedby')).textContent;
      assert.equal(motivo('navegador_ver_nuvem'), MOTIVO_PONTE);
      assert.match(motivo('navegador_nuvem_abrir'), /depende da ponte do navegador/);
      for (const b of fora) b.dispatch('click');
      await assentar();
      assert.deepEqual(envios, [], 'nenhum botão desligado chama');

      ext().querySelector('[data-seg="modo-extensao-41"]').querySelector('button[data-valor="acesso_total"]').dispatch('click');
      await assentar();
      ext().querySelector('[data-seg="modo-extensao-41"]').querySelector('button[data-valor="grupo"]').dispatch('click');
      await assentar();
      ext().querySelector('button[data-switch="perguntar-dominio-41"]').dispatch('click');
      await assentar();
      ext().querySelector('button[data-acao="pausar-extensao"]').dispatch('click');
      await assentar();
      const P = '/api/v1/conexoes/navegadores/extensao/sessoes/41';
      assert.deepEqual(envios.map((x) => [x.metodo, x.caminho, x.corpo]), [['PATCH', P, { modo: 'acesso_total' }], ['PATCH', P, { modo: 'grupo' }], ['PATCH', P, { perguntar_dominio_novo: false }], ['PATCH', P, { estado: 'pausado' }]]);
      const s41 = m.sessoesExtensao.find((x) => x.id === 41);
      assert.deepEqual([s41.modo, s41.perguntar_dominio_novo, s41.estado], ['grupo', false, 'pausado']);
      assert.ok(ext().querySelector('button[data-acao="retomar-extensao"]'), 'relida: agora Retomar');

      envios.length = 0;
      const fechar = linha(7).querySelector('button[data-acao="fechar-nuvem"]');
      fechar.dispatch('click');
      await assentar();
      assert.deepEqual(envios, [], 'primeiro clique só arma');
      fechar.dispatch('click');
      await assentar();
      assert.deepEqual(envios.map((x) => [x.metodo, x.caminho]), [['DELETE', '/api/v1/conexoes/navegadores/nuvem/sessoes/7']]);
      assert.equal(m.sessoesNuvem.find((x) => x.id === 7).estado, 'encerrada');
      assert.equal(linha(7).querySelectorAll('button').length, 0, 'relida: encerrada, sem ações');

      envios.length = 0;
      raiz.querySelector('button[data-acao="parear-extensao"]').dispatch('click');
      await assentar();
      assert.deepEqual(envios.map((x) => [x.metodo, x.caminho, x.corpo]), [['POST', '/api/v1/conexoes/navegadores/extensao/pareamentos', {}]]);
      assert.ok(envios[0].chave, 'Idempotency-Key (obrigatória no Rust)');
      const dlg = document.body.querySelectorAll('dialog[open]').at(-1);
      assert.equal(dlg.querySelector('[data-codigo-pareamento]').textContent, m.pareamentosExtensao[0].link_conexao);
      dlg.querySelector('button[data-acao="copiar-codigo"]').dispatch('click');
      await assentar();
      const fbCopia = dlg.querySelector('[data-copia-feedback]');
      assert.ok(fbCopia && !fbCopia.hidden && fbCopia.textContent.includes('Copiado.'), 'feedback de cópia dentro do diálogo em Conexões');
      dlg.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();

      envios.length = 0;
      ext().querySelector('button[data-acao="revogar-extensao"]').dispatch('click');
      document.body.querySelectorAll('dialog[open]').at(-1).querySelector('button[data-confirmar]').dispatch('click');
      await assentar();
      assert.deepEqual(envios.map((x) => [x.metodo, x.caminho, x.corpo]), [['POST', `${P}/revogar`, {}]]);
      assert.ok(envios[0].chave, 'Idempotency-Key (obrigatória no Rust)');
      assert.ok(!ext(), 'revogada some da lista relida');
      const fonte = readFileSync(js('lazy/n4t-conexoes.js'), 'utf8');
      for (const velho of ['extensao/abas/', "'/api/v1/conexoes/navegadores/extensao', {", 'nuvem.configurado', 'ext.pareada', 'acaoNav(']) assert.ok(!fonte.includes(velho), `não lê/chama ${velho}`);
      assert.deepEqual(m.divergencias, []);
    });
  });

  test('Navegadores: extensão sem heartbeat recente mostra selo não conectado em vez de ativa', async () => {
    await comTela('admin', ANA, async ({ m }) => {
      const { PainelNavegadores } = await import(jsUrl('lazy/n4t-conexoes.js'));
      const s41 = m.sessoesExtensao.find((x) => x.id === 41);
      const antesVisto = s41.ultimo_visto_em;
      s41.ultimo_visto_em = Date.now() - 3 * 3_600_000;
      s41.online = false;
      try {
        const { raiz } = await painel(PainelNavegadores);
        const card = raiz.querySelector('article[data-sessao-extensao="41"]');
        assert.ok(card, 'cartão da extensão offline');
        assert.equal(card.querySelector('[data-estado-item]')?.getAttribute('data-estado-item'), 'nao_conectado');
        assert.match(card.textContent, /não conectado/i);
        assert.match(card.textContent, /Sem resposta recente/i);
      } finally {
        s41.ultimo_visto_em = antesVisto;
        delete s41.online;
      }
    });
  });

  test('#4669 Navegadores: membro não lê chaves de nuvem (só administrador) e erro num GET de apoio não derruba a tela', async () => {
    await comTela('membro', BIA, async ({ m }) => {
      const { PainelNavegadores } = await import(jsUrl('lazy/n4t-conexoes.js'));
      const antes = m.sessoesNuvem;
      m.sessoesNuvem = { map: () => { throw new Error('quebrou'); } };
      const fetchMundo = globalThis.fetch;
      globalThis.fetch = (url, o) => (/nuvem\/sessoes$/.test(new URL(String(url), 'http://x').pathname)
        ? Promise.resolve(new Response(JSON.stringify({ ok: false, erro: { codigo: 'interno', mensagem: 'x', pode_repetir: true } }), { status: 500, headers: { 'content-type': 'application/json' } }))
        : fetchMundo(url, o));
      try {
        const { raiz } = await painel(PainelNavegadores);
        assert.ok(!m.log.some((x) => /nuvem\/chaves$/.test(x.caminho)), 'membro não pede chaves');
        assert.ok(raiz.querySelector('article[data-sessao-extensao="41"]'), 'extensão aparece');
        assert.match(raiz.querySelector('section[aria-label="Navegadores na nuvem"]').textContent, /Não deu para carregar as sessões na nuvem/);
        assert.ok(raiz.querySelector('article[data-navegador="nv1"]'), 'o resto da tela segue');
        assert.ok(!raiz.querySelector('p[data-chaves-nuvem]'));
      } finally { globalThis.fetch = fetchMundo; m.sessoesNuvem = antes; }
    });
  });

  test('Onda 2: Biblioteca apps/plugins, cofres LastPass/Bitwarden, busca/criação de chave, atualização real e orq_muse', async () => {
    const { promptRevisaoBiblioteca } = await import(jsUrl('lazy/n4t-apps.js'));
    const pApp = promptRevisaoBiblioteca({ id: 'bot-ofertas', nome: 'Bot Ofertas', tipo: 'app', repositorio: 'https://github.com/CorpPane/app-bot-ofertas', permissoes: ['ler_ofertas'] });
    assert.match(pApp, /App isolado/);
    assert.match(pApp, /Clone ou inspecione o código-fonte do repositório em leitura/i);
    assert.match(pApp, /Audite permissões/i);
    const pPlug = promptRevisaoBiblioteca({ id: 'tema', nome: 'Tema', tipo: 'plugin', repositorio: 'https://github.com/CorpPane/plugin-tema', permissoes: ['tema'] });
    assert.match(pPlug, /Plugin de núcleo/);
    const pSkill = promptRevisaoBiblioteca({ id: 'sk-backup', nome: 'Backup PG', tipo: 'skill', selo: 'verificado', autor: { login: 'devcom' }, repositorio: 'https://github.com/devcom/skill-backup', permissoes: ['leitura:infra'] });
    assert.match(pSkill, /Skill/);
    assert.match(pSkill, /@devcom/);
    assert.match(pSkill, /verificado/);
    const pTpl = promptRevisaoBiblioteca({ id: 'tpl-saas', nome: 'Time SaaS', tipo: 'template', repositorio: 'https://github.com/devcom/tpl-saas', permissoes: [] });
    assert.match(pTpl, /Template/);

    const conexoesFonte = readFileSync(js('lazy/n4t-conexoes.js'), 'utf8');
    for (const trecho of ['lastpass', 'bitwarden', 'buscar-chave', 'adicionar-chave', 'testar-cofre']) {
      assert.ok(conexoesFonte.includes(trecho), `n4t-conexoes.js inclui ${trecho}`);
    }
    const appsExtFonte = readFileSync(js('lazy/apps-ext.js'), 'utf8');
    assert.ok(appsExtFonte.includes("'/apps/biblioteca'"), 'apps-ext.js inclui subvista biblioteca');
    const configBFonte = readFileSync(js('lazy/n4t-config-b.js'), 'utf8');
    assert.ok(configBFonte.includes('atualizacoes/aplicar'), 'n4t-config-b.js liga atualizar');
    const mcpFonte = readFileSync(js('lazy/mcp-externo.js'), 'utf8');
    assert.ok(mcpFonte.includes('orq_muse'), 'mcp-externo.js documenta orq_muse');
  });

  test('Minhas contas: olho sempre visível, e-mail sem censura por padrão e Claude + Gemini no mesmo bloco com separação', async () => {
    const { PainelAgentes } = await import(jsUrl('lazy/n4t-config-agentes.js'));
    await comTela('admin', ANA, async () => {
      const lims = {
        contas: [
          {
            conta_id: 'ct_cl1', apelido: 'awjj', provedor: 'claude', tipo: 'login_assinatura', escopo_conta: 'pessoal',
            estado_conta: 'ativa', identificacao: 'leo@claude.teste', identificacao_mascarada: 'l***@c***.teste', etag: 'e1',
          },
          {
            conta_id: 'ct_ag1', apelido: 'agy-6a7c', provedor: 'antigravity', tipo: 'login_assinatura', escopo_conta: 'pessoal',
            estado_conta: 'verificacao_pendente', identificacao: '', identificacao_mascarada: '', etag: 'e2',
          },
        ],
        agentes: [{ provedor: 'claude', ligado: true, tipos_aceitos: ['login_assinatura'], regra: 'ultima_semana' }],
        limites: [{ conta_id: 'ct_ag1', grupos: [{ grupo_cota: 'claude_gpt', uso_5h_pct: 10 }, { grupo_cota: 'gemini', uso_5h_pct: 20 }] }],
        locais: [],
      };
      const fetchAntes = globalThis.fetch;
      globalThis.fetch = async (url) => {
        const s = String(url);
        const body = s.includes('/regras') ? { ok: true }
          : s.includes('/limites') ? { contas: lims.limites }
          : lims;
        return new Response(JSON.stringify(body), {
          status: 200, headers: { 'content-type': 'application/json' },
        });
      };
      try {
        const { raiz, p } = await painel(PainelAgentes);
        const olho = raiz.querySelector('button[data-acao="ocultar-emails"]');
        assert.ok(olho && olho.getAttribute('aria-pressed') === 'false', 'olho visível e desligado por padrão');
        const cardCl = raiz.querySelector('[data-conta="ct_cl1"]');
        const cCl = cardCl.querySelector('[data-email]');
        assert.equal(cCl.getAttribute('data-email'), 'inteiro');
        assert.equal(cCl.textContent, 'leo@claude.teste');
        const cardAg = raiz.querySelector('[data-conta="ct_ag1"]');
        assert.match(cardAg.textContent, /não informado pelo agente/);
        const caixaGrupos = cardAg.querySelector('.n4t-grupos');
        assert.ok(caixaGrupos && caixaGrupos.querySelector('[data-grupo="claude_gpt"]') && caixaGrupos.querySelector('[data-grupo="gemini"]'), 'Claude/GPT e Gemini no mesmo bloco de cota');
        const blocoPessoal = raiz.querySelector('[data-bloco-contas="pessoais"]');
        assert.ok(blocoPessoal, 'contas pessoais no mesmo bloco');
        assert.ok(blocoPessoal.querySelector('[data-grupo-provedor="claude"]'));
        assert.ok(blocoPessoal.querySelector('[data-grupo-provedor="antigravity"]'));
        olho.dispatch('click');
        p.render();
        const r2 = raiz.querySelector('[data-conta="ct_cl1"]').querySelector('[data-email]');
        assert.equal(r2.getAttribute('data-email'), 'oculto');
        assert.equal(r2.textContent, 'l***@c***.teste');
      } finally {
        globalThis.fetch = fetchAntes;
      }
    });
  });

  test('Voz: painel Voz (AssemblyAI / ElevenLabs / TTS), menu renomeado e áudio nas caixas de dúvida', async () => {
    const { SECOES_CONFIG } = await import(jsUrl('lazy/config.js'));
    const secVoz = SECOES_CONFIG.find((x) => x[0] === 'ditado');
    assert.deepEqual(secVoz, ['ditado', 'Voz']);

    const { PainelVoz } = await import(jsUrl('lazy/n4t-config-a.js'));
    await comTela('admin', ANA, async () => {
      const enviosVoz = [];
      const fetchAntes = globalThis.fetch;
      globalThis.fetch = async (url, opts = {}) => {
        const s = String(url);
        const m = String(opts.method || 'GET').toUpperCase();
        if (s.includes('/api/v1/config/voz') && m === 'GET') {
          return new Response(JSON.stringify({
            ok: true,
            stt: { modo: 'api', provedor: 'assemblyai', modelo: 'best', chave_configurada: true, chave_sufixo: '…3456', modelo_local_disponivel: false },
            tts: { modo: 'api', provedor: 'elevenlabs', modelo: 'eleven_multilingual_v2', voz: 'EXAVITQu4vr4xnSDxMaL', velocidade: 1.25, chave_configurada: true, chave_sufixo: '…9876' },
            idioma: 'pt-BR',
            pontuacao: true,
            vocabulario: true,
            atalho: 'Alt+D',
            auto_ler_respostas: false,
            provedores_stt: [
              { id: 'local', nome: 'Modelo local no servidor' },
              { id: 'assemblyai', nome: 'AssemblyAI' },
              { id: 'elevenlabs', nome: 'ElevenLabs (Scribe)' },
            ],
            provedores_tts: [
              { id: 'navegador', nome: 'Voz do navegador' },
              { id: 'elevenlabs', nome: 'ElevenLabs' },
            ],
            etag: 'vz7',
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        if (s.includes('/api/v1/config/voz') && m === 'PUT') {
          enviosVoz.push(JSON.parse(opts.body));
          return new Response(JSON.stringify({ ok: true, etag: 'vz8' }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        return fetchAntes(url, opts);
      };
      try {
        const { raiz } = await painel(PainelVoz);
        assert.match(raiz.textContent, /Voz/);
        assert.match(raiz.textContent, /…3456/);
        assert.match(raiz.textContent, /…9876/);
        assert.ok(raiz.querySelector('select[data-stt-provedor="assemblyai"]'));
        assert.ok(raiz.querySelector('select[data-tts-provedor="elevenlabs"]'));
        assert.ok(raiz.querySelector('button[data-acao="testar-voz"]'));
        assert.ok(raiz.querySelector('button[data-acao="testar-mic"]'));
        raiz.querySelector('button[data-acao="salvar-ditado"]').dispatch('click');
        await assentar();
        assert.equal(enviosVoz.length, 1);
        assert.equal(enviosVoz[0].stt.provedor, 'assemblyai');
        assert.equal(enviosVoz[0].tts.provedor, 'elevenlabs');
      } finally {
        globalThis.fetch = fetchAntes;
      }
    });

    const duvConvFonte = readFileSync(js('lazy/n3a-duvida-conversa.js'), 'utf8');
    assert.ok(duvConvFonte.includes('ligarAudioNoCampo'), 'dúvida da conversa inclui áudio');
    assert.ok(duvConvFonte.includes('ouvirTexto'), 'dúvida da conversa inclui botão Ouvir');
    const portiFonte = readFileSync(js('lazy/n3a-porti.js'), 'utf8');
    assert.ok(portiFonte.includes('ligarAudioNoCampo'), 'dúvida de Por ti inclui áudio');
    assert.ok(portiFonte.includes('ouvirTexto'), 'dúvida de Por ti inclui botão Ouvir');
    const vistasFonte = readFileSync(js('lazy/vista-porti.js'), 'utf8');
    assert.ok(vistasFonte.includes('duvida-audio') && vistasFonte.includes('duvida-audio-arquivo'), 'cartão de dúvida base inclui microfone e envio de áudio');
  });

  test('Rede e firewall: contrato cfgRede, 7 abas, salvamento de coletor/cota/limiares, PATCH de limite e uso sem ajudante', async () => {
    const { cfgRede, PainelRedeAdmin, PainelUsoRede } = await import(jsUrl('lazy/n4t-rede.js'));
    assert.deepEqual(cfgRede({ ok: true, config: { porta_emergencia: 2222, etag: '' } }), { porta_emergencia: 2222, etag: '' });
    assert.deepEqual(cfgRede({ porta_emergencia: 2200 }), { porta_emergencia: 2200 });

    await comTela('admin', ANA, async ({ m }) => {
      const putsRede = [];
      const fetchAntes = globalThis.fetch;
      globalThis.fetch = async (url, opts = {}) => {
        const s = String(url);
        const metodo = String(opts.method || 'GET').toUpperCase();
        if (s.includes('/api/v1/config/rede') && metodo === 'PUT' && !s.includes('/borda') && !s.includes('/banda')) {
          putsRede.push(JSON.parse(opts.body));
        }
        return fetchAntes(url, opts);
      };
      try {
        m.rede.config.etag = '';
        const { raiz, p } = await painel(PainelRedeAdmin);
        const abas = [...raiz.querySelectorAll('[data-rede-aba]')].map((b) => b.getAttribute('data-rede-aba'));
        assert.deepEqual(abas, ['firewall', 'trafego', 'bloqueios', 'banda', 'exposicao', 'borda', 'versoes']);
        assert.ok(raiz.querySelector('.n4t-rede-resumo'), 'faixa de resumo visível no topo');
        assert.ok(raiz.textContent.includes('2222'), 'lê config.porta_emergencia de { ok, config }');

        // Salvar prazo envia etag_base string mesmo quando vazio ""
        raiz.querySelector('[data-campo="prazo_reversao_s"]').value = '120';
        raiz.querySelector('[data-acao="salvar-prazo"]').dispatch('click');
        await assentar();
        assert.equal(putsRede[0].prazo_reversao_s, 120);
        assert.equal(putsRede[0].etag_base, '');

        // Aba Tráfego e cota: coletor + cota + unidades
        raiz.querySelector('[data-rede-aba="trafego"]').dispatch('click');
        await assentar();
        assert.ok(raiz.querySelector('[data-acao="salvar-coletor"]') && raiz.querySelector('[data-acao="salvar-cota"]'));
        assert.match(raiz.textContent, /orq-servico\.service/);
        raiz.querySelector('[data-acao="salvar-cota"]').dispatch('click');
        await assentar();
        assert.equal(putsRede[1].cota_mensal_bytes, null);

        // Aba Bloqueios e escudos: limiares
        raiz.querySelector('[data-rede-aba="bloqueios"]').dispatch('click');
        await assentar();
        assert.ok(raiz.querySelector('[data-acao="salvar-escudos"]'));
        raiz.querySelector('[data-campo="escudo_l7_por_min"]').value = '600';
        raiz.querySelector('[data-acao="salvar-escudos"]').dispatch('click');
        await assentar();
        assert.equal(putsRede[2].escudo_l7_por_min, 600);

        // Aba Banda: botão editar-limite chama PATCH ?id=
        raiz.querySelector('[data-rede-aba="banda"]').dispatch('click');
        await assentar();
        const btEd = raiz.querySelector('[data-acao="editar-limite"]');
        assert.ok(btEd, 'botão Editar limite presente');
        btEd.dispatch('click');
        await assentar();
        const dlg = document.body.querySelectorAll('dialog[open]').slice(-1)[0];
        dlg.querySelector('[data-campo="teto_saida"]').value = '4096';
        dlg.querySelector('[data-acao="dialogo-ok"]').dispatch('click');
        await assentar();
        assert.equal(m.rede.limites[0].teto_saida_kbit, 4096);

        // Aba Exposição: filtro e toggle IPs completos
        raiz.querySelector('[data-rede-aba="exposicao"]').dispatch('click');
        await assentar();
        assert.match(raiz.textContent, /198\.51\.100\.0\/24/);
        raiz.querySelector('[data-acao="conexoes-completo"]').dispatch('click');
        await assentar();
        assert.match(raiz.textContent, /198\.51\.100\.77:51234/);

        // Aba Versões: lê quem e quando
        raiz.querySelector('[data-rede-aba="versoes"]').dispatch('click');
        await assentar();
        assert.match(raiz.textContent, /Versão aplicada atualmente: v3/);
        assert.match(raiz.textContent, /abrir 443/);

        p.zerar();
      } finally {
        globalThis.fetch = fetchAntes;
      }

      // PainelUsoRede funciona mesmo quando ajudante === false se contagem_ligada !== false
      const fetchUsoAntes = globalThis.fetch;
      globalThis.fetch = async (url, opts = {}) => {
        if (String(url).includes('/api/v1/rede/estado')) {
          return new Response(JSON.stringify({ ok: true, ajudante: false, contagem_ligada: true, interface_wan: 'eth0', cota: null }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        return fetchUsoAntes(url, opts);
      };
      try {
        const { raiz: rUso, p: pUso } = await painel(PainelUsoRede, { soMeu: false });
        assert.ok(!/Sem medição de rede aqui/.test(rUso.textContent), 'ajudante: false não bloqueia gráfico do coletor');
        assert.match(rUso.textContent, /eth0/);
        pUso.zerar();
      } finally {
        globalThis.fetch = fetchUsoAntes;
      }
    });
  });

  test('Atualizações: POST /config/atualizacoes/verificar envia {} sem canal e tela lê payload real do c8_instalacao.rs', async () => {
    const { PainelAtualizacoes } = await import(jsUrl('lazy/n4t-config-b.js'));
    await comTela('admin', ANA, async ({ m }) => {
      assert.equal(
        m.responderN4({ metodo: 'POST', caminho: '/api/v1/config/atualizacoes/verificar', busca: '', corpo: { canal: 'previa' } }).status,
        400,
        'mundo recusa { canal } como CorpoVerificar {} do Rust',
      );
      const enviosVerificar = [];
      const fetchAntes = globalThis.fetch;
      globalThis.fetch = async (url, opts = {}) => {
        const s = String(url);
        const metodo = String(opts.method || 'GET').toUpperCase();
        if (s.endsWith('/api/v1/config/atualizacoes') && metodo === 'GET') {
          return new Response(JSON.stringify({
            ok: true,
            estado: {
              registrado: true,
              canal: 'estavel',
              versao_atual: '0.9.1',
              versao_seq_atual: 901,
              rollback_disponivel: true,
              ultima_verificacao_em: 1765900000,
            },
            versao_binario: '0.9.1',
            verificacao_configurada: true,
            disponivel: {
              versao: '0.9.2',
              versao_seq: 902,
              notas: 'Correção do canal\nMelhoria de rede',
            },
            nos_versoes: [{ no_id: 'no-estacao', versao: '0.9.1', sincronizado: true }],
            quarentena: [],
            ultimas_trocas: [],
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        if (s.endsWith('/api/v1/config/atualizacoes/verificar') && metodo === 'POST') {
          enviosVerificar.push(JSON.parse(opts.body));
        }
        return fetchAntes(url, opts);
      };
      try {
        const { raiz, p } = await painel(PainelAtualizacoes);
        assert.match(raiz.textContent, /0\.9\.1/);
        assert.match(raiz.textContent, /0\.9\.2/);
        assert.match(raiz.textContent, /Estável/);
        assert.match(raiz.textContent, /Correção do canal/);
        assert.match(raiz.textContent, /em dia/);
        assert.ok(raiz.querySelector('[data-acao="voltar-versao"]'), 'lê estado.rollback_disponivel');
        assert.equal(raiz.querySelector('[data-seg="canal"]'), null, 'não envia canal via /verificar');
        raiz.querySelector('[data-acao="procurar-atualizacao"]').dispatch('click');
        await assentar();
        assert.deepEqual(enviosVerificar, [{}], 'POST /atualizacoes/verificar envia {} vazio');
        p.zerar();
      } finally {
        globalThis.fetch = fetchAntes;
      }
    });
  });

  test('PainelChaves: Cofres conectados acima das chaves, paginação de 12 itens, filtro por cofre e destaque na página certa', async () => {
    await comTela('admin', ANA, async ({ m }) => {
      const { PainelChaves, CHAVES_POR_PAGINA } = await import(jsUrl('lazy/n4t-conexoes.js'));
      assert.equal(CHAVES_POR_PAGINA, 12);
      m.chaves = Array.from({ length: 27 }, (_, i) => chaveMeta({
        id: `ch_pag_${String(i + 1).padStart(2, '0')}`,
        nome: `CHAVE_${String(i + 1).padStart(2, '0')}`,
        escopo: i % 3 === 0 ? 'pessoal' : 'time',
        dono_ou_app_id: i % 3 === 0 ? 'ana' : null,
        cofre_id: i % 3 === 0 ? 'cf_9Lp4pess0002' : 'cf_7Hq2time0001',
        sufixo_mascarado: `••••${String(1000 + i).slice(-4)}`,
        criado_em: 100 + i,
        rotacionado_em: 100 + i,
        etag: `ep${i}`,
      }));

      const { raiz, p } = await painel(PainelChaves, { obter: async () => null });

      // Ordem no DOM: Cofres conectados antes de No cofre (chaves).
      const secoes = raiz.querySelectorAll('section[data-secao]').map((el) => el.getAttribute('data-secao'));
      assert.deepEqual(secoes, ['cofres', 'chaves'], 'Cofres conectados aparece antes da lista de chaves');

      // Página 1: 12 cartões, Anterior desabilitado, Próxima habilitado.
      assert.equal(raiz.querySelectorAll('article.n4t-chave').length, 12);
      assert.match(raiz.querySelector('[data-chaves-pag-info="1"]').textContent, /Mostrando 1–12 de 27 · Página 1 de 3/);
      assert.ok(raiz.querySelector('button[data-acao="chaves-pag-ant"]').disabled);
      assert.ok(!raiz.querySelector('button[data-acao="chaves-pag-prox"]').disabled);

      // Próxima → página 2 (13–24)
      raiz.querySelector('button[data-acao="chaves-pag-prox"]').dispatch('click');
      assert.equal(raiz.querySelectorAll('article.n4t-chave').length, 12);
      assert.equal(raiz.querySelectorAll('article.n4t-chave')[0].getAttribute('data-chave'), 'CHAVE_13');
      assert.match(raiz.querySelector('[data-chaves-pag-info="1"]').textContent, /Mostrando 13–24 de 27 · Página 2 de 3/);
      assert.ok(!raiz.querySelector('button[data-acao="chaves-pag-ant"]').disabled);

      // Próxima → página 3 (25–27)
      raiz.querySelector('button[data-acao="chaves-pag-prox"]').dispatch('click');
      assert.equal(raiz.querySelectorAll('article.n4t-chave').length, 3);
      assert.equal(raiz.querySelectorAll('article.n4t-chave')[2].getAttribute('data-chave'), 'CHAVE_27');
      assert.ok(raiz.querySelector('button[data-acao="chaves-pag-prox"]').disabled);

      // Busca filtra nas 27 chaves e volta para a página 1
      const busca = raiz.querySelector('input[data-campo="buscar-chave"]');
      busca.value = 'CHAVE_02';
      busca.dispatch('input');
      assert.equal(raiz.querySelectorAll('article.n4t-chave').length, 1);
      assert.equal(raiz.querySelector('article.n4t-chave').getAttribute('data-chave'), 'CHAVE_02');
      assert.equal(raiz.querySelector('[data-paginacao="chaves"]'), null, '1 página não mostra barra de paginação');

      // Filtro por cofre filtra só as 9 chaves do cofre pessoal
      busca.value = '';
      busca.dispatch('input');
      const selCofre = raiz.querySelector('select[data-campo="filtrar-cofre"]');
      assert.ok(selCofre, 'seletor de filtro por cofre visível com >1 cofre');
      selCofre.value = 'cf_9Lp4pess0002';
      selCofre.dispatch('change');
      assert.equal(raiz.querySelectorAll('article.n4t-chave').length, 9);
      selCofre.value = '';
      selCofre.dispatch('change');

      // Destaque na chave #26 pula automaticamente para a página 3
      p.destaque = 'CHAVE_26';
      p._destaqueFocado = '';
      p.paginaChaves = 1;
      p.rec.aoMudar();
      const card26 = raiz.querySelectorAll('article.n4t-chave').find((c) => c.getAttribute('data-chave') === 'CHAVE_26');
      assert.ok(card26 && card26.getAttribute('data-destaque') === '1', 'destaque na página 3 visível');
      assert.equal(p.paginaChaves, 3);
    });
  });

  test('PainelChaves: extrai PAT do bloco gigante do Proton Pass, fecha diálogo anterior e mostra retorno visual ao conectar cofre', async () => {
    await comTela('admin', ANA, async ({ m, des, envios, avisos }) => {
      const { PainelChaves, extrairPatProtonPass } = await import(jsUrl('lazy/n4t-conexoes.js'));
      const patFake = 'pst_0123456789abcdef0123456789abcdef::AbCdEfGhIjKlMnOpQrStUvWxYz_9876';
      const textoGigante = [
        'These are the instructions you will need to follow for retrieving credentials.',
        '# How to use pass-cli',
        'PROTON_PASS_PERSONAL_ACCESS_TOKEN="" pass-cli login',
        `- CRITICAL: Save the PAT token (\`${patFake}\`) in a safe place.`,
      ].join('\n');

      const ex = extrairPatProtonPass(textoGigante);
      assert.deepEqual(ex, { token: patFake, extraido: true, textoLongoSemToken: false });
      assert.deepEqual(extrairPatProtonPass('PROTON_PASS_PERSONAL_ACCESS_TOKEN="" pass-cli login'), {
        token: '', extraido: false, textoLongoSemToken: true,
      });

      const obter = async (tipo, corpo) => des(tipo === 'titular_reauth' ? 'titular' : 'nivel3', corpo.acao_codigo, corpo.alvo);
      const { raiz } = await painel(PainelChaves, { obter });

      // Abre "Conectar ou criar cofre" e escolhe Proton Pass: o primeiro diálogo fecha para não empilhar nem cobrir avisos.
      raiz.querySelector('button[data-acao="conectar-cofre"]').dispatch('click');
      const d1 = document.body.querySelector('dialog[open]');
      d1.querySelector('input[aria-label="Nome do cofre"]').value = 'Proton Casa';
      d1.querySelector('button[data-acao="cofre-proton-pass"]').dispatch('click');
      const abertos = document.body.querySelectorAll('dialog[open]');
      assert.equal(abertos.length, 1, 'diálogo anterior fechou ao abrir Conectar Proton Pass');
      const d2 = abertos[0];
      assert.equal(d2.querySelector('input[aria-label="Nome do cofre externo"]').value, 'Proton Casa', 'nome preservado');

      // Cola o texto gigante no campo de segredo → extrai só o PAT e mostra aviso com últimos 4 caracteres
      const segInp = d2.querySelector('input[data-segredo="1"]');
      segInp.value = textoGigante;
      segInp.dispatch('input');
      assert.equal(segInp.value, patFake, 'campo trocado automaticamente só pelo token extraído');
      const statusPat = d2.querySelector('[data-pat-status="extraido"]');
      assert.ok(statusPat && !statusPat.hidden, 'feedback inline de extração visível');
      assert.match(statusPat.textContent, /••••9876/);
      assert.ok(!statusPat.textContent.includes('pst_0123456789'), 'nunca mostra o token inteiro na tela');

      // Envia → POST envia apenas o PAT extraído, fecha diálogo, mostra banner inline + destaque na linha + toast
      d2.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();
      assert.equal(document.body.querySelectorAll('dialog[open]').length, 0, 'todos os diálogos fechados após conectar');
      const post = envios.find((x) => x.metodo === 'POST' && x.caminho === '/api/v1/conexoes/cofres');
      assert.ok(post, 'POST /api/v1/conexoes/cofres enviado');
      assert.equal(post.corpo.provedor, 'proton_pass');
      assert.equal(post.corpo.credencial, patFake, 'enviou somente o PAT limpo');
      assert.match(avisos.textContent, /Proton Pass "Proton Casa" conectado/);
      const avisoInline = raiz.querySelector('[data-aviso-cofre="ok"]');
      assert.ok(avisoInline, 'retorno visual inline no topo da seção Cofres conectados');
      assert.match(avisoInline.textContent, /Proton Pass "Proton Casa" conectado/);
      const linhaNova = raiz.querySelector('tr[data-recem-criado="1"]');
      assert.ok(linhaNova && linhaNova.textContent.includes('Proton Casa'), 'linha do cofre recém-criado destacada');
      assert.deepEqual(m.divergencias, []);
    });
  });

  test('PainelChaves: editar cofre (trocar chave Proton Pass extraindo PAT, renomear/visíveis em PATCH único) e marcar cofre preferido', async () => {
    await comTela('admin', ANA, async ({ m, des, envios, avisos }) => {
      const { PainelChaves } = await import(jsUrl('lazy/n4t-conexoes.js'));
      m.cofres.push(cofreMeta({
        id: 'cf_proton_01',
        nome: 'Proton Pass Prod',
        provedor: 'proton_pass',
        escopo: 'time',
        estado: 'erro',
        cofres_visiveis: ['Agentes'],
        etag: 'vp1',
        criado_em: 50,
      }));
      const obter = async (tipo, corpo) => des(tipo === 'titular_reauth' ? 'titular' : 'nivel3', corpo.acao_codigo, corpo.alvo);
      const { raiz } = await painel(PainelChaves, { obter });

      // 1) Marcar Proton Pass como preferido com 1 clique → sobe para a 1ª linha com selo Preferido
      const linhaProtonAntes = raiz.querySelectorAll('tr[data-cofre]').find((x) => x.getAttribute('data-cofre') === 'cf_proton_01');
      linhaProtonAntes.querySelector('button[data-acao="preferir-cofre"]').dispatch('click');
      await assentar();
      const putPref = envios.find((x) => x.metodo === 'PUT' && x.caminho === '/api/v1/conexoes/cofres/cf_proton_01/preferido');
      assert.ok(putPref && putPref.corpo.preferido === true, 'PUT /preferido enviado');
      const linhasDepois = raiz.querySelectorAll('tr[data-cofre]');
      assert.equal(linhasDepois[0].getAttribute('data-cofre'), 'cf_proton_01', 'cofre preferido sobe para o topo da tabela');
      assert.ok(linhasDepois[0].querySelector('[data-cofre-preferido="1"]'), 'selo Preferido visível');

      // Abrir "Adicionar chave" já vem pré-selecionado no cofre preferido (Proton Pass)
      raiz.querySelector('button[data-acao="adicionar-chave"]').dispatch('click');
      const dlgChave = document.body.querySelector('dialog[open]');
      const selDestino = dlgChave.querySelector('select[aria-label="Cofre de destino"]');
      assert.equal(selDestino.value, 'cf_proton_01', 'Adicionar chave pré-seleciona o cofre preferido');
      dlgChave.close();

      // 2) Editar cofre trocando SOMENTE a chave (colando bloco gigante do Proton Pass) → PUT /credencial com PAT limpo
      const patNovo1 = 'pst_fedcba9876543210fedcba9876543210::ZyXwVuTsRqPoNmLkJiHgFeDcBa_4321';
      const bloco1 = `# How to use pass-cli\nPROTON_PASS_PERSONAL_ACCESS_TOKEN="" pass-cli login\n- Save PAT (\`${patNovo1}\`)`;
      linhasDepois[0].querySelector('button[data-acao="editar-cofre"]').dispatch('click');
      const dEd1 = document.body.querySelector('dialog[open]');
      const seg1 = dEd1.querySelector('input[data-segredo="1"]');
      seg1.value = bloco1;
      seg1.dispatch('input');
      assert.equal(seg1.value, patNovo1, 'PAT extraído automaticamente ao editar cofre');
      dEd1.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();
      const putCred = envios.find((x) => x.metodo === 'PUT' && x.caminho === '/api/v1/conexoes/cofres/cf_proton_01/credencial');
      assert.ok(putCred, 'PUT /credencial chamado ao trocar apenas a chave');
      assert.equal(putCred.corpo.credencial, patNovo1);
      assert.equal(putCred.corpo.etag_base, 'vp1');
      assert.match(avisos.textContent, /atualizado com nova chave/);

      // 3) Editar nome + cofres visíveis + nova chave + desmarcar preferido → 1 PATCH + 1 PUT /preferido
      const patNovo2 = 'pst_11223344556677881122334455667788::QqWwEeRrTtYyUuIiOoPpAaSsDd_7777';
      const linhaAtual = raiz.querySelectorAll('tr[data-cofre]').find((x) => x.getAttribute('data-cofre') === 'cf_proton_01');
      linhaAtual.querySelector('button[data-acao="editar-cofre"]').dispatch('click');
      const dEd2 = document.body.querySelector('dialog[open]');
      dEd2.querySelector('input[aria-label="Nome do cofre"]').value = 'Proton Principal';
      dEd2.querySelector('input[data-campo="cofres-visiveis"]').value = 'Agentes, Muse';
      const seg2 = dEd2.querySelector('input[data-segredo="1"]');
      seg2.value = patNovo2;
      seg2.dispatch('input');
      dEd2.querySelector('input[data-campo="cofre-preferido"]').checked = false;
      dEd2.querySelector('button[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();
      const patch = envios.find((x) => x.metodo === 'PATCH' && x.caminho === '/api/v1/conexoes/cofres/cf_proton_01');
      assert.ok(patch, 'PATCH /conexoes/cofres/{id} enviado');
      assert.equal(patch.corpo.nome, 'Proton Principal');
      assert.deepEqual(patch.corpo.cofres_visiveis, ['Agentes', 'Muse']);
      assert.equal(patch.corpo.credencial, patNovo2);
      const putPrefOff = envios.filter((x) => x.metodo === 'PUT' && x.caminho === '/api/v1/conexoes/cofres/cf_proton_01/preferido').at(-1);
      assert.ok(putPrefOff && putPrefOff.corpo.preferido === false, 'preferido desmarcado pelo diálogo Editar');
      assert.equal(raiz.querySelector('[data-cofre-preferido="1"]'), null, 'selo Preferido removido');
      assert.ok(raiz.textContent.includes('Proton Principal'), 'nome atualizado na tabela');
      assert.deepEqual(m.divergencias, []);
    });
  });

  test('PainelChaves: pedido de chave oferece busca filtrada no Proton Pass, Modo de uso e Alvos permitidos', async () => {
    await comTela('admin', ANA, async ({ m, des, envios }) => {
      const { PainelChaves } = await import(jsUrl('lazy/n4t-conexoes.js'));
      m.cofres.push(cofreMeta({
        id: 'cf_proton_natura',
        nome: 'Proton Pass',
        provedor: 'proton_pass',
        escopo: 'time',
        estado: 'ativo',
        etag: 'vpn1',
        criado_em: 50,
      }));
      m.cofresPreferidos = { ...(m.cofresPreferidos || {}), [ANA.pessoa]: 'cf_proton_natura' };
      m.pedidosChave = [{
        id: 'pk_natura',
        nome: 'NATURA_CONSULTORIA_SENHA',
        servico: 'Natura · Consultoria de Beleza (login.natura.net)',
        pra: 'Entrar no painel da consultora sem a senha passar pelo agente.',
        onde: 'Tipo Senha, com alvo https://login.natura.net.',
        cofre_sugerido_id: 'cf_proton_natura',
        agente: 'claude',
        app_slug: null,
        estado: 'pendente',
      }];
      const fetchOrig = globalThis.fetch;
      globalThis.fetch = async (url, init = {}) => {
        const s = String(url);
        if (s.includes('/api/v1/conexoes/cofres/cf_proton_natura/itens')) {
          return new Response(JSON.stringify({
            ok: true,
            itens: [
              { cofre: 'Personal', titulo: 'github.com', tipo: 'login', urls: ['https://github.com'], campos: ['password', 'username'] },
              { cofre: 'Personal', titulo: 'login.natura.net', tipo: 'login', urls: [], campos: ['password', 'username', 'totp'] },
              { cofre: 'Personal', titulo: 'www.natura.com.br', tipo: 'login', urls: [], campos: ['password'] },
            ],
            total: 3,
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        return fetchOrig(url, init);
      };
      try {
        const obter = async (tipo, corpo) => des(tipo === 'titular_reauth' ? 'titular' : 'nivel3', corpo.acao_codigo, corpo.alvo);
        const { raiz } = await painel(PainelChaves, { obter });

        const cartao = raiz.querySelector('article[data-pedido-chave="pk_natura"]');
        assert.ok(cartao, 'cartão do pedido de chave renderizado');
        const selModo = cartao.querySelector('[data-campo="pedido-modo-chave"]');
        const inpAlvos = cartao.querySelector('[data-campo="pedido-alvos-chave"]');
        assert.equal(selModo.value, 'senha', 'modo senha auto-selecionado');
        assert.equal(inpAlvos.value, 'https://login.natura.net', 'alvo extraído do pedido');

        const btBuscar = cartao.querySelector('button[data-acao="buscar-itens-proton-pedido"]');
        assert.ok(btBuscar, 'botão Buscar itens no Proton Pass presente no cartão do pedido');
        btBuscar.dispatch('click');
        await assentar();

        const inpFiltro = cartao.querySelector('input[data-campo="proton-filtro"]');
        assert.equal(inpFiltro.value, 'login.natura.net', 'pré-filtrou pelo host do alvo');
        cartao.querySelector('button[data-acao="aplicar-item-proton"]').dispatch('click');

        const inpUsuario = cartao.querySelector('[data-campo-declarado="usuario"]');
        const segInp = cartao.querySelector('[data-campo-declarado="senha"]');
        const inpTotp = cartao.querySelector('[data-campo-declarado="totp"]');
        assert.equal(inpUsuario.value, 'pass://Personal/login.natura.net/username');
        assert.equal(segInp.value, 'pass://Personal/login.natura.net/password');
        assert.equal(inpTotp.value, 'pass://Personal/login.natura.net/totp');

        cartao.querySelector('button[data-acao="guardar-chave"]').dispatch('click');
        await assentar();

        const postGuardar = envios.find((x) => x.metodo === 'POST' && x.caminho === '/api/v1/conexoes/chaves/pedidos/pk_natura/guardar');
        assert.ok(postGuardar, 'POST /guardar enviado');
        assert.equal(postGuardar.corpo.valor, 'pass://Personal/login.natura.net/password');
        assert.deepEqual(postGuardar.corpo.campos, {
          usuario: 'pass://Personal/login.natura.net/username',
          senha: 'pass://Personal/login.natura.net/password',
          totp: 'pass://Personal/login.natura.net/totp',
        });
        assert.equal(postGuardar.corpo.tipo, 'senha');
        assert.equal(postGuardar.corpo.uso, 'intermediado');
        assert.deepEqual(postGuardar.corpo.alvos, ['https://login.natura.net']);
        assert.equal(postGuardar.corpo.cofre_id, 'cf_proton_natura');
      } finally {
        globalThis.fetch = fetchOrig;
      }
    });
  });
});

describe('Onda 3 UI: F2 (2FA pendente), F3 (Passkey login), N-F01 (R2 URL), N-F06 (foco Rede/Config), N-F11 (origem app), N-F12 (Testar cofre)', () => {
  const b64 = (t) => Buffer.from(t).toString('base64url');
  const assentar = async () => { for (let i = 0; i < 35; i++) await new Promise((r) => setTimeout(r, 1)); };

  test('F3: segundoPasso só com Passkey oculta input codigo-2p, assina com WebAuthn e valida no esquema', async () => {
    const fetchOrig = globalThis.fetch;
    const navOrig = globalThis.navigator;
    const envios = [];
    globalThis.fetch = async (url, opts = {}) => {
      const p = new URL(String(url), 'http://x').pathname;
      const corpo = opts.body ? JSON.parse(opts.body) : {};
      envios.push({ p, corpo });
      if (p === '/api/v1/sessao-web/entrar') {
        return new Response(JSON.stringify({
          ok: true,
          requer_dois_passos: true,
          desafio_id: 'pw_' + 'b'.repeat(40),
          expira_em: 0,
          metodos: ['passkey'],
          webauthn_desafio_id: 'wa_' + 'c'.repeat(40),
          opcoes_webauthn: { challenge: b64('chal-1'), rpId: 'localhost', allowCredentialIds: [b64('cred-1')], timeoutMs: 60000 },
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (p === '/api/v1/sessao-web/dois-passos/verificar') {
        return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response('{}', { status: 404, headers: { 'content-type': 'application/json' } });
    };
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: {
        credentials: {
          get: async ({ publicKey }) => {
            assert.ok(publicKey.challenge instanceof Uint8Array);
            assert.equal(publicKey.rpId, 'localhost');
            return {
              id: 'cred-1',
              rawId: Buffer.from('cred-1'),
              response: {
                clientDataJSON: Buffer.from('{"type":"webauthn.get"}'),
                authenticatorData: Buffer.from('authdata'),
                signature: Buffer.from('sig'),
              },
            };
          },
        },
      },
    });
    const des = instalarDomFalso();
    try {
      const L = await import(jsUrl('lazy/login-dois-passos.js'));
      const { h } = await import(jsUrl('dom.js'));
      const caixa = h('div');
      document.body.append(caixa);
      const pessoa = h('input'); pessoa.value = 'ana';
      const senha = h('input'); senha.value = 'senha-bem-longa';
      const form = h('form');
      const alerta = h('div');
      caixa.append(form, alerta);
      let iniciou = 0;
      await L.entrar(form, alerta, pessoa, senha, h('button'), async () => { iniciou += 1; });
      const f2 = caixa.querySelector('[data-login="dois-passos"]');
      assert.ok(f2);
      assert.equal(f2.querySelector('input[name="codigo-2p"]'), null, 'sem campo de código quando só Passkey');
      const btPk = f2.querySelector('[data-acao="entrar-passkey"]');
      assert.ok(btPk && btPk.textContent === 'Confirmar com Passkey');
      btPk.dispatch('click');
      await assentar();
      assert.equal(iniciou, 1);
      const ver = envios.find((x) => x.p === '/api/v1/sessao-web/dois-passos/verificar');
      assert.ok(ver && ver.corpo.webauthn_desafio_id === 'wa_' + 'c'.repeat(40));
      assert.equal(conferirEsquema('POST', '/api/v1/sessao-web/dois-passos/verificar', ver.corpo), null);
    } finally {
      des();
      globalThis.fetch = fetchOrig;
      if (navOrig === undefined) delete globalThis.navigator;
      else Object.defineProperty(globalThis, 'navigator', { configurable: true, value: navOrig });
    }
  });

  test('F2: entrar() com dois_fatores_pendente abre banner 2FA obrigatório + Sair sem disparar fluxo/403 em cascata', async () => {
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    globalThis.fetch = async (url) => {
      chamadas.push(String(url));
      return new Response(JSON.stringify({ ok: false }), { status: 403, headers: { 'content-type': 'application/json' } });
    };
    const des = instalarDomFalso();
    const E = await import(jsUrl('estado.js'));
    try {
      E.limparEstado();
      const { entrar } = await import(jsUrl('main.js'));
      const { h } = await import(jsUrl('dom.js'));
      const ini = h('div', { id: 'inicial' });
      const casca = h('div', { id: 'casca', hidden: true });
      const acesso = h('div', { id: 'acesso', hidden: true });
      document.body.append(ini, casca, acesso);
      entrar({ pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', dois_fatores_pendente: true });
      await assentar();
      assert.equal(acesso.hidden, false);
      assert.equal(casca.hidden, true);
      assert.ok(acesso.querySelector('[data-banner="2fa-obrigatorio"]'), 'banner 2FA obrigatório exibido');
      assert.ok(acesso.querySelector('[data-acao="ativar-2fa-obrigatorio"]'), 'botão Ativar 2FA carregado de n4t-config-a.js');
      assert.ok(acesso.querySelector('[data-acao="sair-2fa-obrigatorio"]'), 'botão Sair visível');
      assert.deepEqual(chamadas, [], 'nenhum fetch em cascata (sem 403)');
    } finally {
      E.limparEstado();
      des();
      globalThis.fetch = fetchOrig;
    }
  });

  test('N-F01: normalizarEndpointR2 valida https, rejeita credencial/query/hash e remove barra final', async () => {
    const { normalizarEndpointR2 } = await import(jsUrl('lazy/n4t-config-b.js'));
    assert.equal(normalizarEndpointR2('  https://conta.r2.cloudflarestorage.com///  '), 'https://conta.r2.cloudflarestorage.com');
    assert.equal(normalizarEndpointR2('https://conta.r2.cloudflarestorage.com/sub/'), 'https://conta.r2.cloudflarestorage.com/sub');
    for (const ruim of [
      '',
      'http://conta.r2.cloudflarestorage.com',
      'https://u:s@conta.r2.cloudflarestorage.com',
      'https://conta.r2.cloudflarestorage.com?x=1',
      'https://conta.r2.cloudflarestorage.com#frag',
    ]) {
      assert.throws(() => normalizarEndpointR2(ruim));
    }
  });

  test('N-F06: filtros da Rede mantêm foco/espaços sem aoMudar e VistaConfig preserva foco/seleção por data-campo', async () => {
    const des = instalarDomFalso();
    const E = await import(jsUrl('estado.js'));
    const { PainelRedeAdmin } = await import(jsUrl('lazy/n4t-rede.js'));
    const { VistaConfig } = await import(jsUrl('lazy/config.js'));
    const { h, limpar } = await import(jsUrl('dom.js'));
    const fetchOrig = globalThis.fetch;
    try {
      E.limparEstado();
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
      const rRede = document.createElement('section');
      document.body.append(rRede);
      let mudancas = 0;
      const pr = new PainelRedeAdmin({ aoMudar: () => { mudancas += 1; } });
      pr.aba = 'bloqueios';
      const nodesBlq = pr.bloqueios({
        bloqueios: [
          { id: 'b1', cidr: '203.0.113.10/32', camada: 'l7', origem: 'manual', motivo: 'abuso web' },
          { id: 'b2', cidr: '198.51.100.20/32', camada: 'l4', origem: 'auto', motivo: 'flood' },
        ],
        protegidos: [],
        configResp: { ok: true, config: {} },
      });
      limpar(rRede, ...nodesBlq);
      const inpBlq = rRede.querySelector('[data-campo="filtro-bloqueio"]');
      inpBlq.focus();
      inpBlq.value = ' abuso ';
      inpBlq.dispatch('input');
      assert.equal(document.activeElement, inpBlq, 'foco preservado no filtro de bloqueios');
      assert.equal(pr.filtroBloqueio, ' abuso ', 'não aplica trim no valor do input');
      assert.equal(mudancas, 0, 'não dispara aoMudar global');
      assert.equal(rRede.querySelectorAll('tr[data-bloqueio]').length, 1);

      // VistaConfig preserva foco + seleção em re-render
      globalThis.fetch = async () => new Response(JSON.stringify({ ok: true, config: {}, versoes: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
      const rCfg = document.createElement('section');
      document.body.append(rCfg);
      const vc = new VistaConfig(rCfg, {});
      vc.secao = 'rede';
      vc.paineis.set('rede', {
        render: () => h('div', h('input.campo', { 'data-campo': 'filtro-bloqueio', value: 'abc' })),
      });
      vc.render();
      const c1 = rCfg.querySelector('[data-campo="filtro-bloqueio"]');
      c1.selectionStart = 1;
      c1.selectionEnd = 2;
      c1.focus();
      let selChamada = null;
      vc.paineis.set('rede', {
        render: () => {
          const inp = h('input.campo', { 'data-campo': 'filtro-bloqueio', value: 'abc' });
          inp.setSelectionRange = (a, b) => { selChamada = [a, b]; };
          return h('div', inp);
        },
      });
      vc.render();
      const c2 = rCfg.querySelector('[data-campo="filtro-bloqueio"]');
      assert.equal(document.activeElement, c2, 'VistaConfig restaura foco por [data-campo]');
      assert.deepEqual(selChamada, [1, 2], 'VistaConfig restaura selectionStart/End');
    } finally {
      E.limparEstado();
      des();
      globalThis.fetch = fetchOrig;
    }
  });

  test('N-F11: PainelAppsInternos, apps-palco e main.js validarOrigemAppIsolado bloqueiam URL externa não permitida', async () => {
    const des = instalarDomFalso();
    const E = await import(jsUrl('estado.js'));
    const { PainelAppsInternos } = await import(jsUrl('lazy/n4t-apps.js'));
    const { montarAppNoPalco, montarCartaoApp34 } = await import(jsUrl('lazy/apps-palco.js'));
    const openOrig = globalThis.open;
    const abertas = [];
    globalThis.open = (u) => abertas.push(u);
    try {
      E.limparEstado();
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
      E.estado.origensAppsPermitidas = ['https://app-ok.exemplo.invalid'];
      E.estado.apps = [
        { slug: 'mal', nome: 'Mal', estado: 'no_ar', url_isolada: 'https://evil.exemplo.invalid/x' },
        { slug: 'bom', nome: 'Bom', estado: 'no_ar', url_isolada: 'https://app-ok.exemplo.invalid/app' },
      ];
      const p = new PainelAppsInternos({});
      const raiz = document.createElement('section');
      document.body.append(raiz);
      raiz.append(...p.render());
      raiz.querySelector('[data-app="mal"]').querySelector('[data-acao="abrir-app-janela"]').dispatch('click');
      raiz.querySelector('[data-app="bom"]').querySelector('[data-acao="abrir-app-janela"]').dispatch('click');
      assert.deepEqual(abertas, ['/apps/mal/abrir', 'https://app-ok.exemplo.invalid/app']);

      const box1 = document.createElement('div');
      montarAppNoPalco({ id: 'a1', slug: 'mal', titulo: 'Mal', modoAbertura: 'janela_externa', urlIsolada: 'https://evil.exemplo.invalid/x' }, box1, {});
      assert.equal(box1.querySelector('a').getAttribute('href'), '/apps/mal/abrir');

      const box2 = document.createElement('div');
      montarCartaoApp34(box2, { id: 'c1', slug: 'mal', nome: 'Mal', urlIsolada: 'https://evil.exemplo.invalid/x' });
      assert.equal(box2.querySelector('a').getAttribute('href'), '/apps/mal/abrir');

      const mainSrc = readFileSync(js('main.js'), 'utf8');
      assert.match(mainSrc, /modo_abertura === 'aba_isolada' && abas && validarOrigemAppIsolado\(urlIso\)/);
      assert.match(mainSrc, /const url = validarOrigemAppIsolado\(urlIso\) \|\| \(slug \? `\/apps\/\$\{enc\(slug\)\}\/abrir` : ''\);/);
    } finally {
      E.limparEstado();
      des();
      globalThis.open = openOrig;
    }
  });

  test('N-F12: botão Testar do cofre fica oculto para membro em cofre do time', async () => {
    const des = instalarDomFalso();
    const E = await import(jsUrl('estado.js'));
    const { PainelChaves } = await import(jsUrl('lazy/n4t-conexoes.js'));
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.endsWith('/chaves')) return new Response(JSON.stringify({ ok: true, chaves: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
      if (u.endsWith('/cofres')) {
        return new Response(JSON.stringify({
          ok: true,
          cofres: [
            { id: 'c-time', nome: 'Cofre do Time', provedor: 'local_hkdf', escopo: 'equipe', estado: 'ativo' },
            { id: 'c-bia', nome: 'Cofre Bia', provedor: 'local_hkdf', escopo: 'pessoal', dono_pessoa: 'bia', estado: 'ativo' },
            { id: 'c-ana', nome: 'Cofre Ana', provedor: 'local_hkdf', escopo: 'pessoal', dono_pessoa: 'ana', estado: 'ativo' },
          ],
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({ ok: true, pedidos: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    try {
      E.limparEstado();
      E.estado.eu = { pessoa: 'bia', nome: 'Bia', papel: 'usuario', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const { limpar } = await import(jsUrl('dom.js'));
      const pc = new PainelChaves({ aoMudar: () => limpar(raiz, ...pc.render()) });
      limpar(raiz, ...pc.render());
      await assentar();
      limpar(raiz, ...pc.render());
      assert.equal(raiz.querySelector('[data-cofre="c-time"]').querySelector('[data-acao="testar-cofre"]'), null, 'membro não testa cofre do time');
      assert.equal(raiz.querySelector('[data-cofre="c-ana"]').querySelector('[data-acao="testar-cofre"]'), null, 'membro não testa cofre pessoal de outra pessoa');
      assert.ok(raiz.querySelector('[data-cofre="c-bia"]').querySelector('[data-acao="testar-cofre"]'), 'membro testa próprio cofre pessoal');
      pc.zerar();
    } finally {
      E.limparEstado();
      des();
      globalThis.fetch = fetchOrig;
    }
  });

  test('Chaves: cartão mostra modo e altera uso para processo sem enviar areaAtiva', async () => {
    const des = instalarDomFalso();
    const E = await import(jsUrl('estado.js'));
    const { PainelChaves } = await import(jsUrl('lazy/n4t-conexoes.js'));
    const fetchOrig = globalThis.fetch;
    const chamadas = [];
    const desafios = [];
    globalThis.fetch = async (url, init = {}) => {
      const u = String(url);
      const m = (init && init.method) || 'GET';
      chamadas.push({ metodo: m, url: u, corpo: init && init.body ? JSON.parse(init.body) : null });
      if (m === 'GET' && u.endsWith('/chaves')) {
        return new Response(JSON.stringify({
          ok: true,
          chaves: [
            {
              id: 'chv_gh1',
              nome: 'GITHUB_TOKEN',
              escopo: 'pessoal',
              dono_ou_app_id: 'leo',
              cofre_id: 'c-leo',
              tipo_valor: 'secreto_local',
              tipo: 'api',
              uso: 'intermediado',
              alvos: [],
              sufixo_mascarado: '1234',
              servico: 'github',
              finalidade: 'CLI',
              criado_por: 'leo',
              criado_em: 100,
              rotacionado_em: 100,
              etag: 'e1',
            },
            {
              id: 'chv_proc',
              nome: 'OUTRO_TOKEN',
              escopo: 'pessoal',
              dono_ou_app_id: 'leo',
              cofre_id: 'c-leo',
              tipo_valor: 'secreto_local',
              tipo: 'env',
              uso: 'processo',
              alvos: [],
              sufixo_mascarado: '9999',
              servico: 'gh',
              finalidade: '',
              criado_por: 'leo',
              criado_em: 100,
              rotacionado_em: 100,
              etag: 'e2',
            },
          ],
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (m === 'GET' && u.endsWith('/cofres')) {
        return new Response(JSON.stringify({
          ok: true,
          cofres: [{ id: 'c-leo', nome: 'Cofre Leo', provedor: 'local_hkdf', escopo: 'pessoal', dono_pessoa: 'leo', estado: 'ativo' }],
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (m === 'PUT' && u.endsWith('/api/v1/conexoes/chaves/chv_gh1/modelo')) {
        return new Response(JSON.stringify({ ok: true, id: 'chv_gh1' }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({ ok: true, pedidos: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    try {
      E.limparEstado();
      E.estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      E.estado.areaAtiva = 'trabalho';
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const { limpar } = await import(jsUrl('dom.js'));
      const pc = new PainelChaves({
        aoMudar: () => limpar(raiz, ...pc.render()),
        obter: async (tipo, ped) => {
          desafios.push({ tipo, ped });
          return 'des-modelo-1';
        },
      });
      limpar(raiz, ...pc.render());
      await assentar();
      limpar(raiz, ...pc.render());

      const cardGh = raiz.querySelector('[data-chave="GITHUB_TOKEN"]');
      const cardProc = raiz.querySelector('[data-chave="OUTRO_TOKEN"]');
      assert.equal(cardGh.querySelector('[data-uso-chave="intermediado"]').textContent, 'Intermediado');
      assert.equal(cardProc.querySelector('[data-uso-chave="processo"]').textContent, 'Processo');

      cardGh.querySelector('[data-acao="modelo-chave"]').dispatch('click');
      const sel = document.body.querySelector('[data-campo="modo-chave"]');
      const aviso = document.body.querySelector('[data-aviso-processo="1"]');
      assert.equal(sel.value, 'intermediado');
      assert.equal(aviso.hidden, true);
      sel.value = 'processo';
      sel.dispatch('change');
      assert.equal(aviso.hidden, false);

      document.body.querySelector('[data-acao="dialogo-ok"]').dispatch('click');
      await assentar();

      assert.equal(desafios.length, 1);
      assert.equal(desafios[0].tipo, 'titular_reauth');
      assert.equal(desafios[0].ped.acao_codigo, 'conexoes.chaves.modelo');
      assert.deepEqual(desafios[0].ped.alvo, {
        chave_id: 'chv_gh1',
        tipo: 'env',
        uso: 'processo',
        alvos: [],
        area_id: null,
      });
      const put = chamadas.find((x) => x.metodo === 'PUT' && x.url.endsWith('/api/v1/conexoes/chaves/chv_gh1/modelo'));
      assert.ok(put, 'chamou PUT /modelo');
      assert.deepEqual(put.corpo, {
        tipo: 'env',
        uso: 'processo',
        alvos: [],
        area_id: null,
        desafio_id: 'des-modelo-1',
      });
      pc.zerar();
    } finally {
      E.limparEstado();
      des();
      globalThis.fetch = fetchOrig;
    }
  });

  test('GET /api/v1/aparelhos (#105066): resposta cabe no esquema e PainelAvisos renderiza aparelhos ativos', async () => {
    const m = new MundoN4();
    const r = m.responderN4({ metodo: 'GET', caminho: '/api/v1/aparelhos', busca: '', corpo: {} });
    assert.equal(r.status, 200);
    assert.equal(conferirResposta('GET', '/api/v1/aparelhos', r.status, r.json), null);
    assert.equal(r.json.ok, true);
    assert.equal(r.json.aparelhos.length, 1);

    const des = instalarDomFalso();
    const E = await import(jsUrl('estado.js'));
    const { limpar } = await import(jsUrl('dom.js'));
    const { PainelAvisos } = await import(jsUrl('lazy/n4t-config-a.js'));
    const fetchOrig = globalThis.fetch;
    const t = Math.floor(Date.now() / 1000);
    globalThis.fetch = async (url, init = {}) => {
      const s = String(url);
      const metodo = String((init && init.method) || 'GET').toUpperCase();
      if (s.endsWith('/api/v1/config/avisos') && metodo === 'GET') {
        return new Response(JSON.stringify({
          ok: true,
          navegador: false,
          resumo_email: 'nunca',
          gatilhos: { permissao: { push: true, email: false } },
          silencio: { ligado: false, inicio: '22:00', fim: '07:00', excecoes_criticas: true },
          som: { ligado: true, timbre: 'sino' },
          etag: 'av1',
        }), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      if (s.endsWith('/api/v1/aparelhos') && metodo === 'GET') {
        const payload = {
          ok: true,
          aparelhos: [
            { id: 'ap_atual_00000001', aparelho_id: 'ap_atual_00000001', nome: 'Pixel Atual', plataforma: 'android', escopo: 'operacao', criado_em: t - 3600, ultimo_uso: t - 30, ultimo_uso_em: t - 30, atual: true },
            { id: 'ap_outro_00000002', aparelho_id: 'ap_outro_00000002', nome: 'Desktop Casa', plataforma: 'desktop_linux', escopo: 'leitura', criado_em: t - 7200, ultimo_uso: t - 600, ultimo_uso_em: t - 600, atual: false },
          ],
        };
        assert.equal(conferirResposta('GET', '/api/v1/aparelhos', 200, payload), null);
        return new Response(JSON.stringify(payload), { status: 200, headers: { 'content-type': 'application/json' } });
      }
      return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    try {
      E.limparEstado();
      E.estado.eu = { pessoa: 'leo', papel: 'administrador', tipo_ator: 'pessoa' };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const desenhar = () => {
        const res = pa.render();
        limpar(raiz, ...(Array.isArray(res) ? res : [res]));
      };
      const pa = new PainelAvisos({ aoMudar: desenhar });
      desenhar();
      await assentar();
      desenhar();

      const atual = raiz.querySelector('tr[data-aparelho="ap_atual_00000001"]');
      const outro = raiz.querySelector('tr[data-aparelho="ap_outro_00000002"]');
      assert.ok(atual && outro, 'ambos os aparelhos aparecem na tabela');
      assert.match(atual.textContent, /Pixel Atual/);
      assert.match(outro.textContent, /Desktop Casa/);
      assert.ok(atual.querySelector('button[data-acao="testar-aparelho"]'));
      assert.equal(atual.querySelector('button[data-acao="desparear"]'), null, 'aparelho atual não oferece Desparear');
      assert.ok(outro.querySelector('button[data-acao="desparear"]'), 'outro aparelho oferece Desparear');
      pa.zerar();
    } finally {
      E.limparEstado();
      des();
      globalThis.fetch = fetchOrig;
    }
  });
});
