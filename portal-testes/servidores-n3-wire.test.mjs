// Telas de Servidores SSH contra a S2-WIRE: cada uma das 12 rotas com Nível 3 pede o
// desafio com a ação e o alvo exatos do servidor, manda Idempotency-Key estável e repete uma
// vez quando o desafio vence. O simulado confere ação + alvo + chave como servidores_rotas.rs.
// Execução: node --test portal-testes/servidores-n3-wire.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';

import * as A from '../crates/servico/web/ativos/js/lazy/servidores-api.js';
import { criarSimuladoServidoresN3, corpoSha256, ROTAS_N3 } from './servidor-simulado/servidores-n3.mjs';

const { equal: eq, deepEqual: deq, ok, rejects } = assert;
const SERVIDORES = {
  sp: { ambiente: 'producao', estado_conexao: 'online' },
  sa: { ambiente: 'banco', estado_conexao: 'chave_alterada' },
  sd: { ambiente: 'desenvolvimento', estado_conexao: 'online' },
};

function montar(opcoes = {}) {
  const sim = criarSimuladoServidoresN3({ servidores: SERVIDORES, ...opcoes });
  const pedidos = [];
  const api = A.criarApiServidores({
    fetchImpl: sim.fetch,
    pedirDesafioN3: async (acao, alvo) => { pedidos.push({ acao, alvo }); return sim.pedirDesafio(acao, alvo); },
  });
  return { sim, api, pedidos };
}

/** As 12 intenções, cada uma no caso que exige Nível 3 no servidor. */
const INTENCOES = {
  criar: (api) => api.criar({ nome: 'vps', ambiente: 'producao', transporte: 'direto', host: '198.51.100.7', porta: 22, usuario_remoto: 'op', origem_chave: 'gerada_cofre' }, { nivel3: true }),
  testar_chave: (api) => api.testarChave({ transporte: 'direto', host: '10.0.0.5', porta: 22, permitir_destino_privado: true, permitir_loopback: false }, { nivel3: true }),
  importar_config: (api) => api.importarConfigLocal({ caminho_rel: 'config.d/equipe' }),
  editar: (api) => api.atualizar('sp', { host: '198.51.100.8', etag: 'e1' }, { nivel3: true }),
  remover: (api) => api.remover('sp', { revogar_chave_cofre: true }),
  confirmar_chave: (api) => api.confirmarChave('sa', { impressao_digital_sha256: 'SHA256:novo', algoritmo: 'ssh-ed25519' }, { nivel3: true }),
  permissoes: (api) => api.salvarPermissoes('sp', { permissoes: [{ funcionario_id: 'f1', nivel_permissao: 'operar' }], pessoas: [], etag: 'p1' }, { nivel3: true }),
  terminal: (api) => api.abrirTerminal('sp', { cols: 100, rows: 30, pasta_inicial: '/srv', nivel3: true }),
  arquivos_enviar: (api) => api.enviarArquivo('sp', { caminho: '/srv/app/a.txt', sobrescrever: true, arquivo: 'conteudo', nivel3: true }),
  tarefa_parar: (api) => api.pararTarefa('sp', 'tf-9', { nivel3: true }),
  tunel_abrir: (api) => api.abrirTunel('sp', { host_remoto: '127.0.0.1', porta_remota: 5432 }, { nivel3: true }),
  s24_aprovar: (api) => api.responderPermissaoRemota('ped-1', { sessao: 'c1', turno: 't1', resumo: 'r', opcao: 'permitir', visto_ate_evento_id: 'g1:0', origem_entrada: 'app' }, { nivel3: true }),
};

test('as 12 rotas: desafio com ação e alvo do servidor, no cabeçalho, com Idempotency-Key', async () => {
  deq(Object.keys(INTENCOES).sort(), [...ROTAS_N3].sort());
  const { sim, api, pedidos } = montar();
  for (const [nome, fazer] of Object.entries(INTENCOES)) {
    const r = await fazer(api);
    eq(r.dados.rota, nome, `rota ${nome} não foi atendida`);
  }
  eq(sim.atendidas.length, 12);
  eq(pedidos.length, 12);
  // Nenhum dos códigos antigos inventados no cliente sobrou.
  for (const p of pedidos) ok(/^servidor\.[a-z0-9_]+$/.test(p.acao), p.acao);
  // Toda chamada às rotas levou X-Nucleo-Acao: 1, chave e o desafio só no cabeçalho, nunca no corpo.
  for (const c of sim.chamadas) {
    eq(c.cab['x-nucleo-acao'], '1', `${c.metodo} ${c.caminho} sem X-Nucleo-Acao: 1`);
    ok(c.cab['idempotency-key'], `${c.metodo} ${c.caminho} sem Idempotency-Key`);
    ok(c.cab['x-nucleo-desafio-n3'], `${c.metodo} ${c.caminho} sem desafio`);
    ok(!c.corpo.includes('desafio_nivel3_id'), `${c.caminho} mandou o desafio no corpo`);
  }
  // Alvo com corpo_sha256 igual ao que o servidor recalcula.
  const ed = pedidos.find((p) => p.acao === 'servidor.editar');
  eq(ed.alvo.corpo_sha256, corpoSha256({ host: '198.51.100.8', etag: 'e1' }));
  deq(pedidos.find((p) => p.acao === 'servidor.tunel_abrir').alvo, { alvo: 'sp', operacao: 'servidor.tunel_abrir', destino: '127.0.0.1:5432' });
  deq(pedidos.find((p) => p.acao === 'servidor.arquivos_enviar').alvo, { alvo: 'sp', operacao: 'servidor.arquivos_enviar', caminho: '/srv/app/a.txt' });
  deq(pedidos.find((p) => p.acao === 'servidor.importar_config').alvo, { alvo: 'config.d/equipe', operacao: 'servidor.importar_config' });
});

test('o simulado pega ação ou alvo divergente e falta de Idempotency-Key', async () => {
  const sim = criarSimuladoServidoresN3({ servidores: SERVIDORES });
  // Cliente com o código antigo: o servidor recusa.
  const velho = A.criarApiServidores({ fetchImpl: sim.fetch, pedirDesafioN3: () => sim.pedirDesafio('remover_servidor_ssh', { servidor_id: 'sp' }) });
  await rejects(() => velho.remover('sp'), (e) => e.codigo === 'auth.desafio_acao_divergente');
  // Ação certa, alvo de outro corpo: recusa também.
  const outroCorpo = A.criarApiServidores({ fetchImpl: sim.fetch, pedirDesafioN3: (a, alvo) => sim.pedirDesafio(a, { ...alvo, corpo_sha256: '0'.repeat(64) }) });
  await rejects(() => outroCorpo.atualizar('sp', { host: 'x' }, { nivel3: true }), (e) => e.codigo === 'auth.desafio_acao_divergente');
  // Sem X-Nucleo-Acao: 403 (acesso.cabecalho_acao_obrigatorio).
  const rSemAcao = await sim.fetch('/api/v1/servidores/testar-chave', { method: 'POST', headers: {}, body: '{"host":"h"}' });
  eq(rSemAcao.status, 403);
  eq((await rSemAcao.json()).erro.codigo, 'acesso.cabecalho_acao_obrigatorio');
  // Sem Idempotency-Key: 400.
  const r = await sim.fetch('/api/v1/servidores/testar-chave', { method: 'POST', headers: { 'X-Nucleo-Acao': '1' }, body: '{"host":"h"}' });
  eq(r.status, 400);
  eq((await r.json()).erro.codigo, 'idempotencia.chave_obrigatoria');
});

test('desafio vencido: pede outro uma vez, com a mesma Idempotency-Key e o mesmo corpo', async () => {
  const { sim, api, pedidos } = montar();
  sim.expirarProximos(1);
  await api.remover('sp', { revogar_chave_cofre: false });
  eq(pedidos.length, 2);
  const rem = sim.chamadas.filter((c) => c.metodo === 'DELETE');
  eq(rem.length, 2);
  eq(rem[0].cab['idempotency-key'], rem[1].cab['idempotency-key']);
  eq(rem[0].corpo, rem[1].corpo);
  ok(rem[0].cab['x-nucleo-desafio-n3'] !== rem[1].cab['x-nucleo-desafio-n3']);

  // Venceu de novo: não entra em laço, devolve o erro depois de uma repetição.
  const b = montar();
  b.sim.expirarProximos(5);
  await rejects(() => b.api.pararTarefa('sp', 'tf-1', { nivel3: true }), (e) => e.codigo === 'auth.desafio_expirado');
  eq(b.pedidos.length, 2);
});

test('o servidor exige Nível 3 que a tela não previu: pede o desafio e repete uma vez', async () => {
  const { sim, api, pedidos } = montar();
  const r = await api.atualizar('sp', { usuario_restrito_ro: 'leitor' }, { nivel3: false });
  eq(r.dados.rota, 'editar');
  eq(pedidos.length, 1);
  eq(pedidos[0].acao, 'servidor.editar');
  const pt = sim.chamadas.filter((c) => c.metodo === 'PATCH');
  eq(pt.length, 2);
  eq(pt[0].cab['idempotency-key'], pt[1].cab['idempotency-key']);
});

test('Idempotency-Key estável por intenção: repetir devolve a mesma resposta, outro corpo troca a chave', async () => {
  const { sim, api } = montar();
  const chave = A.chaveDaIntencao();
  const corpo = { transporte: 'direto', host: '203.0.113.4', porta: 22 };
  const k1 = await chave(corpo);
  eq(await chave({ ...corpo }), k1);
  await api.testarChave(corpo, { chave: k1 });
  await api.testarChave(corpo, { chave: await chave(corpo) });
  eq(sim.atendidas.filter((x) => x.rota === 'testar_chave').length, 1, 'repetição criou efeito duplicado');
  // Mesma chave com outro corpo: 409, por isso a chave muda quando o corpo muda.
  await rejects(() => api.testarChave({ ...corpo, porta: 2222 }, { chave: k1 }), (e) => e.status === 409);
  const k2 = await chave({ ...corpo, porta: 2222 });
  ok(k2 !== k1);
  // renovar(): leitura volta fresca depois de um 2xx (Testar e Inspecionar).
  chave.renovar();
  ok((await chave({ ...corpo, porta: 2222 })) !== k2);
  await api.testarChave({ ...corpo, porta: 2222 }, { chave: k2 });
  // importar-config-local e testar-chave sem chave explícita também levam uma.
  await api.importarConfigLocal({});
  ok(sim.chamadas.at(-1).cab['idempotency-key']);
});

test('pedido real do desafio: POST /api/v1/auth/nivel3/desafios com {acao_codigo, alvo}', async () => {
  const sim = criarSimuladoServidoresN3({ servidores: SERVIDORES });
  const prevWin = globalThis.window;
  const confirmados = [];
  globalThis.window = { orquestradorNativo: { capacidades: { biometria_nivel3: true }, auth: { confirmarNivel3: async (x) => { confirmados.push(x); return { ok: true }; } } } }; // R5-1: a casca só confirma com a capacidade
  try {
    const api = A.criarApiServidores({ fetchImpl: sim.fetch });
    await api.abrirTunel('sp', { host_remoto: 'db.interno', porta_remota: 5432 }, { nivel3: true });
    const pd = sim.chamadas.find((c) => c.caminho === '/api/v1/auth/nivel3/desafios');
    eq(pd.cab['x-nucleo-acao'], '1');
    deq(JSON.parse(pd.corpo), { acao_codigo: 'servidor.tunel_abrir', alvo: { alvo: 'sp', operacao: 'servidor.tunel_abrir', destino: 'db.interno:5432' } });
    eq(confirmados.length, 1);
    const tn = sim.chamadas.find((c) => c.caminho === '/api/v1/servidores/sp/tuneis');
    eq(tn.cab['x-nucleo-desafio-n3'], confirmados[0].desafio_id);
  } finally {
    globalThis.window = prevWin;
  }
});

test('null explícito em bastion_id/no_ponte_id/hostname_access/cf_access_token_cofre_id exige Nível 3, como no Rust', async () => {
  for (const k of ['bastion_id', 'no_ponte_id', 'hostname_access', 'cf_access_token_cofre_id']) {
    ok(A.exigeNivel3Edicao({ [k]: null }), `${k}: null`);
    const { sim, api, pedidos } = montar();
    await api.atualizar('sp', { [k]: null }, { nivel3: A.exigeNivel3Edicao({ [k]: null }) });
    eq(pedidos.length, 1, `${k}: pediu o desafio antes`);
    eq(sim.chamadas.filter((c) => c.metodo === 'PATCH').length, 1, `${k}: sem 403 no caminho`);
  }
  ok(!A.exigeNivel3Edicao({ nome: 'x', etag: 'e' }));
});

test('a marca da intenção não guarda o corpo (chave privada e passphrase)', async () => {
  const chave = A.chaveDaIntencao();
  const k = await chave({ host: 'h', chave_privada: 'SEGREDO-PRIVADO', passphrase: 'SEGREDO-FRASE' });
  ok(k);
  // A função só fecha sobre o sha256; nada do texto fica acessível nela.
  ok(!JSON.stringify(Object.entries(chave)).includes('SEGREDO'));
  ok(!String(chave).includes('SEGREDO'));
});

test('json canônico do cliente bate com o do servidor (chaves ordenadas, aninhado)', async () => {
  const corpo = { z: 1, a: { y: [3, { b: 2, a: 1 }], x: 'ç' }, desafio_nivel3_id: 'fora' };
  eq(await A.corpoSha256N3(corpo), corpoSha256(corpo));
});

test('fechar túnel (#3821): aviso conforme o resultado e a lista recarrega em todos os casos', async () => {
  const { instalarDomFalso } = await import('./dom-falso.mjs');
  const { estado } = await import('../crates/servico/web/ativos/js/estado.js');
  const { montarPainelServidores } = await import('../crates/servico/web/ativos/js/lazy/servidores-painel.js');
  const esp = (ms) => new Promise((r) => setTimeout(r, ms));
  const esperado = {
    fechado: { erro: false, texto: /Túnel encerrado/ },
    expirou: { erro: false, texto: /expirado/ },
    ja_encerrado: { erro: false, texto: /já estava encerrado/ },
    falhou: { erro: true, texto: /Não deu pra confirmar o encerramento/ },
    sem_confirmacao: { erro: true, texto: /Não deu pra confirmar o encerramento/ },
  };
  deq(Object.keys(esperado).sort(), [...A.RESULTADOS_FECHAR_TUNEL].sort());
  const soltar = instalarDomFalso();
  const prevEu = estado.eu;
  estado.eu = { tipo_ator: 'pessoa', papel: 'administrador', escopo_acesso: 'completo', pessoa: 'adm' };
  const avisos = document.createElement('div');
  avisos.setAttribute('id', 'avisos');
  document.body.append(avisos);
  try {
    for (const [resultado, quer] of Object.entries(esperado)) {
      const sim = criarSimuladoServidoresN3({ servidores: SERVIDORES, resultadoFecharTunel: resultado });
      let listas = 0;
      const srv = { id: 'sd', nome: 'dev', ambiente: 'desenvolvimento', host: '198.51.100.9', porta: 22, usuario_remoto: 'op', estado_conexao: 'online', permissao_efetiva: 'operar', tuneis_ativos: 1 };
      const json = (d) => ({ ok: true, status: 200, headers: { get: () => 'application/json' }, json: async () => d });
      const api = A.criarApiServidores({
        fetchImpl: async (u, i = {}) => {
          if (u.includes('/painel')) return json({ ok: true, capacidades: {}, nos: [], servidores_ssh: [srv], totais: { total: 1, online: 1 } });
          if ((i.method || 'GET') === 'GET' && /\/tuneis$/.test(u)) {
            listas++;
            return {
              ok: true, status: 200,
              headers: { get: () => 'application/json' },
              json: async () => ({ ok: true, tuneis: [{ tunel_id: 'tn1', estado: 'ativo', tipo_bind: 'uds', host_remoto: '127.0.0.1', porta_remota: 5432 }] }),
            };
          }
          return sim.fetch(u, i);
        },
      });
      const store = A.criarStoreServidores(api);
      await store.carregarPainel();
      const el = document.createElement('div');
      document.body.append(el);
      const painel = montarPainelServidores(el, { store, api, aoAbrirModal() {} });
      painel.abrirSubpainel(srv, 'tuneis');
      await esp(10);
      const antes = listas;
      const bt = [...el.querySelectorAll('button')].find((b) => b.textContent.includes('Encerrar túnel'));
      ok(bt, `${resultado}: botão Encerrar túnel`);
      bt.dispatch('click');
      await esp(5);
      document.querySelector('[data-confirmar]').dispatch('click');
      await esp(20);
      const aviso = avisos.querySelectorAll('div').at(-1);
      ok(quer.texto.test(aviso.textContent), `${resultado}: "${aviso.textContent}"`);
      eq(aviso.classList.contains('erro'), quer.erro, `${resultado}: aviso de erro`);
      eq(listas, antes + 1, `${resultado}: subpainel recarregado`);
      const del = sim.chamadas.find((c) => c.metodo === 'DELETE');
      ok(del && del.cab['idempotency-key'], `${resultado}: DELETE com Idempotency-Key`);
      painel.destruir();
      el.remove();
    }
  } finally {
    estado.eu = prevEu;
    soltar();
  }
});

test('sem crypto.subtle (http:// na rede local): a chave da intenção segue estável e as ações sem N3 funcionam', async () => {
  const original = Object.getOwnPropertyDescriptor(globalThis, 'crypto');
  const real = globalThis.crypto;
  Object.defineProperty(globalThis, 'crypto', { configurable: true, value: { getRandomValues: (b) => real.getRandomValues(b) } });
  try {
    eq(globalThis.crypto.subtle, undefined);
    const m1 = await A.marcaIntencao([{ host: 'h', chave_privada: 'SEGREDO-X' }]);
    ok(/^fnv:[0-9a-f]{16}$/.test(m1), m1);
    ok(!m1.includes('SEGREDO'));
    eq(await A.marcaIntencao([{ chave_privada: 'SEGREDO-X', host: 'h' }]), m1, 'canônico: ordem das chaves não muda a marca');
    ok((await A.marcaIntencao([{ host: 'h2' }])) !== m1);

    const chave = A.chaveDaIntencao();
    const corpo = { transporte: 'direto', host: '203.0.113.9', porta: 22 };
    const k1 = await chave(corpo);
    eq(await chave({ ...corpo }), k1);
    ok((await chave({ ...corpo, porta: 2200 })) !== k1);

    const { sim, api } = montar();
    await api.testarChave(corpo, { chave: await chave(corpo) });
    await api.abrirTunel('sd', { host_remoto: '127.0.0.1', porta_remota: 5432 });
    await api.abrirTerminal('sd', { cols: 80, rows: 24 });
    deq(sim.atendidas.map((x) => x.rota), ['testar_chave', 'tunel_abrir', 'terminal']);
  } finally {
    if (original) Object.defineProperty(globalThis, 'crypto', original);
  }
});

test('UI modalConectar e modalEditar: cf_access_token_cofre_id opcional em cloudflared_access', async () => {
  const { instalarDomFalso } = await import('./dom-falso.mjs');
  const { estado } = await import('../crates/servico/web/ativos/js/estado.js');
  const { abrirModalServidor } = await import('../crates/servico/web/ativos/js/lazy/servidores-modais.js');
  const esp = (ms = 15) => new Promise((r) => setTimeout(r, ms));
  const soltar = instalarDomFalso();
  const prevEu = estado.eu;
  estado.eu = { tipo_ator: 'pessoa', papel: 'administrador', escopo_acesso: 'completo', pessoa: 'adm' };
  const avisos = document.createElement('div');
  avisos.setAttribute('id', 'avisos');
  document.body.append(avisos);
  try {
    const chamadas = [];
    const apiFake = {
      async listarChavesCofre() {
        return {
          dados: {
            chaves: [
              { id: 'chv_cf_1', nome: 'CF_ACCESS_TUNEL', tipo_valor: 'secreto_local', sufixo: '…cf' },
              { id: 'chv_ext_1', nome: 'EXT_IGNORADA', tipo_valor: 'referencia_externa', sufixo: '' },
            ],
          },
        };
      },
      async testarChave(corpo, opts) {
        chamadas.push({ rota: 'testarChave', corpo, opts });
        return { dados: { algoritmo: 'ssh-ed25519', tipo_chave: 'ed25519', impressao_digital_sha256: 'SHA256:1234567890123456789012345678901234567890123', rtt_ms: 12 } };
      },
      async criar(corpo, opts) {
        chamadas.push({ rota: 'criar', corpo, opts });
        return { dados: { servidor: { id: 'srv_novo_1' } } };
      },
      async atualizar(id, patch, opts) {
        chamadas.push({ rota: 'atualizar', id, patch, opts });
        return { dados: { ok: true } };
      },
    };
    const storeFake = { estado: { capacidades: {}, servidores_ssh: [], nos: [] }, async carregarPainel() {} };

    // 1) modalConectar: ao trocar para cloudflared_access, carrega chaves secreto_local e envia cf_access_token_cofre_id
    const dlg1 = abrirModalServidor('conectar', null, { api: apiFake, store: storeFake });
    const selects1 = [...document.querySelectorAll('select')];
    const selTransp = selects1.find((s) => [...s.querySelectorAll('option')].some((o) => o.value === 'cloudflared_access'));
    ok(selTransp, 'select de transporte');
    selTransp.value = 'cloudflared_access';
    selTransp.dispatch('change');
    await esp();
    const selCf = [...document.querySelectorAll('select')].find((s) => [...s.querySelectorAll('option')].some((o) => o.value === 'chv_cf_1'));
    ok(selCf, 'select de Service Token carregou chv_cf_1');
    ok(![...selCf.querySelectorAll('option')].some((o) => o.value === 'chv_ext_1'), 'referencia_externa filtrada');
    const inHostAccess = [...document.querySelectorAll('input')].find(
      (i) => i.getAttribute('placeholder') === 'ssh.exemplo.com',
    );
    ok(inHostAccess, 'input hostname_access');
    inHostAccess.value = 'ssh.exemplo.com';
    selCf.value = 'chv_cf_1';
    const inputs = [...document.querySelectorAll('input')];
    inputs.find((i) => i.getAttribute('placeholder') === 'vps-prod').value = 'tunel-teste';
    inputs.find((i) => (i.getAttribute('placeholder') || '').includes('198.51.100.10')).value = 'ssh.exemplo.com';
    inputs.find((i) => i.getAttribute('placeholder') === 'operador').value = 'ops';
    const btTestar = [...document.querySelectorAll('button')].find((b) => b.textContent.includes('Testar e obter chave'));
    btTestar.dispatch('click');
    await esp();
    const tCall = chamadas.find((c) => c.rota === 'testarChave');
    ok(tCall, 'testarChave chamado');
    eq(tCall.corpo.cf_access_token_cofre_id, 'chv_cf_1');
    eq(tCall.opts.nivel3, true, 'testarChave com cf_access_token_cofre_id exige Nível 3');
    const btSalvar = [...document.querySelectorAll('button')].find((b) => b.textContent.includes('Salvar pendente'));
    btSalvar.dispatch('click');
    await esp();
    const cCall = chamadas.find((c) => c.rota === 'criar');
    ok(cCall, 'criar chamado');
    eq(cCall.corpo.cf_access_token_cofre_id, 'chv_cf_1');
    eq(cCall.opts.nivel3, true, 'criar com cf_access_token_cofre_id exige Nível 3 mesmo em desenvolvimento');
    dlg1.close();

    // 2) modalEditar em cloudflared_access: limpar Service Token envia null e marca Nível 3
    const srvCf = {
      id: 'srv_cf_ed', nome: 'Tunel', ambiente: 'desenvolvimento', transporte: 'cloudflared_access',
      host: 'ssh.exemplo.com', porta: 22, usuario_remoto: 'ops', pasta_padrao: '/',
      hostname_access: 'ssh.exemplo.com', cf_access_token_cofre_id: 'chv_cf_1', etag: 'et1',
    };
    const dlg2 = abrirModalServidor('editar', srvCf, { api: apiFake, store: storeFake });
    await esp();
    const selCfEd = [...document.querySelectorAll('select')].find((s) => [...s.querySelectorAll('option')].some((o) => o.value === 'chv_cf_1'));
    ok(selCfEd, 'select de Service Token no modalEditar');
    selCfEd.value = '';
    const btSalvarEd = [...document.querySelectorAll('button')].find((b) => b.textContent.includes('Salvar alterações'));
    btSalvarEd.dispatch('click');
    await esp();
    const uCall = chamadas.find((c) => c.rota === 'atualizar');
    ok(uCall, 'atualizar chamado');
    eq(uCall.patch.cf_access_token_cofre_id, null);
    eq(uCall.opts.nivel3, true);
    dlg2.close();
  } finally {
    estado.eu = prevEu;
    soltar();
  }
});

test('cf_access_token_cofre_id em cadastro (dev) e testar-chave exige Nível 3 no simulado', async () => {
  ok(A.exigeNivel3Cadastro({ ambiente: 'desenvolvimento', origem_chave: 'gerada_cofre', cf_access_token_cofre_id: 'chv_cf_1' }));
  ok(!A.exigeNivel3Cadastro({ ambiente: 'desenvolvimento', origem_chave: 'gerada_cofre' }));

  const { sim, api, pedidos } = montar();
  const corpoCriar = {
    nome: 'tunel-dev', ambiente: 'desenvolvimento', transporte: 'cloudflared_access',
    host: 'ssh.exemplo.com', hostname_access: 'ssh.exemplo.com', cf_access_token_cofre_id: 'chv_cf_1',
    porta: 22, usuario_remoto: 'op', origem_chave: 'gerada_cofre',
  };
  const corpoTestar = {
    transporte: 'cloudflared_access', host: 'ssh.exemplo.com',
    hostname_access: 'ssh.exemplo.com', cf_access_token_cofre_id: 'chv_cf_1', porta: 22,
  };

  // Sem desafio no fetch direto: simulado recusa com 403 auth.nivel3_obrigatorio
  for (const [rota, corpo] of [['/api/v1/servidores', corpoCriar], ['/api/v1/servidores/testar-chave', corpoTestar]]) {
    const r = await sim.fetch(rota, {
      method: 'POST',
      headers: { 'X-Nucleo-Acao': '1', 'Idempotency-Key': `sem-n3-${rota}` },
      body: JSON.stringify(corpo),
    });
    eq(r.status, 403, `${rota} sem N3`);
    eq((await r.json()).erro.codigo, 'auth.nivel3_obrigatorio');
  }

  // Com nivel3: true: pede desafio de primeira e conclui sem 403
  await api.testarChave(corpoTestar, { nivel3: true });
  await api.criar(corpoCriar, { nivel3: A.exigeNivel3Cadastro(corpoCriar) });
  deq(pedidos.map((p) => p.acao), ['servidor.testar_chave', 'servidor.cadastrar']);
  deq(sim.atendidas.map((x) => x.rota), ['testar_chave', 'criar']);
});
