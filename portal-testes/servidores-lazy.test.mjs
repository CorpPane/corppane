// Suíte de provas S3-UI-LAZY R2 (CADERNO-TELA-SERVIDORES v1.1 + CADERNO-13 v1.1 + R2-1/R2-4 + Auditoria R1 #1..#18).
// Execução: node --test portal-testes/servidores-lazy.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { execFileSync } from 'node:child_process';

import { auditar, medirPacote, medirModulosLazy, WEB, RAIZ } from './medir.mjs';
import { instalarDomFalso, elementos } from './dom-falso.mjs';
import { estado } from '../crates/servico/web/ativos/js/estado.js';
import * as A from '../crates/servico/web/ativos/js/lazy/servidores-api.js';
import * as R from '../crates/servico/web/ativos/js/lazy/servidores-arvore.js';
import { montarPainelServidores } from '../crates/servico/web/ativos/js/lazy/servidores-painel.js';
import { abrirModalServidor } from '../crates/servico/web/ativos/js/lazy/servidores-modais.js';
import * as T from '../crates/servico/web/ativos/js/lazy/servidores-terminal.js';
import { montarNavegadorSftp } from '../crates/servico/web/ativos/js/lazy/servidores-sftp.js';

const { equal: eq, deepEqual: deq, ok, rejects } = assert;
const BASE_INICIAL_MAIN_B = 152373; // main + custo por tarefa/pedido (148.80 KiB <= 150 KiB; +50 B guarda nativo.js TM-2; +21 B rota /conexoes/servidores/parear)
const rj = (d, s = 200) => ({
  ok: s >= 200 && s < 300,
  status: s,
  headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
  async json() { return d; },
});
const esp = (ms) => new Promise((r) => setTimeout(r, ms));
const dv = () => document.createElement('div');

test('C-33 (delta inicial <= 0 B, lazy <= 60 KiB), TW-16/PS-C4, TS-17 literal e gate-p10', () => {
  // Achado #4: 0 B de acréscimo real no pacote inicial sobre main
  const inicial = medirPacote(WEB);
  ok(inicial.dentro, `Pacote inicial estourou 150 KiB: ${inicial.gzip} B`);
  ok(inicial.gzip <= BASE_INICIAL_MAIN_B, `Delta inicial positivo: ${inicial.gzip - BASE_INICIAL_MAIN_B} B`);

  const srvs = medirModulosLazy(WEB).arquivos.filter((x) => x.arquivo.includes('/servidores'));
  eq(srvs.length, 8); // + servidores-abas.js
  const somaLazy = srvs.reduce((a, x) => a + x.gzip, 0);
  ok(somaLazy <= 61440, `Soma lazy servidores > 60 KiB: ${somaLazy} B`);

  // Achados #6, #13, R2-1: zero palavras proibidas até em comentários, zero alias nativo.*, zero motivo_escalonamento
  const proibidasLiteral = new RegExp(['inner' + 'HTML', 'outer' + 'HTML', 'insertAdjacent' + 'HTML', 'element\\.style', 'transition:\\s*all'].join('|'));
  for (const x of srvs) {
    ok(x.dentro);
    const bruto = readFileSync(join(WEB, x.arquivo), 'utf8');
    ok(!proibidasLiteral.test(bruto), `Palavra proibida literal (TS-17) em ${x.arquivo}`);
    ok(!/(^|[^.\w])nativo\./.test(bruto), `Alias legado nativo.* em ${x.arquivo}`);
    ok(!/\bmotivo_escalonamento\b/.test(bruto), `Campo legado R2-1 em ${x.arquivo}`);
  }

  // Achado #6: cores ANSI claras AA >= 4,5:1 sobre --campo (#eae7e1)
  const css = readFileSync(join(WEB, 'ativos/css/lazy/servidores.css'), 'utf8');
  ok(css.includes('--ansi-10: #267a40') && css.includes('--ansi-11: #9a5c00') && css.includes('--ansi-14: #197680'));
  ok(css.includes('.ansi-bg-0') && css.includes('.ansi-bg-5') && css.includes('.ansi-bg-15'));

  deq(auditar(WEB).violacoes, []);

  const p10 = JSON.parse(execFileSync(process.execPath, [resolve(RAIZ, 'scripts/gate-p10.mjs'), '--json'], { encoding: 'utf8' }));
  eq(p10.ok, true);
  eq(p10.secoes.higiene_p10_p14.violacoes.length, 0);
  eq(p10.secoes.rust_e_csp.csp.violacoes.length, 0);
});

test('Contratos API v1.1, R2-1/R2-4, 401 -> store.zerar e helpers M-73', async () => {
  ok(A.ESTADOS_TAREFA.includes('desconhecida') && A.ESTADOS_TUNEL.includes('expirado'));
  deq([...A.TIPOS_BIND_TUNEL], ['uds', 'tcp_loopback']);
  deq([A.clampTerminal(5, 999), A.clampTerminal(900, 1)], [{ cols: 20, rows: 200 }, { cols: 500, rows: 5 }]);
  deq([A.clampTtlTunel(), A.clampTtlTunel(10), A.clampTtlTunel(9999)], [900, 60, 3600]);
  eq(A.revelarTexto('vps\u202Eprod'), 'vps[U+202E]prod');

  const lp = A.sanitizarPayloadCadastro({ nome: 'vps-prod', impressao_digital_sha256: 'x', host_key_algoritmo: 'ed25519' });
  eq('impressao_digital_sha256' in lp || 'host_key_algoritmo' in lp, false);
  deq([
    A.exigeNivel3Permissoes('desenvolvimento', { permissoes: [{ nivel_permissao: 'somente_leitura' }] }),
    A.exigeNivel3Permissoes('desenvolvimento', { pessoas: [{ nivel_permissao: 'operar' }] }),
    A.exigeNivel3Permissoes('producao', { permissoes: [{ nivel_permissao: 'operar_com_aprovacao' }] }),
  ], [false, true, true]);

  const q = [];
  let disparou401 = 0;
  const api = A.criarApiServidores({
    on401: () => { disparou401++; },
    pedirDesafioN3: async (acao) => `d-${acao}`,
    fetchImpl: async (u, i) => {
      q.push({ u, i });
      if (u.includes('forcar-401')) return rj({ ok: false, erro: { codigo: 'nao_autenticado' } }, 401);
      return rj({ ok: true, servidor: { id: 's1' } });
    },
  });

  // S2-WIRE: desafio no cabeçalho, com a ação do servidor; corpo sem desafio_nivel3_id.
  await api.criar({ nome: 'vps-prod', ambiente: 'producao', host: '198.51.100.1', impressao_digital_sha256: 'x' }, { nivel3: true });
  const c0 = JSON.parse(q[0].i.body);
  eq(q[0].i.headers[A.CABECALHO_DESAFIO_N3], 'd-servidor.cadastrar');
  eq('desafio_nivel3_id' in c0, false);
  eq('impressao_digital_sha256' in c0, false);
  ok(q[0].i.headers['Idempotency-Key']);

  await api.remover('s1', { revogar_chave_cofre: true });
  eq(q[1].i.headers[A.CABECALHO_DESAFIO_N3], 'd-servidor.remover');

  await api.sondar('s1');
  ok(q[2].u.endsWith('/sondar?forcar=1'));

  await api.enviarArquivo('s1', { caminho: '/srv/a', sobrescrever: true, arquivo: 'x', nivel3: true });
  eq(q[3].i.headers[A.CABECALHO_DESAFIO_N3], 'd-servidor.arquivos_enviar');
  ok(q[3].u.includes('sobrescrever=1'));

  await rejects(() => api.abrirTunel('s1', { host_remoto: '0.0.0.0', porta_remota: 5432 }), /inválido/);
  await api.abrirTunel('s1', { host_remoto: '127.0.0.1', porta_remota: 5432, tipo_bind: 'tcp_loopback' }, { permiteTcp: false });
  eq(JSON.parse(q[4].i.body).tipo_bind, 'uds');
  await api.abrirTunel('s1', { host_remoto: '127.0.0.1', porta_remota: 5432, tipo_bind: 'tcp_loopback' }, { permiteTcp: true });
  const c5 = JSON.parse(q[5].i.body);
  deq([c5.tipo_bind, c5.porta_local, c5.ttl_s], ['tcp_loopback', 0, 900]);

  await api.responderPermissaoRemota('p1', { quem: 'x', opcao: 'permitir', resumo: 'r' }, { nivel3: true });
  const c6 = JSON.parse(q[6].i.body);
  eq('quem' in c6, false);
  eq(q[6].i.headers[A.CABECALHO_DESAFIO_N3], 'd-servidor.s24_aprovar');

  await rejects(() => api.detalhe('forcar-401'));
  eq(disparou401, 1);
});

test('SFTP contrato canônico (#1, #10), M-73 em todos os pontos (#5), modais (#14) e árvore (#17)', async () => {
  const soltar = instalarDomFalso();
  const [prevEu, prevWin, telas, bx] = [estado.eu, globalThis.window, [], []];
  globalThis.window = {
    orquestradorNativo: {
      privacidade: { definirTelaSegura: (v) => telas.push(v) },
      arquivos: { baixarRota: (p) => bx.push(p) },
    },
    addEventListener() {},
    removeEventListener() {},
  };
  estado.eu = { tipo_ator: 'pessoa', papel: 'administrador', escopo_acesso: 'completo', pessoa: 'adm' };

  try {
    const srv = {
      id: 's1', nome: 'vps\u202Eprod', ambiente: 'producao', transporte: 'direto', host: '198.51.100.10\u202E', porta: 22,
      usuario_remoto: 'op\u200B', usuario_restrito_ro: false, estado_conexao: 'online', rtt_ms: 14, cache_hit: true,
      permissao_efetiva: 'operar', terminais_ativos: 1, tarefas_ativas: 1, tuneis_ativos: 1, sessoes_ativas: 1,
      telemetria: { so: 'Linux 6.8', uptime: '10d', cpu_pct: 42, ram_usada_gib: 3, ram_total_gib: 8, disco_usado_gib: 40, disco_total_gib: 100 },
      terminais_lista: [{ terminal_id: 't1', titulo: 'bash' }],
      sessoes_lista: [{ sessao: 'c1', funcionario_id: 'op', slug: 'op', titulo: 'Op', estado: 'rodando' }],
    };
    const srvAlt = { ...srv, id: 's2', nome: 'bd\u202Ecritico', estado_conexao: 'chave_alterada', impressao_digital_divergente_sha256: 'SHA256:n' };
    const srvPend = { ...srv, id: 's3', nome: 'build\u202Epend', estado_conexao: 'aguardando_host_key' };
    const no = { no: 'estacao-trabalho', nome: 'estacao-trabalho', estado_conexao: 'conectado', rtt_ms: 8, dono: 'adm', tem_ajudante_rede: true };

    let uploadProgressoIndet = false;
    let resolverUpload;
    const api = A.criarApiServidores({
      pedirDesafioN3: async () => 'n3-ok',
      fetchImpl: async (u) => {
        if (u.includes('/painel')) {
          return rj({
            ok: true,
            capacidades: { servidor_no_ponte: false, tunel_tcp_loopback: false },
            nos: [no],
            servidores_ssh: [srv, srvAlt, srvPend],
            totais: { total: 4, online: 2, degradados: 0, offline: 0, chave_alterada: 1, terminais_ativos: 1, sessoes_ativas: 1 },
          });
        }
        // Achado #1: resposta EXATA do contrato CADERNO-13 v1.1 (itens[], tamanho, tipo: "diretorio"|"arquivo"|"link")
        if (u.includes('/arquivos/listar')) {
          return rj({
            ok: true,
            itens: [
              { nome: 'z.log', tipo: 'arquivo', permissoes: '-rw-r--r--', tamanho: 120 },
              { nome: 'app', tipo: 'diretorio', permissoes: 'drwxr-xr-x', tamanho: 0 },
              { nome: 'lk', tipo: 'link', permissoes: 'lrwxrwxrwx', tamanho: 8, destino_link: '/srv/app' },
            ],
          });
        }
        if (u.includes('/arquivos/ler')) return rj({ ok: true, conteudo: 'ok\u202Ebidi' });
        if (u.includes('/arquivos/enviar')) {
          return new Promise((res) => { resolverUpload = () => res(rj({ ok: true })); });
        }
        if (u.includes('/tuneis')) {
          return rj({
            ok: true,
            tuneis: [{ tunel_id: 'tn1', estado: 'expirado', tipo_bind: 'uds', caminho_soquete_local: '/tmp/s\u202E.sock', host_remoto: '127.0.0.1\u200B', porta_remota: 5432, ttl_s: 900 }],
          });
        }
        if (u.includes('/responder')) return rj({ ok: false, erro: { codigo: 'servidor.conteudo_alterado_apos_pedido', mensagem: 'alt' } }, 409);
        return rj({ ok: true });
      },
    });

    const store = A.criarStoreServidores(api);
    await store.carregarPainel();
    eq(R.atualizarIndicadorServidores({}, store).classeLed, 'estado-erro');

    // Achado #5 (paleta) + #17 (árvore ARIA com treeitem aninhado e navegação por setas)
    const paleta = R.itensPaletaServidores(store);
    ok(paleta.some((x) => x.rotulo.includes('[U+202E]')));

    const elArv = dv();
    document.body.append(elArv);
    const arv = R.montarArvoreServidores(elArv, { store, api });
    const tree = elArv.querySelector('[role="tree"]');
    const rootItems = tree.querySelectorAll('[role="treeitem"]');
    eq(rootItems[0].tagName, 'LI');
    tree.dispatch('keydown', { key: 'ArrowRight', target: rootItems[0] });
    ok(elArv.querySelector('[role="group"]'));
    arv.destruir();
    elArv.remove();

    // Achado #5 (painel: faixa chave_alterada, botão Verificar, usuario@host, túneis) + Rede exclusivo no Nó
    const elP = dv();
    const painel = montarPainelServidores(elP, { store, api, aoAbrirModal() {} });
    ok(elP.querySelector('.srv-alerta-critico').querySelector('.u-oculto'));
    ok(elP.querySelector('.faixa.vez').querySelector('.u-oculto'));
    eq([...elementos(elP)].filter((x) => x.tagName === 'BUTTON' && x.textContent === 'Rede').length, 1);
    painel.abrirSubpainel(srv, 'tuneis');
    await esp(15);
    ok(elP.querySelector('.srv-subpainel').querySelectorAll('.u-oculto').length >= 2);
    painel.destruir();

    // Achado #5 (S-24: usuario_remoto@host com M-73) + R2-1 motivos + 409 TOCTOU
    const s24 = A.criarCartaoOperacaoRemota({
      ...srv, pedido: 'p1', servidor_id: 's1', servidor_nome: 'vps-prod', usuario_remoto: 'root\u202E',
      operacao: 'sftp_enviar', nivel_acao: 3, motivos: ['contaminado_a4'], conteudo_cru: 'echo \u202E1', resumo: 'r', sessao: 'c1', turno: 1,
    }, { api });
    ok(s24.querySelector('.srv-s24-dest').querySelector('.u-oculto'));
    s24.querySelector('[data-acao="permitir"]').dispatch('click');
    await esp(15);
    ok(s24.classList.contains('resolvida'));

    // Achados #5 (bastion option M-73) e #14 (limpar chave privada ao trocar origem_chave + máscara)
    const dCon = abrirModalServidor('conectar', null, { api, store });
    const selTransp = [...elementos(dCon)].filter((x) => x.tagName === 'SELECT').find((s) => [...elementos(s)].some((o) => o.value === 'no_ponte'));
    eq([...elementos(selTransp)].find((x) => x.value === 'no_ponte').disabled, true);
    selTransp.value = 'proxy_jump';
    selTransp.dispatch('change');
    const opts = [...elementos(dCon)].filter((x) => x.tagName === 'OPTION');
    ok(opts.some((o) => o.textContent.includes('[U+202E]')));
    const selOrig = [...elementos(dCon)].filter((x) => x.tagName === 'SELECT').find((s) => [...elementos(s)].some((o) => o.value === 'importada_cofre'));
    selOrig.value = 'importada_cofre';
    selOrig.dispatch('change');
    eq(telas.at(-1), true);
    const taPriv = dCon.querySelector('textarea');
    ok(taPriv.classList.contains('srv-segredo-oculto'));
    taPriv.value = 'CHAVE-SECRETA';
    selOrig.value = 'gerada_cofre';
    selOrig.dispatch('change');
    eq(taPriv.value, '');
    eq(telas.at(-1), false);
    dCon.close();

    // Achado #1 (SFTP formato canônico itens/tamanho/diretorio) + #10 (progresso indeterminado honesto)
    const elS = dv();
    const sftp = montarNavegadorSftp(elS, { servidor: srv, api, store });
    await sftp.carregar('/srv');
    const trs = elS.querySelector('tbody').querySelectorAll('tr');
    eq(trs.length, 3);
    ok(trs[0].textContent.includes('app')); // diretorio primeiro
    ok(trs[2].textContent.includes('120 B')); // it.tamanho lido corretamente
    await sftp.ler({ nome: 'z.log', caminho: '/srv/z.log' });
    ok(elS.querySelector('.srv-sftp-leitor').querySelector('.u-oculto'));
    sftp.baixar('/srv/z.log', 'z.log');
    eq(bx.length, 1);

    const promEnv = sftp.enviar({ name: 'novo.txt' });
    await esp(10);
    const prog = elS.querySelector('progress');
    uploadProgressoIndet = prog && !prog.hasAttribute('value');
    eq(uploadProgressoIndet, true);
    resolverUpload();
    await promEnv;
    sftp.destruir();
  } finally {
    estado.eu = prevEu;
    if (prevWin === undefined) delete globalThis.window;
    else globalThis.window = prevWin;
    soltar();
  }
});

test('Terminal SSH: acumulador (#2), paste M-73 (#3/#12), SGR (#7), UTF-8 stream (#8), null exit (#9) e SSE 401 (#11)', async () => {
  const soltar = instalarDomFalso();
  const [prevEu, prevWin] = [estado.eu, globalThis.window];
  globalThis.window = { addEventListener() {}, removeEventListener() {} };
  estado.eu = { tipo_ator: 'pessoa', papel: 'administrador', escopo_acesso: 'completo', pessoa: 'adm' };

  try {
    // Achado #7: SGR 38;5;31 não vira ansi-fg-1, 40/45/101 viram ansi-bg-*, ESC[>c e ESC= não vazam
    const sgr = T.segmentarAnsi('\x1b[38;5;31mA\x1b[40mB\x1b[45mC\x1b[101mD\x1b[>c\x1b=E\x1b[0m').segmentos;
    eq(sgr.map((x) => x.texto).join(''), 'ABCDE');
    ok(!sgr[0].classes.includes('ansi-fg-1'));
    ok(sgr[1].classes.includes('ansi-bg-0'));
    ok(sgr[2].classes.includes('ansi-bg-5'));
    ok(sgr[3].classes.includes('ansi-bg-9'));

    const srv = { id: 's1', nome: 'vps-prod', ambiente: 'desenvolvimento', host: '198.51.100.10', porta: 22, usuario_remoto: 'op\u202E', estado_conexao: 'online' };
    const entradas = [];
    const titulos = [];
    const api = A.criarApiServidores({
      fetchImpl: async (u, i) => {
        if (u.endsWith('/terminais') && i.method === 'POST') return rj({ ok: true, terminal_id: 'tm1', servidor_id: 's1', cols: 80, rows: 24 }, 201);
        if (u.includes('/entrada')) return (entradas.push(JSON.parse(i.body)), rj({ ok: true }, 204));
        return rj({ ok: true });
      },
    });
    const store = A.criarStoreServidores(api);

    const elT = dv();
    const evs = {};
    let instEs = null;
    class EsFalso {
      constructor() { this.readyState = 1; this.fechado = false; instEs = this; }
      addEventListener(e, f) { evs[e] = f; }
      close() { this.fechado = true; this.readyState = 2; }
    }
    const term = T.montarTerminalSsh(elT, {
      servidor: srv, api, store, EventSourceImpl: EsFalso,
      aoAtualizarTitulo: (t) => titulos.push(t),
    });
    await term.abrir();

    // Achado #5: usuario@host no cabeçalho e título OSC com M-73
    ok(elT.querySelector('.srv-term-cab').querySelector('.u-oculto'));
    evs.titulo({ data: JSON.stringify({ titulo: 'bash\u202Eok' }) });
    eq(titulos[0], 'bash[U+202E]ok');

    // Achado #2: acumulação de linha aberta -> "$ ", "l", "s", "\r\n", "a.txt\r\n", "$ " gera EXATAMENTE 3 linhas!
    const emitir = (buf) => evs.saida({ data: JSON.stringify({ seq: 1, dados_b64: Buffer.from(buf).toString('base64') }) });
    for (const pedaco of ['$ ', 'l', 's', '\r\n', 'a.txt\r\n', '$ ']) emitir(pedaco);
    deq(term.obterLinhas(), ['$ ls', 'a.txt', '$ ']);

    // \r, \b, ESC[K e ESC[2J
    emitir('ab\bc');
    eq(term.obterLinhas()[2], '$ ac');
    emitir('\rOK\x1b[K');
    eq(term.obterLinhas()[2], 'OK');
    emitir('\x1b[2J\x1b[H');
    eq(term.obterLinhas().length, 0);

    // Achado #8: UTF-8 partido ('é' = 0xC3 0xA9 em dois eventos) sem U+FFFD
    emitir(Uint8Array.from([0xc3]));
    emitir(Uint8Array.from([0xa9]));
    eq(term.obterLinhas()[0], 'é');
    ok(!term.obterLinhas()[0].includes('\uFFFD'));

    // Achado #3 & #12: paste e insertFromPaste com bidi abrem diálogo com <pre> M-73 (não enviam direto); Ctrl+Shift+V não manda \x16
    const ime = elT.querySelector('.srv-term-ime');
    ime.dispatch('keydown', { key: 'V', ctrlKey: true, shiftKey: true, altKey: false });
    await esp(25);
    eq(entradas.length, 0);

    ime.dispatch('paste', { clipboardData: { getData: () => 'rm\u202E -rf' } });
    await esp(10);
    eq(entradas.length, 0);
    const dlgPaste = document.body.querySelector('dialog');
    ok(dlgPaste && dlgPaste.querySelector('pre').querySelector('.u-oculto'));
    dlgPaste.close();

    ime.value = 'echo\u202E1';
    ime.dispatch('input', { inputType: 'insertFromPaste' });
    await esp(10);
    eq(entradas.length, 0);
    document.body.querySelector('dialog').close();

    // Sticky Ctrl+c -> \x03
    const bCtrl = elT.querySelector('[data-tecla-ctrl="1"]');
    bCtrl.dispatch('click');
    ime.dispatch('keydown', { key: 'c' });
    await esp(25);
    eq(entradas[0].dados, '\x03');

    // Achado #11: EventSource error com readyState === 2 (401/revogada) encerra e limpa tela
    instEs.readyState = 2;
    evs.error();
    eq(term.obterEstado().situacao, 'bloqueado');
    eq(term.obterEstado().linhas, 0);

    // Achado #9: encerrado com codigo_saida: null nunca mostra "código null"
    const elT2 = dv();
    const term2 = T.montarTerminalSsh(elT2, { servidor: srv, api, store, EventSourceImpl: EsFalso });
    await term2.abrir();
    evs.encerrado({ data: JSON.stringify({ codigo_saida: null, motivo: 'sinal_term' }) });
    ok(elT2.textContent.includes('Encerrado · sinal_term') && !elT2.textContent.includes('código null'));

    term.destruir();
    term2.destruir();
  } finally {
    estado.eu = prevEu;
    if (prevWin === undefined) delete globalThis.window;
    else globalThis.window = prevWin;
    soltar();
  }
});

test('telemetria canônica do backend (RAM, Disco /, Carga/vCPU, SO, uptime) e selo root discreto', async () => {
  const soltar = instalarDomFalso();
  const prevEu = estado.eu;
  estado.eu = { tipo_ator: 'pessoa', papel: 'administrador', escopo_acesso: 'completo', pessoa: 'adm' };
  try {
    const api = A.criarApiServidores({
      fetchImpl: async () => rj({
        ok: true,
        capacidades: { servidor_no_ponte: false, tunel_tcp_loopback: false },
        nos: [],
        servidores_ssh: [
          {
            id: 'srv_a1', slug: 'farm-a1', nome: 'Farm A1', ambiente: 'producao', transporte: 'direto',
            host: '147.15.69.225', porta: 22, usuario_remoto: 'ubuntu', usuario_restrito_ro: false,
            descricao: 'Oracle SP Always Free', tags: ['oracle', 'sp'],
            estado_conexao: 'online', rtt_ms: 90, permissao_efetiva: 'operar',
            terminais_ativos: 0, tarefas_ativas: 0, tuneis_ativos: 0, sessoes_ativas: 0,
            telemetria: {
              so_kernel: 'Linux 7.0.0-1015-oracle',
              uptime_s: 439315,
              loadavg: [0.09, 0.05, 0.07],
              cpu_pct: null,
              cpus: 2,
              ram_usada_mib: 389,
              ram_total_mib: 951,
              disco_raiz_usado_gib: 4.9,
              disco_raiz_total_gib: 192.9,
              disco_raiz_pct: 2.6,
            },
          },
          {
            id: 'srv_pg', slug: 'bot-pg-sp', nome: 'Bot PG SP', ambiente: 'banco', transporte: 'direto',
            host: '216.128.171.204', porta: 22, usuario_remoto: 'root', usuario_restrito_ro: false,
            estado_conexao: 'online', rtt_ms: 40, permissao_efetiva: 'operar',
            terminais_ativos: 0, tarefas_ativas: 0, tuneis_ativos: 0, sessoes_ativas: 0,
            telemetria: {
              so_kernel: 'Linux 7.0.0-43-generic',
              uptime_s: 86400,
              loadavg: [0.39, 0.23, 0.19],
              cpu_pct: null,
              cpus: 2,
              ram_usada_mib: 3583,
              ram_total_mib: 7418,
              disco_raiz_usado_gib: 23.9,
              disco_raiz_total_gib: 46.3,
              disco_raiz_pct: 51.7,
            },
          },
        ],
        totais: { total: 2, online: 2, degradados: 0, offline: 0, chave_alterada: 0, terminais_ativos: 0, sessoes_ativas: 0 },
      }),
    });
    const store = A.criarStoreServidores(api);
    const el = dv();
    montarPainelServidores(el, { api, store });
    await store.carregarPainel();
    const txtPainel = el.textContent;
    ok(txtPainel.includes('389 / 951 MiB (41%)'), `RAM MiB ausente: ${txtPainel}`);
    ok(txtPainel.includes('3.5 / 7.2 GiB (48%)'), `RAM GiB ausente: ${txtPainel}`);
    ok(txtPainel.includes('4.9 / 192.9 GiB (3%)'), `Disco farm-a1 ausente: ${txtPainel}`);
    ok(txtPainel.includes('0.09 / 2 vCPU'), `Carga ausente: ${txtPainel}`);
    ok(txtPainel.includes('Linux 7.0.0-1015-oracle'), `SO ausente: ${txtPainel}`);
    ok(txtPainel.includes('up 5d 2h'), `Uptime ausente: ${txtPainel}`);
    ok(txtPainel.includes('Oracle SP Always Free'), 'Descrição ausente');
    ok(!txtPainel.includes('Recomendação de isolamento:'), 'Banner antigo não deveria mais aparecer');
    ok(!txtPainel.includes('CPU0%'), 'Não deve mostrar CPU 0% falso quando cpu_pct é null');
    eq(el.querySelectorAll('.srv-selo-root').length, 1, 'Apenas o servidor root deve mostrar selo root');
  } finally {
    estado.eu = prevEu;
    soltar();
  }
});

test('Sondar Nó do Núcleo chama GET /api/v1/nos/:no/estado (nunca POST /sondar sem agente) e atualiza telemetria (#105748)', async () => {
  const soltar = instalarDomFalso();
  const [prevEu, prevNos, prevFetch] = [estado.eu, estado.nos, globalThis.fetch];
  estado.eu = { tipo_ator: 'pessoa', papel: 'administrador', escopo_acesso: 'completo', pessoa: 'adm' };
  const avisos = document.createElement('div');
  avisos.setAttribute('id', 'avisos');
  document.body.append(avisos);
  const chamadasGlobal = [];
  const chamadasSrv = [];
  const agoraIso = new Date().toISOString();
  globalThis.fetch = async (u, init = {}) => {
    const url = String(u);
    const metodo = (init.method || 'GET').toUpperCase();
    chamadasGlobal.push({ metodo, url, body: init.body });
    if (metodo === 'GET' && url === '/api/v1/nos/no-0G0bCwSIUt2PVpQk/estado') {
      return rj({
        ok: true,
        resultado: {
          motor: '1.5.2',
          sessoes_abertas: 2,
          carga: {
            lido_em: agoraIso,
            cpus: 8,
            carga_1m: 1.25,
            cpu_pct: 34.4,
            mem_total_bytes: 16 * 1073741824,
            mem_disponivel_bytes: 10 * 1073741824,
            disco_total_bytes: 100 * 1073741824,
            disco_livre_bytes: 60 * 1073741824,
            disco_pct: 40,
          },
        },
      });
    }
    if (url.endsWith('/sondar')) {
      return rj({ ok: false, erro: { codigo: 'pedido.invalido', mensagem: 'Falta agente.' } }, 400);
    }
    return rj({ ok: false, erro: { codigo: 'nao_encontrado', mensagem: url } }, 404);
  };
  try {
    const noAtivo = {
      no: 'no-0G0bCwSIUt2PVpQk',
      nome: 'VPS Principal',
      dono: 'adm',
      estado_conexao: 'conectado',
      ultimo_sinal_em: null,
      ultimo_estado: null,
      telemetria: null,
      pode_operar: true,
    };
    const noPct = {
      no: 'no-pct-only',
      nome: 'Nó Percentual',
      dono: 'adm',
      estado_conexao: 'conectado',
      ultimo_sinal_em: agoraIso,
      ultimo_estado: {
        motor: '1.5.0',
        carga: { lido_em: agoraIso, cpu_pct: 22, ram_pct: 55, disco_pct: 71 },
      },
      telemetria: null,
      pode_operar: true,
    };
    const noOff = {
      no: 'no-offline',
      nome: 'PC Desligado',
      dono: 'adm',
      estado_conexao: 'desconectado',
      ultimo_estado: null,
      telemetria: null,
      pode_operar: true,
    };
    const srvSsh = {
      id: 'srv_ssh1', nome: 'SSH Prod', ambiente: 'homologacao', transporte: 'direto',
      host: '198.51.100.55', porta: 22, usuario_remoto: 'op', estado_conexao: 'online',
      permissao_efetiva: 'operar', telemetria: null,
    };
    estado.nos = [{ no: 'no-0G0bCwSIUt2PVpQk', ultimo_estado: null }];

    const apiSrv = A.criarApiServidores({
      fetchImpl: async (u, init = {}) => {
        chamadasSrv.push({ metodo: (init.method || 'GET').toUpperCase(), url: String(u) });
        if (String(u).includes('/painel')) {
          return rj({
            ok: true,
            capacidades: { servidor_no_ponte: false, tunel_tcp_loopback: false },
            nos: [noAtivo, noPct, noOff],
            servidores_ssh: [srvSsh],
            totais: { total: 4, online: 3, degradados: 0, offline: 1, chave_alterada: 0, terminais_ativos: 0, sessoes_ativas: 0 },
          });
        }
        if (String(u).includes('/servidores/srv_ssh1/sondar')) {
          return rj({
            ok: true,
            estado_conexao: 'online',
            rtt_ms: 19,
            verificado_em: agoraIso,
            telemetria: { cpu_pct: 15, cpus: 2, ram_usada_mib: 512, ram_total_mib: 2048 },
          });
        }
        return rj({ ok: true });
      },
    });
    const store = A.criarStoreServidores(apiSrv);
    const el = dv();
    const painel = montarPainelServidores(el, { api: apiSrv, store });
    await store.carregarPainel();

    // 1. Nó percentual já exibe telemetria inicial sem precisar clicar em Sondar
    const cardPct = el.querySelector('[data-servidor-id="no-pct-only"]');
    ok(cardPct.textContent.includes('22%'), `CPU do nó percentual ausente: ${cardPct.textContent}`);
    ok(cardPct.textContent.includes('55%'), `RAM % do nó ausente: ${cardPct.textContent}`);
    ok(cardPct.textContent.includes('71%'), `Disco % do nó ausente: ${cardPct.textContent}`);
    ok(cardPct.textContent.includes('1.5.0'), 'Versão do motor vinda de ultimo_estado.motor');

    // 2. Nó desconectado desabilita Sondar e não diz "clique em Sondar"
    const cardOff = el.querySelector('[data-servidor-id="no-offline"]');
    const btOff = [...cardOff.querySelectorAll('button')].find((b) => b.textContent.includes('Sondar'));
    eq(btOff.disabled, true, 'Sondar deve ficar desabilitado para nó desconectado');
    ok(cardOff.textContent.includes('Nó desconectado.'), cardOff.textContent);
    ok(!cardOff.textContent.includes('clique em Sondar'), cardOff.textContent);

    // 3. Clicar em Sondar no Nó conectado usa GET /api/v1/nos/:no/estado (nunca POST /sondar)
    const cardAtivo = el.querySelector('[data-servidor-id="no-0G0bCwSIUt2PVpQk"]');
    const btNo = [...cardAtivo.querySelectorAll('button')].find((b) => b.textContent.includes('Sondar'));
    eq(!!btNo.disabled, false);
    btNo.dispatch('click');
    await esp(20);

    eq(chamadasGlobal.filter((c) => c.url.includes('/sondar')).length, 0, 'Nunca deve chamar POST /api/v1/nos/:no/sondar sem agente');
    eq(chamadasGlobal.filter((c) => c.metodo === 'GET' && c.url === '/api/v1/nos/no-0G0bCwSIUt2PVpQk/estado').length, 1, 'Deve chamar GET /api/v1/nos/:no/estado');
    const cardAtivoDepois = el.querySelector('[data-servidor-id="no-0G0bCwSIUt2PVpQk"]');
    ok(cardAtivoDepois.textContent.includes('34%'), `CPU atualizada ausente: ${cardAtivoDepois.textContent}`);
    ok(cardAtivoDepois.textContent.includes('6.0 / 16.0 GiB (38%)'), `RAM atualizada ausente: ${cardAtivoDepois.textContent}`);
    ok(cardAtivoDepois.textContent.includes('40.0 / 100.0 GiB (40%)'), `Disco atualizado ausente: ${cardAtivoDepois.textContent}`);
    ok(cardAtivoDepois.textContent.includes('8 vCPU'), 'vCPUs atualizadas');
    ok(cardAtivoDepois.textContent.includes('1.5.2'), 'versão do motor atualizada');
    ok(cardAtivoDepois.textContent.includes('sondado agora'), cardAtivoDepois.textContent);
    eq(estado.nos[0].ultimo_estado.motor, '1.5.2', 'estado.nos sincronizado');
    const avisoOk = avisos.querySelectorAll('div').at(-1);
    ok(avisoOk.textContent.includes('Sondagem concluída.'), avisoOk.textContent);
    eq(avisoOk.classList.contains('erro'), false);

    // 4. Regressão: Sondar em servidor SSH segue chamando POST /api/v1/servidores/:id/sondar?forcar=1
    const cardSsh = el.querySelector('[data-servidor-id="srv_ssh1"]');
    const btSsh = [...cardSsh.querySelectorAll('button')].find((b) => b.textContent.includes('Sondar'));
    btSsh.dispatch('click');
    await esp(20);
    ok(chamadasSrv.some((c) => c.metodo === 'POST' && c.url.includes('/servidores/srv_ssh1/sondar?forcar=1')));
    ok(el.querySelector('[data-servidor-id="srv_ssh1"]').textContent.includes('15%'));

    // 5. Falha em GET /nos/:no/estado mostra aviso de erro e libera o botão
    globalThis.fetch = async () => rj({ ok: false, erro: { codigo: 'no_desconectado', mensagem: 'O nó não respondeu.' } }, 503);
    const btNoErro = [...el.querySelector('[data-servidor-id="no-0G0bCwSIUt2PVpQk"]').querySelectorAll('button')].find((b) => b.textContent.includes('Sondar'));
    btNoErro.dispatch('click');
    await esp(20);
    const avisoErro = avisos.querySelectorAll('div').at(-1);
    eq(avisoErro.classList.contains('erro'), true, 'Erro de sondagem do nó deve exibir toast de erro');
    const btNoDepois = [...el.querySelector('[data-servidor-id="no-0G0bCwSIUt2PVpQk"]').querySelectorAll('button')].find((b) => b.textContent.includes('Sondar'));
    eq(!!btNoDepois.disabled, false, 'Botão Sondar volta a ficar habilitado após erro');

    painel.destruir();
  } finally {
    estado.eu = prevEu;
    estado.nos = prevNos;
    globalThis.fetch = prevFetch;
    soltar();
  }
});
