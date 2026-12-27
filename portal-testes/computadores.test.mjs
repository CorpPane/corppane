// Testes unitários da sub-vista Conexões › Computadores:
// - 0 bytes na Faixa 1, módulo lazy <= 60 KiB, 0 violações TW-16/PS-C4;
// - rota /conexoes/computadores e sub-aba Computadores em Conexões;
// - listagem de PCs Desktop (online/offline, SO, versão, hardware/Docker/Chrome/ponte);
// - acesso vencido: selo próprio e botão Reconectar (POST /api/orq/desktop/nos/{id}/reconectar);
// - estado vazio informativo quando não há PC conectado;
// - tarefas recentes e botão Cancelar (POST /api/orq/desktop/tarefas/{id}/cancelar);
// - guia de conexão PC Desktop + extensão do Chrome (baixar .zip, parear CHR-XXXX-XXXX e atalho Navegadores).
// Execução: node --test portal-testes/computadores.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

import { medirPacote, medirModulosLazy, auditar, arquivosIniciais, semComentariosJs, WEB } from './medir.mjs';
import { instalarDomFalso } from './dom-falso.mjs';
import { estado, emitir, limparEstado } from '../crates/servico/web/ativos/js/estado.js';
import { SUBVISTAS_CONEXOES, rotaSubvistaConexoes, VistaConexoes } from '../crates/servico/web/ativos/js/lazy/conexoes.js';
import {
  ONLINE_JANELA_MS,
  RELER_APOS_RECONECTAR_MS,
  lerCapacidades,
  noEstaOnline,
  acessoDoNo,
  PainelComputadores,
  montarPainelComputadores,
} from '../crates/servico/web/ativos/js/lazy/n4t-computadores.js';

const JS = join(WEB, 'ativos', 'js');
const { equal: eq, deepEqual: deq, ok } = assert;
const clicar = (el) => el.dispatch('click');
const esp = (ms = 20) => new Promise((r) => setTimeout(r, ms));

function criarRespostaJson(dados, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: new Headers({ 'content-type': 'application/json' }),
    json: async () => dados,
    text: async () => JSON.stringify(dados),
  };
}

function instalarFetchSimulado(handler) {
  const orig = globalThis.fetch;
  globalThis.fetch = async (url, opts = {}) => handler(String(url), opts);
  return () => { globalThis.fetch = orig; };
}

test('Orçamento C-33: Faixa 1 <= 150 KiB sem import de n4t-computadores, lazy <= 60 KiB e 0 violações CSP/TW-16', () => {
  const p = medirPacote(WEB);
  ok(p.dentro, `Faixa 1 estourou 150 KiB: ${p.gzipKiB.toFixed(2)} KiB`);
  for (const f of arquivosIniciais(WEB).filter((x) => /\.m?js$/.test(x))) {
    ok(!/n4t-computadores/.test(semComentariosJs(readFileSync(f, 'utf8'))), `${relative(WEB, f)} não pode importar lazy/n4t-computadores`);
  }
  const lazy = medirModulosLazy(WEB);
  ok(lazy.dentro, 'algum módulo lazy estourou 60 KiB');
  const modJs = lazy.arquivos.find((a) => a.arquivo === 'ativos/js/lazy/n4t-computadores.js');
  const modCss = lazy.arquivos.find((a) => a.arquivo === 'ativos/css/lazy/n4t-computadores.css');
  ok(modJs && modJs.dentro, 'n4t-computadores.js existe e cabe no teto');
  ok(modCss && modCss.dentro, 'n4t-computadores.css existe e cabe no teto');
  const aud = auditar(WEB);
  eq(aud.violacoes.length, 0, `violações TW-16/PS-C4: ${JSON.stringify(aud.violacoes)}`);
});

test('Rota /conexoes/computadores e sub-aba Computadores em Conexões', () => {
  ok(SUBVISTAS_CONEXOES.some(([id, rot]) => id === 'computadores' && rot === 'Computadores'), 'sub-aba Computadores presente');
  eq(rotaSubvistaConexoes('computadores'), '/conexoes/computadores');
  const mainSrc = readFileSync(join(JS, 'main.js'), 'utf8');
  const m = /const n3b = (\/[^;]+\/)\.exec\(p\);/.exec(mainSrc);
  ok(m, 'roteador n3b encontrado em main.js');
  const reN3b = new RegExp(m[1].slice(1, -1));
  const hit = reN3b.exec('/conexoes/computadores');
  ok(hit && hit[1] === 'conexoes' && hit[2] === 'computadores', '/conexoes/computadores entra no roteador sem alterar main.js');
});

test('Helpers: lerCapacidades e noEstaOnline seguem regra de 45s', () => {
  deq(lerCapacidades(''), {});
  deq(lerCapacidades('inválido{'), {});
  const caps = lerCapacidades(JSON.stringify({ docker: true, cpusLogicos: 16 }));
  eq(caps.docker, true);
  eq(caps.cpusLogicos, 16);

  const agora = 1_765_830_000_000;
  eq(noEstaOnline({ estado: 'ativo', ultimo_visto_em: agora - 10_000 }, agora), true);
  eq(noEstaOnline({ estado: 'ativo', ultimo_visto_em: agora - ONLINE_JANELA_MS }, agora), true);
  eq(noEstaOnline({ estado: 'ativo', ultimo_visto_em: agora - ONLINE_JANELA_MS - 1 }, agora), false);
  eq(noEstaOnline({ estado: 'revogado', ultimo_visto_em: agora - 1_000 }, agora), false);
});

test('PainelComputadores: lista PCs online/offline, cancela tarefa e exibe guia + fluxo de extensão', async () => {
  const soltarDom = instalarDomFalso();
  const chamadas = [];
  const agora = 1_765_830_000_000;
  const banco = {
    agora,
    resumo_desktop: {
      online: 1,
      total: 2,
      pausados: 0,
      em_fila: 1,
      nos: [
        {
          id: 11,
          slug: 'pc-win-leo',
          nome: 'Notebook Windows do Leo',
          so: 'windows',
          arquitetura: 'x86_64',
          versao: '0.3.41',
          estado: 'ativo',
          total_execucoes: 7,
          total_erros: 1,
          ultimo_visto_em: agora - 5_000,
          capacidades: JSON.stringify({
            cpusLogicos: 16,
            cpuUsoPct: 18.4,
            ramTotalMb: 32768,
            ramLivreMb: 16384,
            discoLivreGb: 142.5,
            docker: true,
            dockerContainers: 2,
            chrome: true,
            chromeAbas: 4,
            ponte: { ativa: true, maxPesadas: 1, maxLeves: 4, rodandoPesadas: 0, rodandoLeves: 1 },
            modelos: ['local-coder'],
            clis: ['git', 'node'],
          }),
        },
        {
          id: 12,
          slug: 'linux-casa',
          nome: 'Desktop Linux',
          so: 'linux',
          arquitetura: 'aarch64',
          versao: '0.3.40',
          estado: 'ativo',
          total_execucoes: 2,
          total_erros: 0,
          ultimo_visto_em: agora - 180_000,
          capacidades: '{}',
        },
      ],
      tarefas_recentes: [
        {
          id: 91,
          no_id: 11,
          funcionario_slug: 'front-ui',
          titulo: 'Empacotar build local',
          estado: 'rodando',
          progresso: 'Compilando...',
          criado_em: agora - 30_000,
          fim_em: null,
        },
        {
          id: 90,
          no_id: 11,
          funcionario_slug: 'dev-infra',
          titulo: 'Inspecionar logs',
          estado: 'concluida',
          progresso: 'Ok',
          criado_em: agora - 120_000,
          fim_em: agora - 100_000,
        },
      ],
    },
  };

  let navegadoresChamado = false;
  const copiados = [];
  const origNavDesc = Object.getOwnPropertyDescriptor(globalThis, 'navigator');
  const origSetTimeout = globalThis.setTimeout;
  globalThis.setTimeout = (fn, ms, ...args) => {
    const id = origSetTimeout(fn, ms, ...args);
    if (Number(ms) >= 1000 && id && typeof id.unref === 'function') id.unref();
    return id;
  };
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: { clipboard: { writeText: async (t) => copiados.push(t) } },
  });
  const soltarFetch = instalarFetchSimulado(async (url, opts) => {
    chamadas.push({ metodo: (opts.method || 'GET').toUpperCase(), url });
    if (url.endsWith('/api/orq/desktop/aba')) {
      return criarRespostaJson(banco);
    }
    if (url.endsWith('/api/orq/desktop/tarefas/91/cancelar') && opts.method === 'POST') {
      banco.resumo_desktop.tarefas_recentes[0].estado = 'cancelada';
      banco.resumo_desktop.tarefas_recentes[0].fim_em = agora;
      banco.resumo_desktop.em_fila = 0;
      return criarRespostaJson(banco.resumo_desktop.tarefas_recentes[0]);
    }
    if (url.endsWith('/api/v1/conexoes/navegadores/extensao/pareamentos') && opts.method === 'POST') {
      return criarRespostaJson({
        codigo: 'CPC-AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        convite: 'corppane-chrome:1.eyJ2IjoxfQ.sig',
        link_conexao: 'https://portal.exemplo/#corppane-chrome:1.eyJ2IjoxfQ.sig',
        chave_servidor: 'BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc',
        expira_em: agora + 600_000,
      }, 201);
    }
    if (url.endsWith('/api/v1/conexoes/navegadores/extensao/pacote.zip')) {
      return {
        ok: true,
        status: 200,
        headers: new Headers({ 'content-disposition': 'attachment; filename="corppane-chrome.zip"' }),
        blob: async () => new Blob(['zip'], { type: 'application/zip' }),
      };
    }
    return criarRespostaJson({}, 404);
  });

  try {
    const avisos = document.createElement('div');
    avisos.id = 'avisos';
    document.body.append(avisos);
    const raiz = document.createElement('div');
    document.body.append(raiz);
    const inst = montarPainelComputadores(raiz, {
      aoIrNavegadores: () => { navegadoresChamado = true; },
    });
    await esp(40);

    const texto = raiz.textContent;
    ok(texto.includes('Notebook Windows do Leo'), 'exibe nome do PC Windows');
    ok(texto.includes('@pc-win-leo'), 'exibe slug do PC');
    ok(texto.includes('windows (x86_64)'), 'exibe SO e arquitetura');
    ok(texto.includes('0.3.41'), 'exibe versão Desktop');
    ok(texto.includes('16 vCPUs'), 'exibe vCPUs do hardware');
    ok(texto.includes('Docker (2 contêineres)'), 'exibe Docker');
    ok(texto.includes('Chrome (4 abas)'), 'exibe Chrome');
    ok(texto.includes('Ponte ativa'), 'exibe estado da ponte');
    ok(raiz.querySelector('[data-estado-no="ativo"]'), 'PC online marcado como ativo/online');
    ok(raiz.querySelector('[data-estado-no="desconectado"]'), 'PC offline marcado como desconectado');

    // Cancelar apenas na tarefa em andamento (#91), exigindo confirmação antes do POST
    const btsCancelar = raiz.querySelectorAll('[data-acao="cancelar-tarefa-desktop"]');
    eq(btsCancelar.length, 1, 'apenas tarefa pendente/rodando tem botão Cancelar');
    eq(btsCancelar[0].getAttribute('data-tarefa-id'), '91');
    clicar(btsCancelar[0]);
    await esp(20);

    const dlgAborta = document.querySelector('dialog');
    ok(dlgAborta && dlgAborta.querySelector('[data-confirmar]'), 'abre diálogo de confirmação antes de cancelar');
    eq(chamadas.filter((c) => c.url.endsWith('/cancelar')).length, 0, 'nenhum POST cancelar antes de confirmar');
    const btDesistir = dlgAborta.querySelectorAll('button').find((b) => b.textContent === 'Cancelar');
    ok(btDesistir, 'botão Cancelar no diálogo presente');
    clicar(btDesistir);
    await esp(20);
    eq(chamadas.filter((c) => c.url.endsWith('/cancelar')).length, 0, 'abortar no diálogo não dispara POST cancelar');
    eq(raiz.querySelectorAll('[data-acao="cancelar-tarefa-desktop"]').length, 1, 'botão Cancelar continua após desistir');

    clicar(raiz.querySelectorAll('[data-acao="cancelar-tarefa-desktop"]')[0]);
    await esp(20);
    const dlgConfirma = document.querySelector('dialog');
    ok(dlgConfirma, 'diálogo de confirmação reaberto');
    clicar(dlgConfirma.querySelector('[data-confirmar]'));
    await esp(50);

    ok(chamadas.some((c) => c.metodo === 'POST' && c.url.endsWith('/api/orq/desktop/tarefas/91/cancelar')), 'chamou POST cancelar tarefa após confirmar');
    eq(raiz.querySelectorAll('[data-acao="cancelar-tarefa-desktop"]').length, 0, 'botão Cancelar some após cancelar');

    // Guia de conexão + extensão do Chrome
    ok(raiz.querySelector('[data-guia="pc-desktop"]'), 'cartão de guia do PC Desktop presente');
    ok(raiz.querySelector('[data-guia="extensao-chrome"]'), 'cartão dedicado da extensão do Chrome presente');

    const btNavegadores = raiz.querySelector('[data-acao="comp-ir-navegadores"]');
    ok(btNavegadores, 'atalho para Navegadores presente');
    clicar(btNavegadores);
    eq(navegadoresChamado, true, 'atalho Navegadores aciona navegação');

    const btParear = raiz.querySelector('[data-acao="comp-parear-extensao"]');
    ok(btParear, 'botão Gerar link de conexão presente');
    clicar(btParear);
    await esp(40);
    ok(chamadas.some((c) => c.metodo === 'POST' && c.url.endsWith('/api/v1/conexoes/navegadores/extensao/pareamentos')), 'chamou POST pareamentos');
    ok(document.body.textContent.includes('https://portal.exemplo/#corppane-chrome:1.eyJ2IjoxfQ.sig'), 'diálogo exibe link de conexão criptográfico');
    const btCopiar = document.querySelector('[data-acao="copiar-codigo"]');
    ok(btCopiar, 'botão Copiar link presente no diálogo');
    clicar(btCopiar);
    await esp(20);
    deq(copiados, ['https://portal.exemplo/#corppane-chrome:1.eyJ2IjoxfQ.sig'], 'link copiado para clipboard');
    ok(avisos.textContent.includes('Copiado.'), 'feedback visual de cópia exibido em #avisos');
    const fbCopia = document.querySelector('[data-copia-feedback]');
    ok(fbCopia && !fbCopia.hidden && fbCopia.textContent.includes('Copiado.'), 'feedback visual de cópia visível dentro do diálogo');
    const btCopiarChave = document.querySelector('[data-acao="copiar-chave-convite"]');
    ok(btCopiarChave, 'botão Copiar só a chave presente no diálogo');
    clicar(btCopiarChave);
    await esp(20);
    deq(copiados, ['https://portal.exemplo/#corppane-chrome:1.eyJ2IjoxfQ.sig', 'corppane-chrome:1.eyJ2IjoxfQ.sig'], 'chave convite copiada');

    const btBaixar = raiz.querySelector('[data-acao="comp-baixar-extensao"]');
    ok(btBaixar, 'botão Baixar extensão (.zip) presente');
    clicar(btBaixar);
    await esp(30);
    ok(chamadas.some((c) => c.metodo === 'GET' && c.url.endsWith('/api/v1/conexoes/navegadores/extensao/pacote.zip')), 'chamou GET pacote.zip');

    inst.destruir();
  } finally {
    soltarFetch();
    globalThis.setTimeout = origSetTimeout;
    if (origNavDesc) Object.defineProperty(globalThis, 'navigator', origNavDesc);
    else delete globalThis.navigator;
    soltarDom();
  }
});

test('acessoDoNo: sem prazo não inventa prazo; vencido só depois do prazo e nunca em PC revogado', () => {
  const agora = 1_765_830_000_000;
  for (const semPrazo of [undefined, null, 0, '', 'x']) {
    eq(acessoDoNo({ estado: 'ativo', acesso_expira_em: semPrazo }, agora), null, `prazo ${String(semPrazo)}`);
  }
  deq(acessoDoNo({ estado: 'ativo', acesso_expira_em: agora + 1 }, agora), { prazo: agora + 1, vencido: false });
  deq(acessoDoNo({ estado: 'ativo', acesso_expira_em: agora }, agora), { prazo: agora, vencido: true });
  eq(acessoDoNo({ estado: 'revogado', acesso_expira_em: agora - 1 }, agora).vencido, false);
});

test('PainelComputadores: PC com acesso vencido ganha Reconectar, volta e a tela relê sozinha', async () => {
  const soltarDom = instalarDomFalso();
  const agora = 1_765_830_000_000;
  const no = (extra) => ({
    slug: `pc-${extra.id}`, so: 'windows', arquitetura: 'x64', versao: '0.7.0', estado: 'ativo', capacidades: '{}', ...extra,
  });
  const banco = {
    agora,
    resumo_desktop: {
      nos: [
        no({ id: 21, nome: 'PRINCIPAL1', ultimo_visto_em: agora - 5 * 3_600_000, acesso_expira_em: agora - 5 * 3_600_000 }),
        no({ id: 22, nome: 'PC em dia', ultimo_visto_em: agora - 2_000, acesso_expira_em: agora + 30 * 86_400_000 }),
        no({ id: 23, nome: 'PC sem prazo', ultimo_visto_em: agora - 2_000, acesso_expira_em: null }),
        no({ id: 24, nome: 'PC antigo', estado: 'revogado', ultimo_visto_em: agora - 9_000_000, acesso_expira_em: agora - 9_000_000 }),
      ],
      tarefas_recentes: [],
    },
  };
  const chamadas = [];
  let recusar = true;
  const releituras = [];
  const origSetTimeout = globalThis.setTimeout;
  globalThis.setTimeout = (fn, ms, ...args) => {
    if (Number(ms) === RELER_APOS_RECONECTAR_MS) { releituras.push(fn); return 0; }
    const id = origSetTimeout(fn, ms, ...args);
    if (Number(ms) >= 1000 && id && typeof id.unref === 'function') id.unref();
    return id;
  };
  const soltarFetch = instalarFetchSimulado(async (url, opts) => {
    chamadas.push(`${(opts.method || 'GET').toUpperCase()} ${url.replace(/^https?:\/\/[^/]+/, '')}`);
    if (url.endsWith('/api/orq/desktop/aba')) return criarRespostaJson(structuredClone(banco));
    if (url.endsWith('/api/orq/desktop/nos/21/reconectar') && opts.method === 'POST') {
      if (recusar) return criarRespostaJson({ erro: { codigo: 'conflito', mensagem: 'Este computador foi revogado.' } }, 409);
      banco.resumo_desktop.nos[0].acesso_expira_em = agora + 30 * 86_400_000;
      return criarRespostaJson(banco.resumo_desktop.nos[0]);
    }
    return criarRespostaJson({}, 404);
  });

  try {
    const avisos = document.createElement('div');
    avisos.id = 'avisos';
    document.body.append(avisos);
    const raiz = document.createElement('div');
    document.body.append(raiz);
    const inst = montarPainelComputadores(raiz);
    await esp(40);
    const cartao = (id) => raiz.querySelector(`[data-computador="${id}"]`);
    const botoes = () => raiz.querySelectorAll('[data-acao="comp-reconectar"]');

    ok(cartao(21).querySelector('[data-estado-no="acesso-vencido"]'), 'vencido tem selo próprio, não "desconectado"');
    ok(cartao(21).textContent.includes('Venceu em'), 'mostra quando venceu');
    ok(cartao(22).textContent.includes('Vale até') && cartao(22).textContent.includes('renova sozinho'), 'em dia mostra o prazo');
    ok(!/Vale até|Venceu em/.test(cartao(23).textContent), 'sem prazo não inventa prazo');
    ok(cartao(24).querySelector('[data-estado-no="revogado"]'), 'revogado continua revogado');
    eq(botoes().length, 1, 'só o vencido tem Reconectar');
    eq(botoes()[0].getAttribute('data-computador-id'), '21');

    // Servidor recusou: a pessoa lê o motivo e o botão continua ali.
    clicar(botoes()[0]);
    await esp(40);
    ok(avisos.textContent.includes('revogado'), `motivo da recusa na tela: ${avisos.textContent}`);
    eq(botoes().length, 1, 'botão continua depois da recusa');
    eq(releituras.length, 0, 'sem releitura quando não reconectou');

    // Deu certo: dois cliques seguidos mandam um pedido só.
    recusar = false;
    const antes = chamadas.length;
    const bt = botoes()[0];
    clicar(bt);
    clicar(bt);
    await esp(40);
    const novas = chamadas.slice(antes);
    eq(novas.filter((c) => c === 'POST /api/orq/desktop/nos/21/reconectar').length, 1, novas.join(' | '));
    ok(novas.includes('GET /api/orq/desktop/aba'), 'relê a tela depois de reconectar');
    ok(avisos.textContent.includes('PRINCIPAL1 tem acesso de novo'), 'confirma em palavras');
    eq(botoes().length, 0, 'botão some com o acesso de volta');
    ok(cartao(21).querySelector('[data-estado-no="desconectado"]'), 'ainda não deu sinal: desconectado, não vencido');

    // Segundos depois a tela relê sozinha e mostra o PC online.
    eq(releituras.length, 1, 'marca uma releitura');
    banco.resumo_desktop.nos[0].ultimo_visto_em = agora - 1_000;
    releituras[0]();
    await esp(40);
    ok(cartao(21).querySelector('[data-estado-no="ativo"]'), 'PC aparece online sem a pessoa atualizar');

    // Tela fechada: a releitura marcada não faz pedido.
    inst.destruir();
    const total = chamadas.length;
    releituras[0]();
    await esp(20);
    eq(chamadas.length, total, 'depois de sair da tela não há pedido novo');
  } finally {
    soltarFetch();
    globalThis.setTimeout = origSetTimeout;
    soltarDom();
  }
});

test('PainelComputadores: ações assíncronas pendentes após destruir() não abrem diálogo nem disparam aviso', async () => {
  const soltarDom = instalarDomFalso();
  let resolverParear;
  let resolverBaixar;
  let sinalBaixar = null;
  const soltarFetch = instalarFetchSimulado((url, opts) => {
    if (url.endsWith('/api/orq/desktop/aba')) {
      return Promise.resolve(criarRespostaJson({
        agora: 1_765_830_000_000,
        resumo_desktop: { online: 0, total: 0, pausados: 0, em_fila: 0, nos: [], tarefas_recentes: [] },
      }));
    }
    if (url.endsWith('/api/v1/conexoes/navegadores/extensao/pareamentos')) {
      return new Promise((r) => { resolverParear = r; });
    }
    if (url.endsWith('/api/v1/conexoes/navegadores/extensao/pacote.zip')) {
      sinalBaixar = opts.signal || null;
      return new Promise((r) => { resolverBaixar = r; });
    }
    return Promise.resolve(criarRespostaJson({}, 404));
  });

  try {
    const avisos = document.createElement('div');
    avisos.id = 'avisos';
    document.body.append(avisos);
    const raiz = document.createElement('div');
    document.body.append(raiz);
    const inst = montarPainelComputadores(raiz);
    await esp(40);

    clicar(raiz.querySelector('[data-acao="comp-parear-extensao"]'));
    clicar(raiz.querySelector('[data-acao="comp-baixar-extensao"]'));
    await esp(20);
    ok(sinalBaixar instanceof AbortSignal, 'baixarExtensao envia AbortSignal');
    eq(sinalBaixar.aborted, false);

    inst.destruir();
    eq(sinalBaixar.aborted, true, 'destruir() aborta ações pendentes');

    resolverParear(criarRespostaJson({ codigo: 'CHR-9999-XXXX', expira_em: 1_765_830_600_000 }, 201));
    resolverBaixar({
      ok: true,
      status: 200,
      headers: new Headers({ 'content-disposition': 'attachment; filename="corppane-chrome.zip"' }),
      blob: async () => new Blob(['zip'], { type: 'application/zip' }),
    });
    await esp(30);

    eq(document.querySelectorAll('dialog').length, 0, 'nenhum diálogo aberto após destruir()');
    eq(avisos.textContent, '', 'nenhum aviso emitido após destruir()');
    eq(document.querySelectorAll('a').length, 0, 'nenhum link de download montado após destruir()');
  } finally {
    soltarFetch();
    soltarDom();
  }
});

test('PainelComputadores: estado vazio informativo quando não há PC pareado', async () => {
  const soltarDom = instalarDomFalso();
  const soltarFetch = instalarFetchSimulado(async (url) => {
    if (url.endsWith('/api/orq/desktop/aba')) {
      return criarRespostaJson({
        agora: 1_765_830_000_000,
        resumo_desktop: { online: 0, total: 0, pausados: 0, em_fila: 0, nos: [], tarefas_recentes: [] },
      });
    }
    return criarRespostaJson({}, 404);
  });

  try {
    const raiz = document.createElement('div');
    document.body.append(raiz);
    const inst = montarPainelComputadores(raiz);
    await esp(40);

    const vazio = raiz.querySelector('[data-estado="vazio"]');
    ok(vazio, 'estado vazio exibido');
    ok(vazio.textContent.includes('Nenhum computador conectado ainda'));
    ok(raiz.querySelector('[data-estado="vazio-tarefas"]'), 'estado vazio de tarefas exibido');
    ok(raiz.querySelector('[data-guia="extensao-chrome"]'), 'guia da extensão continua visível no estado vazio');

    inst.destruir();
  } finally {
    soltarFetch();
    soltarDom();
  }
});

test('Integração lazy em conexoes.js: aba Computadores carrega módulo e limpa no estado-limpo', async () => {
  const soltarDom = instalarDomFalso();
  const origSetInterval = globalThis.setInterval;
  globalThis.setInterval = (fn, ms, ...args) => {
    const id = origSetInterval(fn, ms, ...args);
    if (id && typeof id.unref === 'function') id.unref();
    return id;
  };
  let chamadasAba = 0;
  const soltarFetch = instalarFetchSimulado(async (url) => {
    if (url.endsWith('/api/orq/desktop/aba')) {
      chamadasAba += 1;
      return criarRespostaJson({
        agora: 1_765_830_000_000,
        resumo_desktop: { online: 0, total: 0, pausados: 0, em_fila: 0, nos: [], tarefas_recentes: [] },
      });
    }
    if (url.includes('/api/v1/conexoes/')) {
      return criarRespostaJson({ pedidos: [] });
    }
    return criarRespostaJson({});
  });

  try {
    estado.eu = { pessoa: 'leo', tipo_ator: 'pessoa', papel: 'administrador' };
    estado.vista = 'conexoes';
    const raiz = document.createElement('section');
    raiz.id = 'vista-conexoes';
    document.body.append(raiz);

    const vista = new VistaConexoes(raiz);
    vista.definirSubvista('computadores', false);
    await esp(50);

    eq(chamadasAba, 1, '1ª abertura da aba faz exatamente uma requisição GET /api/orq/desktop/aba');
    ok(vista.boxComputadores.hidden === false, 'boxComputadores visível na sub-vista computadores');
    ok(vista.boxComputadores.textContent.includes('Como conectar seu PC e a extensão do Chrome'), 'painel lazy montado dentro de VistaConexoes');

    emitir('estado-limpo');
    await esp(20);
    eq(vista.boxComputadores.textContent, '', 'boxComputadores limpo após estado-limpo');
  } finally {
    limparEstado();
    globalThis.setInterval = origSetInterval;
    soltarFetch();
    soltarDom();
  }
});
