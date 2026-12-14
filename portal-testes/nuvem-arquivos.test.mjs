// Testes unitários da sincronização em nuvem (F5):
// - 0 bytes na Faixa 1, módulo lazy <= 60 KiB, 0 violações TW-16/PS-C4;
// - rota /conexoes/nuvem e sub-aba Nuvem em Conexões;
// - seloNuvem, faixaSomenteNuvem, barraCota com nuvem_arquivos/nuvem_bytes;
// - PainelNuvemArquivos: Destinos, Vínculos (filtros), Políticas e Transferências;
// - ArvoreVps e tabelaDrive com itens somente_nuvem e pasta_virtual.
// Execução: node --test portal-testes/nuvem-arquivos.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join, relative } from 'node:path';

import { medirPacote, medirModulosLazy, auditar, arquivosIniciais, semComentariosJs, WEB } from './medir.mjs';
import { instalarDomFalso } from './dom-falso.mjs';

const JS = join(WEB, 'ativos', 'js');
const { equal: eq, deepEqual: deq, ok } = assert;
const clicar = (el) => el.dispatch('click');
const esp = (ms = 10) => new Promise((r) => setTimeout(r, ms));

test('F5 orçamento C-33: Faixa 1 <= 150 KiB, nuvem-arquivos lazy <= 60 KiB e 0 violações CSP/TW-16', () => {
  const p = medirPacote(WEB);
  ok(p.dentro, `Faixa 1 estourou 150 KiB: ${p.gzipKiB.toFixed(2)} KiB`);
  for (const f of arquivosIniciais(WEB).filter((x) => /\.m?js$/.test(x))) {
    ok(!/nuvem-arquivos/.test(semComentariosJs(readFileSync(f, 'utf8'))), `${relative(WEB, f)} não pode importar lazy/nuvem-arquivos`);
  }
  const lazy = medirModulosLazy(WEB);
  ok(lazy.dentro, 'algum módulo lazy estourou 60 KiB');
  const modJs = lazy.arquivos.find((a) => a.arquivo === 'ativos/js/lazy/nuvem-arquivos.js');
  const modCss = lazy.arquivos.find((a) => a.arquivo === 'ativos/css/lazy/nuvem-arquivos.css');
  ok(modJs && modJs.dentro, 'nuvem-arquivos.js existe e cabe no teto');
  ok(modCss && modCss.dentro, 'nuvem-arquivos.css existe e cabe no teto');
  const aud = auditar(WEB);
  eq(aud.violacoes.length, 0, `violações TW-16/PS-C4: ${JSON.stringify(aud.violacoes)}`);
});

test('Rota /conexoes/nuvem e sub-aba Nuvem em Conexões', async () => {
  const { rotaAtual } = await import(join(JS, 'main.js'));
  const { rotaSubvistaConexoes, SUBVISTAS_CONEXOES } = await import(join(JS, 'lazy', 'conexoes.js'));
  ok(SUBVISTAS_CONEXOES.some(([id]) => id === 'nuvem'), 'sub-aba nuvem presente');
  eq(rotaSubvistaConexoes('nuvem'), '/conexoes/nuvem');
  const locOrig = globalThis.location;
  try {
    globalThis.location = { pathname: '/conexoes/nuvem' };
    deq(rotaAtual(), { vista: 'conexoes', subvista: 'nuvem' });
  } finally {
    if (locOrig === undefined) delete globalThis.location;
    else globalThis.location = locOrig;
  }
});

test('seloNuvem, rotuloProvedor e faixaSomenteNuvem sem HTML cru nem style inline', async () => {
  const soltar = instalarDomFalso();
  try {
    const { seloNuvem, rotuloProvedor, faixaSomenteNuvem } = await import(join(JS, 'lazy', 'nuvem-arquivos.js'));
    eq(rotuloProvedor('r2'), 'R2');
    eq(rotuloProvedor('google_drive'), 'Drive');
    eq(rotuloProvedor('github'), 'GitHub');
    eq(seloNuvem(null), null);

    const s1 = seloNuvem({ provedor: 'r2', estado: 'somente_nuvem', destino_nome: 'R2 vídeos' });
    ok(s1.textContent.includes('R2 · só na nuvem'));
    eq(s1.getAttribute('data-nuvem-provedor'), 'r2');
    eq(s1.getAttribute('data-nuvem-estado'), 'somente_nuvem');
    eq(s1.getAttribute('style'), null);

    const s2 = seloNuvem({ provedor: 'google_drive', estado: 'sincronizado', destino_nome: 'Meu Drive' });
    ok(s2.textContent.includes('Drive · nuvem'));

    let clicou = false;
    const faixa = faixaSomenteNuvem({
      nuvem: { provedor: 'r2', destino_nome: 'R2 vídeos' },
      aoTrazer: () => { clicou = true; },
    });
    eq(faixa.getAttribute('role'), 'note');
    ok(faixa.textContent.includes('R2 vídeos'));
    const bt = faixa.querySelector('[data-acao="nuvem-trazer-local"]');
    ok(bt, 'botão Trazer pro disco local presente');
    clicar(bt);
    eq(clicou, true);
  } finally {
    soltar();
  }
});

test('barraCota do Drive exibe contagem e bytes na nuvem quando > 0', async () => {
  const soltar = instalarDomFalso();
  try {
    const { barraCota } = await import(join(JS, 'lazy', 'n3b-arquivos.js'));
    const semNuvem = barraCota({ arquivos: 10, bytes: 2048, limite: 0, nuvem_arquivos: 0, nuvem_bytes: 0 });
    ok(!semNuvem.textContent.includes('na nuvem'));

    const comNuvem = barraCota({ arquivos: 10, bytes: 2048, limite: 0, nuvem_arquivos: 4, nuvem_bytes: 5 * 1024 * 1024 });
    ok(comNuvem.textContent.includes('4 na nuvem'), `texto recebido: ${comNuvem.textContent}`);
  } finally {
    soltar();
  }
});

test('PainelNuvemArquivos carrega destinos, vínculos, políticas e transferências e alterna abas', async () => {
  const soltar = instalarDomFalso();
  const E = await import(join(JS, 'estado.js'));
  const { PainelNuvemArquivos } = await import(join(JS, 'lazy', 'nuvem-arquivos.js'));
  const fetchOrig = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    let dados = {};
    if (u.includes('/api/v1/nuvem/destinos')) {
      dados = {
        destinos: [{
          id: 'dst_r2',
          nome: 'R2 vídeos',
          provedor: 'r2',
          cofre_ref: 'cofre://r2-arquivo',
          area_id: null,
          ativo: true,
          config: { account_id: 'acc1', bucket: 'vid-bkt', prefixo: 'videos' },
        }],
      };
    } else if (u.includes('/nuvem/vinculos')) {
      dados = {
        vinculos: [{
          id: 'vinc_1',
          origem: 'area',
          area_id: 'a',
          caminho_rel: 'conteudo/videos/demo.mp4',
          destino_id: 'dst_r2',
          estado: 'somente_nuvem',
          tamanho_bytes: 12 * 1024 * 1024,
          ultimo_sync_em: 1733788800000,
        }],
      };
    } else if (u.includes('/nuvem/politicas')) {
      dados = {
        politicas: [{
          id: 'pol_1',
          area_id: 'a',
          destino_id: 'dst_r2',
          prefixo_caminho: 'conteudo/videos',
          modo: 'descarregar',
          dias_inativo: 7,
          tamanho_min_bytes: 20 * 1024 * 1024,
          habilitada: true,
          pausada: false,
        }],
      };
    } else if (u.includes('/nuvem/trabalhos')) {
      dados = {
        trabalhos: [
          {
            id: 'trb_1',
            tipo: 'descarregar',
            caminho_rel: 'conteudo/videos/demo.mp4',
            estado: 'pendente',
            bytes_feitos: 0,
            criado_em: 1733788800000,
            motivo_erro: null,
          },
          {
            id: 'trb_2',
            tipo: 'enviar',
            caminho_rel: 'conteudo/videos/falhou.mp4',
            estado: 'erro',
            bytes_feitos: 0,
            criado_em: 1733788805000,
            motivo_erro: 'Credencial R2 recusada (HTTP 403)',
          },
        ],
      };
    }
    return {
      ok: true,
      status: 200,
      headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
      async json() { return dados; },
      async text() { return JSON.stringify(dados); },
    };
  };
  try {
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    const raiz = document.createElement('div');
    document.body.append(raiz);
    let painel;
    const redesenhar = () => painel.render(raiz);
    painel = new PainelNuvemArquivos({ aoMudar: redesenhar });
    painel.render(raiz);
    await esp(30);

    ok(raiz.textContent.includes('R2 vídeos'), 'destino R2 renderizado');
    ok(raiz.textContent.includes('cofre://r2-arquivo'), 'referência do Cofre exibida');
    ok(!raiz.textContent.includes('secret_access_key'), 'nenhum segredo na tela');
    // #18: badge de Transferências conta estado `pendente` (1 trabalho pendente)
    const btTrabBadge = raiz.querySelector('[data-nuvem-aba="trabalhos"]');
    ok(btTrabBadge && btTrabBadge.textContent.includes('1'), 'badge conta pendente');

    // Troca para aba Vínculos
    const btVinc = raiz.querySelector('[data-nuvem-aba="vinculos"]');
    ok(btVinc, 'aba Vínculos presente');
    clicar(btVinc);
    ok(raiz.textContent.includes('conteudo/videos/demo.mp4'), 'vínculo listado');
    ok(raiz.querySelector('[data-acao="nuvem-trazer"]'), 'botão Trazer pro disco presente');

    // Troca para aba Políticas
    const btPol = raiz.querySelector('[data-nuvem-aba="politicas"]');
    clicar(btPol);
    ok(raiz.textContent.includes('Arquivar (liberar disco)'), 'política exibida');

    // Troca para aba Transferências e confere motivo_erro (#18)
    const btTrab = raiz.querySelector('[data-nuvem-aba="trabalhos"]');
    clicar(btTrab);
    ok(raiz.textContent.includes('descarregar'), 'trabalho exibido');
    ok(raiz.textContent.includes('Credencial R2 recusada (HTTP 403)'), 'motivo_erro exibido na coluna Observação');
  } finally {
    globalThis.fetch = fetchOrig;
    soltar();
  }
});

test('Regressão R1 (#4 e #18): contrato Nível 3 e placeholder do Cofre alinhados ao servidor', () => {
  const src = readFileSync(join(JS, 'lazy', 'nuvem-arquivos.js'), 'utf8');
  ok(src.includes("placeholder: 'cofre://R2_ARQUIVO'"), 'placeholder respeita ^[A-Z0-9_]{2,64}$');
  ok(src.includes('alvo: { nome, provedor, area_id: null, somente_leitura: false }'), 'alvo destino.salvar alinhado');
  ok(src.includes('alvo: { area: areaAlvo, vinculo_id: vinculoId, apagar_remoto: true }'), 'alvo apagar_remoto alinhado');
  ok(src.includes('alvo: { area, id: p.id }'), 'alvo politica.remover alinhado');
  ok(src.includes('Number(res.vinculados)'), 'toast de indexação lê res.vinculados');
});

test('Regressão R3 (#1767): destinos inativos em Políticas, Testar só para admin e area_id no Drive', async () => {
  const soltar = instalarDomFalso();
  const E = await import(join(JS, 'estado.js'));
  const { PainelNuvemArquivos } = await import(join(JS, 'lazy', 'nuvem-arquivos.js'));
  const fetchOrig = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    let dados = { ok: true };
    if (u.includes('/api/v1/nuvem/destinos')) {
      dados = {
        ok: true,
        destinos: [
          {
            id: 'dst-off',
            nome: 'R2 desligado',
            provedor: 'r2',
            cofre_ref: 'cofre://R2_OFF',
            area_id: null,
            ativo: false,
            config: { bucket: 'bkt-off' },
          },
        ],
      };
    } else if (u.includes('/nuvem/vinculos')) {
      dados = { ok: true, vinculos: [] };
    } else if (u.includes('/nuvem/politicas')) {
      dados = { ok: true, politicas: [] };
    } else if (u.includes('/nuvem/trabalhos')) {
      dados = { ok: true, trabalhos: [] };
    }
    return {
      ok: true,
      status: 200,
      headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
      async json() { return dados; },
      async text() { return JSON.stringify(dados); },
    };
  };
  try {
    // 1) Admin com apenas destinos inativos: não mostra Nova política e dialogoPolitica não lança TypeError
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    const raiz = document.createElement('div');
    document.body.append(raiz);
    let painel;
    painel = new PainelNuvemArquivos({ aoMudar: () => painel.render(raiz) });
    painel.render(raiz);
    await esp(30);
    ok(raiz.querySelector('[data-acao="nuvem-testar"]'), 'admin vê botão Testar');

    clicar(raiz.querySelector('[data-nuvem-aba="politicas"]'));
    ok(!raiz.querySelector('[data-acao="nuvem-nova-politica"]'), 'sem destino ativo, botão Nova política não aparece');
    ok(!raiz.textContent.includes('Criar política'), 'sem destino ativo, CTA Criar política não aparece');
    // Mesmo chamando dialogoPolitica diretamente, não lança TypeError
    painel.dialogoPolitica({ area: 'a', destinos: [{ id: 'dst-off', ativo: false }] });

    // 2) Não-admin não vê botão Testar em Destinos
    E.estado.eu = { pessoa: 'bob', nome: 'Bob', papel: 'usuario', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    clicar(raiz.querySelector('[data-nuvem-aba="destinos"]'));
    ok(!raiz.querySelector('[data-acao="nuvem-testar"]'), 'não-admin NÃO vê botão Testar');

    // 3) Drive passa area: it.area_id nas ações de nuvem
    const srcDrive = readFileSync(join(JS, 'lazy', 'n3b-arquivos.js'), 'utf8');
    ok(srcDrive.includes("executarTrazerDisco({ area: it.area_id"), 'executarTrazerDisco usa area_id do item');
    ok(srcDrive.includes("abrirDialogoEnviarNuvem({ area: it.area_id"), 'abrirDialogoEnviarNuvem usa area_id do item');
  } finally {
    globalThis.fetch = fetchOrig;
    soltar();
  }
});

test('Regressão R2-bloqueado (#1767): seletores filtram área alvo + !somente_leitura e Indexar oculto em inativo', async () => {
  const soltar = instalarDomFalso();
  const E = await import(join(JS, 'estado.js'));
  const { PainelNuvemArquivos, abrirDialogoEnviarNuvem } = await import(join(JS, 'lazy', 'nuvem-arquivos.js'));
  const destinos = [
    { id: 'dst-off', nome: 'R2 Desligado', provedor: 'r2', cofre_ref: 'cofre://OFF', area_id: null, ativo: false, somente_leitura: false, config: { bucket: 'off' } },
    { id: 'dst-outra', nome: 'R2 Outra Área', provedor: 'r2', cofre_ref: 'cofre://OUTRA', area_id: 'outra', ativo: true, somente_leitura: false, config: { bucket: 'outra' } },
    { id: 'dst-ro', nome: 'R2 Leitura', provedor: 'r2', cofre_ref: 'cofre://RO', area_id: 'a', ativo: true, somente_leitura: true, config: { bucket: 'ro' } },
    { id: 'dst-ok', nome: 'R2 Gravável', provedor: 'r2', cofre_ref: 'cofre://OK', area_id: 'a', ativo: true, somente_leitura: false, config: { bucket: 'ok' } },
  ];
  const fetchOrig = globalThis.fetch;
  globalThis.fetch = async (url) => {
    const u = String(url);
    let dados = { ok: true };
    if (u.includes('/api/v1/nuvem/destinos')) dados = { ok: true, destinos };
    else if (u.includes('/nuvem/vinculos')) dados = { ok: true, vinculos: [] };
    else if (u.includes('/nuvem/politicas')) dados = { ok: true, politicas: [] };
    else if (u.includes('/nuvem/trabalhos')) dados = { ok: true, trabalhos: [] };
    return {
      ok: true,
      status: 200,
      headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
      async json() { return dados; },
      async text() { return JSON.stringify(dados); },
    };
  };
  try {
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    const raiz = document.createElement('div');
    document.body.append(raiz);
    let painel;
    painel = new PainelNuvemArquivos({ aoMudar: () => painel.render(raiz) });
    painel.render(raiz);
    await esp(30);

    // 1) Botão Indexar oculto em destino inativo e de outra área; visível em ativo da área
    const trOff = raiz.querySelector('tr[data-nuvem-destino="dst-off"]');
    const trOutra = raiz.querySelector('tr[data-nuvem-destino="dst-outra"]');
    const trOk = raiz.querySelector('tr[data-nuvem-destino="dst-ok"]');
    ok(trOff && !trOff.querySelector('[data-acao="nuvem-indexar-dest"]'), 'Indexar oculto em destino ativo:false');
    ok(trOutra && !trOutra.querySelector('[data-acao="nuvem-indexar-dest"]'), 'Indexar oculto em destino de outra área');
    ok(trOk && trOk.querySelector('[data-acao="nuvem-indexar-dest"]'), 'Indexar visível em destino ativo da área');

    // 2) abrirDialogoEnviarNuvem filtra por área alvo + !somente_leitura + ativo
    await abrirDialogoEnviarNuvem({ area: 'a', origem: 'area', caminho: 'doc.pdf' });
    const selEnviar = document.querySelector('select[data-campo="nuvem-destino"]');
    ok(selEnviar, 'seletor de destino aberto no diálogo Enviar');
    const optsEnviar = [...selEnviar.querySelectorAll('option')].map((o) => o.value);
    deq(optsEnviar, ['dst-ok'], 'Enviar mostra apenas destinos ativos, graváveis e da área alvo');
    document.querySelectorAll('dialog').forEach((d) => d.remove());

    // 3) dialogoPolitica filtra por área alvo + !somente_leitura + ativo
    painel.dialogoPolitica({ area: 'a', destinos });
    const selPol = [...document.querySelectorAll('select')].find((s) => s.getAttribute('aria-label') === 'Destino');
    ok(selPol, 'seletor de destino aberto no diálogo Política');
    const optsPol = [...selPol.querySelectorAll('option')].map((o) => o.value);
    deq(optsPol, ['dst-ok'], 'Política mostra apenas destinos ativos, graváveis e da área alvo');
    document.querySelectorAll('dialog').forEach((d) => d.remove());

    // Sem destino gravável na área (só inativo/outra/somente_leitura), Nova política não aparece
    const secSemGrav = painel.secaoPoliticas({ area: 'a', politicas: [], destinos: destinos.slice(0, 3) });
    ok(!secSemGrav.querySelector('[data-acao="nuvem-nova-politica"]'), 'Nova política oculta sem destino gravável na área');

    // 4) dialogoIndexar filtra por área alvo + ativo (exclui dst-off e dst-outra)
    painel.dialogoIndexar({ area: 'a', destinos });
    const selIdx = [...document.querySelectorAll('select')].find((s) => s.getAttribute('aria-label') === 'Destino');
    ok(selIdx, 'seletor de destino aberto no diálogo Indexar');
    const optsIdx = [...selIdx.querySelectorAll('option')].map((o) => o.value);
    deq(optsIdx, ['dst-ro', 'dst-ok'], 'Indexar filtra inativos e destinos de outra área');
    document.querySelectorAll('dialog').forEach((d) => d.remove());
  } finally {
    globalThis.fetch = fetchOrig;
    soltar();
  }
});

test('Regressão R3 (#3765): submit de dialogoDestino, dialogoIndexar e dialogoPolitica preserva this.rec sem TypeError e fecha o diálogo', async () => {
  const soltar = instalarDomFalso();
  const E = await import(join(JS, 'estado.js'));
  const { PainelNuvemArquivos } = await import(join(JS, 'lazy', 'nuvem-arquivos.js'));
  const destinos = [
    { id: 'dst-ok', nome: 'R2 Ativo', provedor: 'r2', cofre_ref: 'cofre://R2_OK', area_id: 'a', ativo: true, somente_leitura: false, config: { bucket: 'ok' } },
  ];
  const posts = [];
  const fetchOrig = globalThis.fetch;
  const navOrig = globalThis.navigator;
  Object.defineProperty(globalThis, 'navigator', {
    configurable: true,
    value: {
      credentials: {
        async get() {
          return {
            id: 'cred-1',
            rawId: new Uint8Array([1, 2, 3]).buffer,
            response: {
              clientDataJSON: new Uint8Array([4, 5]).buffer,
              authenticatorData: new Uint8Array([6, 7]).buffer,
              signature: new Uint8Array([8, 9]).buffer,
            },
          };
        },
      },
    },
  });
  globalThis.fetch = async (url, init = {}) => {
    const u = String(url);
    const m = String(init.method || 'GET').toUpperCase();
    let dados = { ok: true };
    if (m === 'POST') {
      posts.push(u);
      if (u.includes('/nuvem/indexar')) {
        dados = { ok: true, resumo: { total_encontrados: 3, vinculados: 2, ignorados_ja_locais: 1 } };
      } else if (u.endsWith('/desafios')) {
        dados = { ok: true, desafio_id: 'des-r3-ok', resumo_canonico: '{"acao":"teste"}', expira_em: '2026-12-11T23:59:59Z' };
      } else if (u.endsWith('/confirmar')) {
        const body = init.body ? JSON.parse(String(init.body)) : {};
        if (!body.resposta_webauthn) {
          dados = { ok: true, opcoes_webauthn: { challenge: 'AQID', rpId: 'localhost', timeoutMs: 60000, allowCredentialIds: ['AQID'] } };
        } else {
          dados = { ok: true, confirmado: true };
        }
      } else {
        dados = { ok: true, destino: { id: 'dst-novo' }, politica: { id: 'pol-nova' } };
      }
    } else if (u.includes('/auth/nivel3/desafios/')) {
      dados = { ok: true, desafio_id: 'des-r3-ok', metodos_aceitos: ['passkey'], resumo_canonico: '{"acao":"teste"}' };
    } else if (u.includes('/api/v1/nuvem/destinos')) {
      dados = { ok: true, destinos };
    } else if (u.includes('/nuvem/vinculos')) {
      dados = { ok: true, vinculos: [] };
    } else if (u.includes('/nuvem/politicas')) {
      dados = { ok: true, politicas: [] };
    } else if (u.includes('/nuvem/trabalhos')) {
      dados = { ok: true, trabalhos: [] };
    }
    return {
      ok: true,
      status: 200,
      headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
      async json() { return dados; },
      async text() { return JSON.stringify(dados); },
    };
  };
  try {
    E.limparEstado();
    E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
    E.estado.areaAtiva = 'a';
    const raiz = document.createElement('div');
    document.body.append(raiz);
    let recarregou = 0;
    const painel = new PainelNuvemArquivos({ aoMudar: () => {} });
    const carregarOrig = painel.rec.carregar.bind(painel.rec);
    painel.rec.carregar = async (forcar) => {
      if (forcar) recarregou += 1;
      return carregarOrig(forcar);
    };

    // 1) dialogoIndexar
    painel.dialogoIndexar({ area: 'a', destinos });
    const dlgIdx = document.querySelector('dialog[open]');
    ok(dlgIdx, 'diálogo Indexar aberto');
    dlgIdx.querySelector('input').value = 'conteudo/videos';
    clicar(dlgIdx.querySelector('[data-acao="dialogo-ok"]'));
    await esp(40);
    const alertaIdx = dlgIdx.querySelector('[role="alert"]');
    ok(posts.some((u) => u.includes('/api/v1/areas/a/nuvem/indexar')), `POST /nuvem/indexar enviado (alerta=${alertaIdx && alertaIdx.textContent})`);
    eq(recarregou, 1, 'dialogoIndexar recarregou this.rec após POST');
    ok(alertaIdx && alertaIdx.hidden === true, `dialogoIndexar sem erro: ${alertaIdx && alertaIdx.textContent}`);
    ok(!dlgIdx.open, 'dialogoIndexar fechou após sucesso');
    document.querySelectorAll('dialog').forEach((d) => d.remove());

    // 2) dialogoDestino (com desafio Nível 3)
    painel.dialogoDestino();
    const dlgDest = document.querySelector('dialog[open]');
    ok(dlgDest, 'diálogo Destino aberto');
    dlgDest.querySelector('[data-campo="dest-nome"]').value = 'R2 Novo';
    dlgDest.querySelector('[data-campo="dest-cofre"]').value = 'cofre://R2_NOVO';
    for (const inp of dlgDest.querySelectorAll('input')) {
      if (inp.value === undefined) inp.value = inp.getAttribute('placeholder')?.includes('opcional') ? '' : 'val-teste';
    }
    clicar(dlgDest.querySelector('[data-acao="dialogo-ok"]'));
    await esp(40);
    const btPkDest = document.querySelector('[data-acao="desafio-passkey"]');
    ok(btPkDest, 'desafio Passkey aberto para dialogoDestino');
    clicar(btPkDest);
    await esp(50);
    const alertaDest = dlgDest.querySelector('[role="alert"]');
    ok(posts.some((u) => u.endsWith('/api/v1/nuvem/destinos')), `POST /api/v1/nuvem/destinos enviado (alerta=${alertaDest && alertaDest.textContent})`);
    eq(recarregou, 2, 'dialogoDestino recarregou this.rec após POST');
    ok(alertaDest && alertaDest.hidden === true, `dialogoDestino sem erro: ${alertaDest && alertaDest.textContent}`);
    ok(!dlgDest.open, 'dialogoDestino fechou após sucesso');
    document.querySelectorAll('dialog').forEach((d) => d.remove());

    // 3) dialogoPolitica (com desafio Nível 3)
    painel.dialogoPolitica({ area: 'a', destinos });
    const dlgPol = document.querySelector('dialog[open]');
    ok(dlgPol, 'diálogo Política aberto');
    dlgPol.querySelector('input[type="text"]').value = 'conteudo/videos';
    clicar(dlgPol.querySelector('[data-acao="dialogo-ok"]'));
    await esp(40);
    const btPkPol = document.querySelector('[data-acao="desafio-passkey"]');
    ok(btPkPol, 'desafio Passkey aberto para dialogoPolitica');
    clicar(btPkPol);
    await esp(50);
    const alertaPol = dlgPol.querySelector('[role="alert"]');
    ok(posts.some((u) => u.includes('/api/v1/areas/a/nuvem/politicas')), `POST /nuvem/politicas enviado (alerta=${alertaPol && alertaPol.textContent})`);
    eq(recarregou, 3, 'dialogoPolitica recarregou this.rec após POST');
    ok(alertaPol && alertaPol.hidden === true, `dialogoPolitica sem erro: ${alertaPol && alertaPol.textContent}`);
    ok(!dlgPol.open, 'dialogoPolitica fechou após sucesso');
    document.querySelectorAll('dialog').forEach((d) => d.remove());
  } finally {
    globalThis.fetch = fetchOrig;
    if (navOrig === undefined) delete globalThis.navigator;
    else Object.defineProperty(globalThis, 'navigator', { configurable: true, value: navOrig });
    soltar();
  }
});
