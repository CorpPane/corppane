// Testes da sub-vista Conexões > Proxies (parsearAtalhoProxy, roteamento, renderização e auditoria estática).
import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { instalarDomFalso } from './dom-falso.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const WEB = path.resolve(HERE, '../crates/servico/web');

function instalarStorage() {
  const mem = new Map();
  globalThis.localStorage = {
    getItem: (k) => (mem.has(k) ? mem.get(k) : null),
    setItem: (k, v) => { mem.set(k, String(v)); },
    removeItem: (k) => { mem.delete(k); },
  };
}

describe('Conexões > Proxies (parsearAtalhoProxy, rota e UI lazy)', () => {
  test('parsearAtalhoProxy extrai protocolo, auth, host, IPv6 e porta sem depender do DOM', async () => {
    const { parsearAtalhoProxy } = await import('../crates/servico/web/ativos/js/lazy/proxies-painel.js');
    assert.deepEqual(
      parsearAtalhoProxy('socks5h://usuario' + ':s3nh4@198.51.100.10:1080'),
      { protocolo: 'socks5h', host: '198.51.100.10', porta: 1080, usuario: 'usuario', senha: 's3nh4' },
    );
    assert.deepEqual(
      parsearAtalhoProxy('http://[::1]:3128'),
      { protocolo: 'http', host: '::1', porta: 3128, usuario: '', senha: '' },
    );
    assert.equal(parsearAtalhoProxy('ftp://1.1.1.1:21'), null);
    assert.equal(parsearAtalhoProxy('147.15.69.225'), null);
  });

  test('SUBVISTAS_CONEXOES e rotaSubvistaConexoes incluem proxies -> /conexoes/proxies', async () => {
    instalarDomFalso();
    instalarStorage();
    const { SUBVISTAS_CONEXOES, rotaSubvistaConexoes } = await import('../crates/servico/web/ativos/js/lazy/conexoes.js');
    assert.ok(SUBVISTAS_CONEXOES.some(([id, rot]) => id === 'proxies' && rot === 'Proxies'));
    assert.equal(rotaSubvistaConexoes('proxies'), '/conexoes/proxies');
  });

  test('montarPainelProxies renderiza cards, saídas nativas, túneis ativos e histórico', async () => {
    const dom = instalarDomFalso();
    instalarStorage();
    const { estado } = await import('../crates/servico/web/ativos/js/estado.js');
    estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };

    const chamadas = [];
    globalThis.fetch = async (url, init = {}) => {
      const u = String(url);
      chamadas.push({ metodo: init.method || 'GET', url: u, body: init.body });
      return new Response(JSON.stringify({
        ok: true,
        proxies: [
          {
            id: 'px_1',
            slug: 'farm-a1-br',
            nome: 'Oracle SP',
            protocolo: 'socks5h',
            host: '198.51.100.10',
            porta: 1080,
            usuario: 'usuario',
            tem_auth: true,
            tem_senha: true,
            origem: 'vps',
            regiao: 'São Paulo',
            pais: 'BR',
            habilitado: true,
            permitir_agentes: true,
            padrao: true,
            estado: 'conectado',
            ultimo_ip_saida: '198.51.100.10',
            ultima_latencia_ms: 28,
            ultimo_erro: null,
            total_usos: 12,
            ultima_sonda_em: 1765840000,
          },
          {
            id: 'px_2',
            slug: 'farm-node-us',
            nome: 'Fly.io EUA',
            protocolo: 'http',
            host: '66.241.124.27',
            porta: 3128,
            tem_auth: false,
            tem_senha: false,
            origem: 'vps',
            regiao: 'Ashburn',
            pais: 'US',
            habilitado: true,
            permitir_agentes: true,
            padrao: false,
            estado: 'degradado',
            ultimo_ip_saida: '66.241.124.27',
            ultima_latencia_ms: 142,
            ultimo_erro: 'Timeout conectando ao upstream',
            total_usos: 3,
            ultima_sonda_em: 1765840000,
          },
        ],
        resumo: {
          total: 2,
          conectados: 1,
          degradados: 1,
          indisponiveis: 0,
          desligados: 0,
          liberados_agentes: 2,
          tuneis_ativos: 1,
          total_usos: 15,
        },
        provedores: [
          {
            id: 'pxp_1',
            provedor: 'proxy_seller',
            provedor_rotulo: 'Proxy-Seller',
            nome: 'Proxy-Seller Brasil',
            chave_cofre_id: 'chv_ps1',
            chave_cofre_nome: 'PROXY_SELLER_BR',
            chave_cofre_sufixo: '…5xHJ',
            protocolo_padrao: 'socks5h',
            tipos: ['isp', 'ipv4'],
            permitir_agentes_padrao: true,
            desligar_ausentes: true,
            habilitado: true,
            ultima_sync_em: 1765840000,
            ultima_sync_ok: true,
            ultima_sync_total: 20,
            ultimo_erro: null,
          },
        ],
        provedores_suportados: [
          {
            provedor: 'proxy_seller',
            rotulo: 'Proxy-Seller',
            indicacao_url: 'https://proxy-seller.com/?partner=5A2D908380C3456E',
            indicacao_cupom: 'ZYHFZA_589755',
          },
        ],
        warp: { habilitado: true, estado: 'conectado', bind: 'socks5h://127.0.0.1:40100', ip_saida: '104.28.1.10' },
        nos_proxy: [{ no_id: 'pc-leo', nome: 'PC Leo', online: true }],
        tuneis_ativos: [{ tunel_id: 'pxt_01', proxy_slug: 'farm-a1-br', proxy_url: 'http://127.0.0.1:41234', conversa_id: 19, expira_em: 1765845000 }],
        usos_recentes: [{ id: 1, proxy_slug: 'farm-a1-br', acao: 'sonda', destino_host: 'api.ipify.org', latencia_ms: 28, ok: true, em: 1765840000 }],
      }), { status: 200, headers: { 'Content-Type': 'application/json' } });
    };

    const { montarPainelProxies } = await import('../crates/servico/web/ativos/js/lazy/proxies-painel.js');
    const raiz = document.createElement('div');
    const inst = montarPainelProxies(raiz);
    await new Promise((r) => setTimeout(r, 30));

    const texto = raiz.textContent;
    assert.ok(texto.includes('Oracle SP'));
    assert.ok(texto.includes('@farm-a1-br'));
    assert.ok(texto.includes('198.51.100.10'));
    assert.ok(texto.includes('Fly.io EUA'));
    assert.ok(texto.includes('Timeout conectando ao upstream'));
    assert.ok(texto.includes('Proxy-Seller Brasil'));
    assert.ok(texto.includes('PROXY_SELLER_BR'));
    assert.ok(texto.includes('Conectar provedor'));
    assert.ok(texto.includes('Sincronizar'));
    assert.ok(texto.includes('ZYHFZA_589755'));
    assert.ok(texto.includes('Abrir Proxy-Seller'));
    assert.ok(texto.includes('Copiar cupom'));
    const linkInd = raiz.querySelector('[data-acao="abrir-indicacao-proxy-seller"]');
    assert.ok(linkInd, 'link de indicação Proxy-Seller presente');
    assert.equal(linkInd.getAttribute('href'), 'https://proxy-seller.com/?partner=5A2D908380C3456E');
    assert.equal(linkInd.getAttribute('target'), '_blank');
    assert.equal(linkInd.getAttribute('rel'), 'noopener noreferrer');
    assert.ok(texto.includes('Cloudflare WARP local'));
    assert.ok(texto.includes('http://127.0.0.1:41234'));
    assert.ok(chamadas.some((c) => c.url === '/api/v1/conexoes/proxies'));
    inst.destruir();
  });

  test('Copiar endpoint inline, modal Conexão (revelar/mascarar/fechar) e modal Exportar', async () => {
    instalarDomFalso();
    instalarStorage();
    const { estado } = await import('../crates/servico/web/ativos/js/estado.js');
    estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };

    const copiados = [];
    const navAntes = globalThis.navigator;
    Object.defineProperty(globalThis, 'navigator', {
      configurable: true,
      value: { clipboard: { writeText: async (t) => { copiados.push(String(t)); } } },
    });

    const blobsCriados = [];
    const urlCreateAntes = URL.createObjectURL;
    const urlRevokeAntes = URL.revokeObjectURL;
    URL.createObjectURL = (b) => { blobsCriados.push(b); return 'blob:teste-px'; };
    URL.revokeObjectURL = () => {};

    const chamadas = [];
    const senhaTeste = 'Seg!123@x';
    globalThis.fetch = async (url, init = {}) => {
      const u = String(url);
      const metodo = init.method || 'GET';
      chamadas.push({ metodo, url: u, headers: init.headers || {}, body: init.body });
      if (u === '/api/v1/conexoes/proxies' && metodo === 'GET') {
        return new Response(JSON.stringify({
          ok: true,
          proxies: [
            {
              id: 'px_1',
              slug: 'ps-isp-01',
              nome: 'Proxy-Seller ISP BR #1',
              protocolo: 'socks5h',
              host: '79.127.208.74',
              porta: 50101,
              usuario: 'usr_ps1',
              tem_auth: true,
              tem_senha: true,
              origem: 'provedor',
              regiao: 'São Paulo',
              pais: 'BR',
              habilitado: true,
              permitir_agentes: true,
              padrao: false,
              estado: 'conectado',
              ultimo_ip_saida: '177.88.99.10',
              ultima_latencia_ms: 42,
              provedor_meta: { tipo_externo: 'isp', porta_http: 50100, porta_socks: 50101, vence_texto: '2027-01-30' },
            },
          ],
          resumo: { total: 1, conectados: 1, degradados: 0, indisponiveis: 0, desligados: 0, liberados_agentes: 1, tuneis_ativos: 0, total_usos: 1 },
          provedores: [],
          provedores_suportados: [],
          warp: {},
          nos_proxy: [],
          tuneis_ativos: [],
          usos_recentes: [],
        }), { status: 200, headers: { 'Content-Type': 'application/json' } });
      }
      if (u === '/api/v1/conexoes/proxies/px_1/credenciais' && metodo === 'POST') {
        const authEnc = 'usr_ps1' + ':Seg%21123%40x';
        const urlSocks = `socks5h://${authEnc}@79.127.208.74:50101`;
        const urlHttp = `http://${authEnc}@79.127.208.74:50100`;
        return new Response(JSON.stringify({
          ok: true,
          proxy: {
            id: 'px_1',
            slug: 'ps-isp-01',
            nome: 'Proxy-Seller ISP BR #1',
            protocolo: 'socks5h',
            host: '79.127.208.74',
            porta: 50101,
            porta_http: 50100,
            porta_socks: 50101,
            usuario: 'usr_ps1',
            senha: senhaTeste,
            tem_senha: true,
            formatos: {
              url: urlSocks,
              url_http: urlHttp,
              url_socks5: urlSocks,
              host_porta: '79.127.208.74:50101',
              host_porta_auth: `79.127.208.74:50101:usr_ps1:${senhaTeste}`,
              auth_host_porta: `usr_ps1:${senhaTeste}@79.127.208.74:50101`,
              curl: `curl -x '${urlSocks}' https://api.ipify.org`,
            },
          },
        }), { status: 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store, private' } });
      }
      if (u === '/api/v1/conexoes/proxies/exportar' && metodo === 'POST') {
        const reqBody = JSON.parse(String(init.body || '{}'));
        return new Response(JSON.stringify({
          ok: true,
          formato: reqBody.formato || 'host_porta_auth',
          protocolo: reqBody.protocolo || 'padrao',
          inclui_senhas: !!reqBody.incluir_senhas,
          total: 1,
          nome_arquivo: reqBody.incluir_senhas ? 'proxies-corppane-com-senhas.csv' : 'proxies-corppane.txt',
          mime: reqBody.formato === 'csv' ? 'text/csv; charset=utf-8' : 'text/plain; charset=utf-8',
          conteudo: reqBody.incluir_senhas ? `79.127.208.74:50101:usr_ps1:${senhaTeste}` : '79.127.208.74:50101:usr_ps1',
        }), { status: 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store, private' } });
      }
      return new Response('{}', { status: 404 });
    };

    try {
      const { montarPainelProxies } = await import('../crates/servico/web/ativos/js/lazy/proxies-painel.js');
      const raiz = document.createElement('div');
      const inst = montarPainelProxies(raiz);
      await new Promise((r) => setTimeout(r, 30));

      // 1. Card mostra usuário, hint de portas HTTP/SOCKS e botão Copiar endpoint
      assert.ok(raiz.textContent.includes('usr_ps1'));
      assert.ok(raiz.textContent.includes('HTTP :50100 · SOCKS :50101'));
      const btCopEnd = raiz.querySelector('[data-acao="copiar-endpoint-proxy"]');
      assert.ok(btCopEnd);
      btCopEnd.dispatch('click');
      await new Promise((r) => setTimeout(r, 10));
      assert.equal(copiados.at(-1), '79.127.208.74:50101');

      // 2. Modal Conexão: abre, copia URL com senha sob demanda, mascara senha (incl. RFC 3986 %21), alterna Mostrar e limpa ao fechar
      const btCon = raiz.querySelector('[data-acao="ver-conexao-proxy"]');
      assert.ok(btCon);
      btCon.dispatch('click');
      const dlgCon = document.querySelector('dialog.px-dlg-conexao');
      assert.ok(dlgCon, 'modal de conexão aberto');
      assert.ok(dlgCon.textContent.includes('50100'));
      assert.ok(!dlgCon.textContent.includes(senhaTeste));

      const btCopUrl = dlgCon.querySelector('[data-acao="copiar-url-com-senha"]');
      assert.ok(btCopUrl);
      btCopUrl.dispatch('click');
      await new Promise((r) => setTimeout(r, 30));
      const urlEsp = `socks5h://${'usr_ps1' + ':Seg%21123%40x'}@79.127.208.74:50101`;
      assert.equal(copiados.at(-1), urlEsp);
      assert.ok(!dlgCon.textContent.includes(senhaTeste), 'senha mascarada por padrão');
      assert.ok(!dlgCon.textContent.includes('Seg%21123'), 'senha RFC-3986 também mascarada por padrão');

      const btMostrar = dlgCon.querySelector('[data-acao="alternar-mostrar-senha-proxy"]');
      assert.ok(btMostrar);
      btMostrar.dispatch('click');
      assert.ok(dlgCon.textContent.includes(senhaTeste), 'senha visível após clicar Mostrar');

      dlgCon.close();
      assert.equal(document.querySelector('dialog.px-dlg-conexao'), null);

      // 3. Modal Exportar: toggle de aviso de senhas, copiar e baixar arquivo
      const btExp = raiz.querySelector('[data-acao="exportar-proxies"]');
      assert.ok(btExp);
      btExp.dispatch('click');
      const dlgExp = document.querySelector('dialog.px-dlg-exportar');
      assert.ok(dlgExp, 'modal exportar aberto');

      const aviso = dlgExp.querySelector('[data-aviso-export-senhas]');
      const chkSenhas = dlgExp.querySelector('[data-campo="export-incluir-senhas"]');
      assert.equal(aviso.hidden, true);
      chkSenhas.checked = true;
      chkSenhas.dispatch('change');
      assert.equal(aviso.hidden, false);

      const btExpCopiar = dlgExp.querySelector('[data-acao="exportar-copiar"]');
      btExpCopiar.dispatch('click');
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(copiados.at(-1), `79.127.208.74:50101:usr_ps1:${senhaTeste}`);
      assert.equal(document.querySelector('dialog.px-dlg-exportar'), null, 'fecha após copiar');

      // Reabre para testar download Blob
      btExp.dispatch('click');
      const dlgExp2 = document.querySelector('dialog.px-dlg-exportar');
      const btBaixar = dlgExp2.querySelector('[data-acao="exportar-baixar"]');
      btBaixar.dispatch('click');
      await new Promise((r) => setTimeout(r, 30));
      assert.equal(blobsCriados.length, 1);
      assert.ok(chamadas.some((c) => c.url === '/api/v1/conexoes/proxies/exportar' && c.metodo === 'POST'));
      inst.destruir();
    } finally {
      Object.defineProperty(globalThis, 'navigator', { configurable: true, value: navAntes });
      URL.createObjectURL = urlCreateAntes;
      URL.revokeObjectURL = urlRevokeAntes;
    }
  });

  test('Auditoria estática proxies-painel.js e proxies.css (TW-16 / PS-C4 / C-33)', async () => {
    const { medirPacote, medirModulosLazy, auditar, semComentariosJs, WEB: WEB_MEDIR } = await import('./medir.mjs');
    const p = medirPacote(WEB_MEDIR);
    assert.ok(p.dentro, `Faixa 1 estourou: ${p.gzipKiB.toFixed(2)} KiB`);
    const lazy = medirModulosLazy(WEB_MEDIR);
    assert.ok(lazy.dentro);
    const modJs = lazy.arquivos.find((a) => a.arquivo === 'ativos/js/lazy/proxies-painel.js');
    const modCss = lazy.arquivos.find((a) => a.arquivo === 'ativos/css/lazy/proxies.css');
    assert.ok(modJs && modJs.dentro);
    assert.ok(modCss && modCss.dentro);
    const aud = auditar(WEB_MEDIR);
    assert.equal(aud.violacoes.length, 0);
    const js = semComentariosJs(fs.readFileSync(path.join(WEB, 'ativos/js/lazy/proxies-painel.js'), 'utf8'));
    const css = fs.readFileSync(path.join(WEB, 'ativos/css/lazy/proxies.css'), 'utf8');
    for (const bad of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval(', 'new Function', 'console.']) {
      assert.ok(!js.includes(bad), `proxies-painel.js não pode conter ${bad}`);
    }
    assert.ok(!/transition\s*:\s*all/i.test(css), 'proxies.css não pode usar transition: all');
    assert.ok(!/#[0-9a-f]{3,8}\b/i.test(css), 'proxies.css só pode usar tokens var(--...)');
  });
});
