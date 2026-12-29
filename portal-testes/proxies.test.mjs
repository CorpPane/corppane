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
