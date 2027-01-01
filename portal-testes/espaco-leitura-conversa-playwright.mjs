#!/usr/bin/env node
// E2E Playwright medindo a área útil de leitura da resposta da IA (ANTES vs DEPOIS)
// no cenário exato de conversa delegada em sub-aba + dúvida recolhida + painel dividido (740x850),
// desktop (1280x800 claro/escuro) e celular (390x844).
//
// Uso: node portal-testes/espaco-leitura-conversa-playwright.mjs [pasta-prints]

import http from 'node:http';
import { readFile, mkdirSync } from 'node:fs';
import { execFileSync } from 'node:child_process';
import { join, extname, normalize, sep, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const RAIZ_REPO = fileURLToPath(new URL('..', import.meta.url));
const WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const TIPOS = {
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
};

const ARQS_MODIFICADOS = [
  'ativos/css/lazy/n3a-sessao-filhas.css',
  'ativos/js/lazy/n3a-sessao-filhas.js',
  'ativos/css/lazy/n3a-topo.css',
  'ativos/css/lazy/n3a.css',
  'ativos/css/lazy/conversa-simples.css',
];

function carregarOriginaisGit() {
  const mapa = new Map();
  for (const rel of ARQS_MODIFICADOS) {
    try {
      const buf = execFileSync('git', ['show', `HEAD:crates/servico/web/${rel}`], {
        cwd: RAIZ_REPO,
        maxBuffer: 10 * 1024 * 1024,
      });
      mapa.set(`/${rel}`, buf);
    } catch { /* fallback disco */ }
  }
  return mapa;
}

async function carregarPlaywright() {
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core'].filter(Boolean)) {
    try {
      const m = await import(nome);
      if (m && m.chromium) return m;
    } catch {}
  }
  const req = createRequire(import.meta.url);
  for (const nome of [process.env.PLAYWRIGHT_MODULE, 'playwright', 'playwright-core'].filter(Boolean)) {
    try {
      const m = req(nome);
      if (m && m.chromium) return m;
    } catch {}
  }
  throw new Error('Playwright não encontrado.');
}

const SESSAO_MAE = {
  sessao: 's-mae-espaco',
  titulo: 'Triagem De Suporte E Cobrança',
  estado: 'livre',
  agente: 'antigravity',
  modelo: 'gemini-4-neon',
  pasta: '/srv/trabalho',
  no: 'no-vps',
  dono: 'leo',
  funcionario: { slug: 'suporte-nota', nome: 'Suporte Nota' },
  contexto: { usado: 92000, janela: 1000000 },
  gasto: { total_usd: 0.69, origem_custo: 'estimado' },
  orq: { conversa_id: 105100 },
  equipe: {
    mae: null,
    resumo: { esperando: 1, trabalhando: 0, concluidos: 1 },
    delegados: [
      {
        sessao: 's-filha-devnota',
        tipo: 'repasse',
        papel: 'delegado',
        slug: 'dev-nota',
        nome: 'Dev Nota & notas.dev',
        estado: 'esperando',
        assunto: 'Nota: alinhamento ao dia 1º (Stripe) parece não gerar fatura proporcional no ciclo atual',
        agente: 'antigravity',
        modelo: 'gemini-4-neon',
        modo_classe: 'sem_permissao',
        nivel: 1,
      },
      {
        sessao: 's-filha-colega',
        tipo: 'subchat',
        papel: 'subchat',
        slug: null,
        nome: 'Colega',
        estado: 'concluido',
        assunto: 'Checagem de webhook',
        agente: 'claude',
        modelo: 'claude-sonnet-5-5',
        nivel: 1,
      },
    ],
  },
};

const SESSAO_FILHA = {
  sessao: 's-filha-devnota',
  titulo: 'Verificação de Cobrança Via Stripe e Alinhamento',
  estado: 'livre',
  agente: 'antigravity',
  modelo: 'gemini-4-neon',
  pasta: '/srv/trabalho/produtos/nota-do-afiliado',
  no: 'no-vps',
  dono: 'leo',
  modo: { id: 'sem_permissao', classe: 'sem_permissao' },
  funcionario: { slug: 'dev-nota', nome: 'Dev Nota & notas.dev' },
  contexto: { usado: 244000, janela: 1000000 },
  gasto: {
    total_usd: 4.67,
    origem_custo: 'estimado',
    por_turno: {
      t1: { modelo: 'gemini-4-neon', custo_usd: 0.42, origem_custo: 'estimado', tokens_cache_lida: 3838017, tokens_cache_gravada: 0 },
    },
  },
  orq: { conversa_id: 105190 },
  equipe: {
    mae: { sessao: 's-mae-espaco', titulo: 'Triagem De Suporte E Cobrança', slug: 'suporte-nota', nome: 'Suporte Nota' },
    delegados: [],
  },
};

const RESPOSTA_IA_LONGA = `Auditoria completa das 6 assinaturas com \`billing_cycle_anchor\` no dia 1º:

- \`sub_1Us0ydEqKLEc9aiHkgtQCOWP\` · alinhada · avancado (R$ 89) · \`murilosantos0622@gmail.com\` · MS NEGOCIOS DIGITAIS LTDA
- \`sub_1UiEcZEqKLEc9aiHngbcFgAZ\` · alinhada · pro (R$ 59) · \`safadaos765@gmail.com\` · ALEXSANDER LIMA SANTOS 48049935841
- \`sub_1Uf9abEqKLEc9aiH0012abCD\` · pendente fatura · pro (R$ 59) · \`financeiro@lojista-exemplo.com\` · LOJISTA EXEMPLO ME
- \`sub_1Ue8cdEqKLEc9aiH0034efGH\` · alinhada · avancado (R$ 89) · \`conta@afiliado-teste.com\` · AFILIADO TESTE LTDA
- \`sub_1Ud7efEqKLEc9aiH0056ijKL\` · pró-rata zerada · pro (R$ 59) · \`contato@parceiro-br.com\` · PARCEIRO BR ME

**Conclusão técnica:** o parâmetro \`proration_behavior: 'none'\` foi enviado ao alinhar o ciclo, suprimindo a fatura intermediária. Para gerar a cobrança proporcional no próximo ciclo basta alterar para \`create_prorations\`.

Posso abrir a branch com o ajuste e os testes de regressão agora?`;

const EVENTOS_FILHA = [
  {
    evento_id: 1,
    sessao: 's-filha-devnota',
    nome: 'turno.inicio',
    hora: '2027-01-01T06:20:00Z',
    turno: 't1',
    dados: { turno: 't1', origem: 'colega', pedido: { texto: 'Verifique todas as assinaturas alinhadas ao dia 1º no Stripe.' } },
  },
  ...Array.from({ length: 9 }, (_, i) => ({
    evento_id: 2 + i,
    sessao: 's-filha-devnota',
    nome: 'ferramenta',
    hora: '2027-01-01T06:20:10Z',
    turno: 't1',
    dados: {
      chamada: `fer-${i}`,
      tipo: 'ler',
      estado: 'concluida',
      titulo: `Ler arquivo ${i + 1}`,
      locais: [{ caminho: `produtos/nota-do-afiliado/src/billing-${i + 1}.ts` }],
    },
  })),
  {
    evento_id: 11,
    sessao: 's-filha-devnota',
    nome: 'mensagem.pedaco',
    hora: '2027-01-01T06:21:00Z',
    turno: 't1',
    dados: { de: 'agente', mensagem: 'm-1', texto: RESPOSTA_IA_LONGA },
  },
  {
    evento_id: 12,
    sessao: 's-filha-devnota',
    nome: 'turno.fim',
    hora: '2027-01-01T06:21:10Z',
    turno: 't1',
    dados: { turno: 't1', motivo: 'fim', tokens: { total: 244000, cache_lida: 3838017, cache_gravada: 0 } },
  },
];

const pagina = (modo, tema) => `<!DOCTYPE html><html lang="pt-BR" data-tema="${tema}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="stylesheet" href="/${modo}/ativos/app.css">
<style>html,body{margin:0;height:100%;overflow:hidden}#m{width:100%;height:100vh;height:100dvh}</style></head>
<body><main id="m" class="painel-conversa"></main>
<script type="module">
import { Conversa } from '/${modo}/ativos/js/conversa.js';
import { estado, emitir } from '/${modo}/ativos/js/estado.js';
estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
estado.areaAtiva = 'trabalho';
estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false }];
estado.sessoes.set('s-mae-espaco', ${JSON.stringify(SESSAO_MAE)});
estado.sessoes.set('s-filha-devnota', ${JSON.stringify(SESSAO_FILHA)});
estado.orqDuvidas = [{
  id: 103539,
  conversa_id: 105190,
  estado: 'aberta',
  pergunta: 'Devo ativar create_prorations para o ciclo do dia 1º?',
  opcoes: ['Sim, ativar', 'Manter sem pró-rata'],
}];
const raiz = document.getElementById('m');
estado.sessaoAberta = 's-mae-espaco';
const c = new Conversa('s-mae-espaco', raiz, { filhaInicial: 's-filha-devnota' });
window.conv = c;
await c.abrir();
await c.n3aFaz(() => {});
// Aguarda sub-aba filha montar e carregar eventos
await new Promise((r) => setTimeout(r, 350));
// Simula evento SSE de equipe chegando na raiz (reproduz bug real que vazava .conv-equipe-slot na filha!)
c.atualizarEquipe(true);
emitir('orq-estado', { duvidas: estado.orqDuvidas });
await new Promise((r) => setTimeout(r, 150));
// Simula usuário recolhendo a Dúvida #103539 para tentar ler a resposta da IA (como no screenshot do Leo!)
const btRec = document.querySelector('.n3a-filha-corpo .n3a-duvida-conv button[data-acao="recolher-duvida"]')
  || document.querySelector('.n3a-filha-corpo .n3a-duvida-conv .duv-cab-acoes button:last-child');
if (btRec && btRec.getAttribute('aria-expanded') === 'true') btRec.click();
await new Promise((r) => setTimeout(r, 200));
window.pronto = true;
</script></body></html>`;

function iniciarServidor(originaisGit) {
  const srv = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const p = u.pathname;
    const json = (status, obj) => {
      res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(obj));
    };

    if (p === '/antes' || p === '/depois') {
      const modo = p.slice(1);
      const tema = u.searchParams.get('tema') || 'claro';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(pagina(modo, tema));
    }
    if (p === '/api/v1/sessoes/s-mae-espaco') return json(200, { ok: true, sessao: SESSAO_MAE });
    if (p === '/api/v1/sessoes/s-filha-devnota') return json(200, { ok: true, sessao: SESSAO_FILHA });
    if (p === '/api/v1/sessoes/s-mae-espaco/eventos') return json(200, { ok: true, eventos: [], mais: false, seq_atual: 'g1:1' });
    if (p === '/api/v1/sessoes/s-filha-devnota/eventos') return json(200, { ok: true, eventos: EVENTOS_FILHA, mais: false, seq_atual: 'g1:12' });
    if (p.endsWith('/agentes')) {
      return json(200, {
        ok: true,
        agente_atual: 'antigravity',
        modelo_atual: 'gemini-4-neon',
        esforco_atual: 'xhigh',
        modo_canonico: 'sem_permissao',
        modo_efetivo: 'sem_permissao',
        provedores: [{
          agente: 'antigravity',
          nome: 'Antigravity',
          instalado: true,
          disponivel: true,
          modos_suportados: ['sem_permissao', 'aceita_edicoes'],
          modelos: [{ valor: 'gemini-4-neon', nome: 'gemini-4-neon', esforcos: ['high', 'xhigh'], esforco_padrao: 'xhigh' }],
        }],
      });
    }
    if (p.endsWith('/fluxo')) {
      res.writeHead(200, { 'Content-Type': 'text/event-stream; charset=utf-8', 'Cache-Control': 'no-cache' });
      res.write(': ok\n\n');
      return;
    }
    if (p.startsWith('/api/v1/')) return json(200, { ok: true, itens: [], provedores: [], comandos: [], permissoes: [] });

    const mAtivo = p.match(/^\/(antes|depois)(\/ativos\/.+)$/);
    if (mAtivo) {
      const modo = mAtivo[1];
      const relUrl = mAtivo[2];
      if (modo === 'antes' && originaisGit.has(relUrl)) {
        res.writeHead(200, { 'Content-Type': TIPOS[extname(relUrl)] || 'application/octet-stream' });
        return res.end(originaisGit.get(relUrl));
      }
      const rel = normalize(relUrl.slice(1)).replace(/^(\.\.(\/|\\|$))+/, '');
      const arq = resolve(WEB, rel);
      if (!arq.startsWith(resolve(WEB) + sep)) { res.writeHead(403); return res.end(); }
      return readFile(arq, (err, buf) => {
        if (err) { res.writeHead(404); return res.end('nao encontrado'); }
        res.writeHead(200, { 'Content-Type': TIPOS[extname(arq)] || 'application/octet-stream' });
        res.end(buf);
      });
    }
    res.writeHead(404);
    res.end();
  });
  return new Promise((ok) => srv.listen(0, '127.0.0.1', () => ok(srv)));
}

function assert(cond, msg) {
  if (!cond) throw new Error(`FALHA: ${msg}`);
}

async function medirCena(page) {
  return page.evaluate(() => {
    const hDe = (sel) => {
      const el = document.querySelector(sel);
      if (!el) return 0;
      const r = el.getBoundingClientRect();
      return Math.round(r.height);
    };
    const lt = document.querySelector('.n3a-filha-corpo .linha-tempo');
    const ltRect = lt ? lt.getBoundingClientRect() : { height: 0, top: 0, bottom: 0 };
    const equipeVis = hDe('#m > .conv-equipe-slot') > 0;
    const acessoVisiveis = [...document.querySelectorAll('[data-acesso-total="1"]')]
      .filter((el) => el.getBoundingClientRect().height > 0).length;
    const duvidaH = hDe('.n3a-filha-corpo .n3a-duvida-conv');
    const ferr = document.querySelector('.n3a-filha-corpo .n3a-comp-ferr')?.getBoundingClientRect();
    const aj = document.querySelector('.n3a-filha-corpo .comp-ajustes')?.getBoundingClientRect();
    const mesmaLinhaComp = Boolean(ferr && aj && ferr.height > 0 && aj.height > 0 && Math.abs(ferr.top - aj.top) < 12);
    const overflowX = document.documentElement.scrollWidth > document.documentElement.clientWidth;
    const styles = document.querySelectorAll('#m [style]').length;
    return {
      viewportH: window.innerHeight,
      leituraH: Math.round(ltRect.height),
      leituraPct: Math.round((ltRect.height / window.innerHeight) * 100),
      topoMaeH: hDe('#m > .conv-topo'),
      subAbasH: hDe('#m > .n3a-filhas-barra'),
      equipeVazouH: hDe('#m > .conv-equipe-slot'),
      subcabH: hDe('.n3a-filha-subcab'),
      topoFilhaH: hDe('.n3a-filha-corpo > .conv-topo'),
      barraCtxFilhaH: hDe('.n3a-filha-corpo > .n3a-barra'),
      rodapeFilhaH: hDe('.n3a-filha-corpo > .rodape'),
      equipeVis,
      acessoVisiveis,
      duvidaH,
      mesmaLinhaComp,
      overflowX,
      styles,
    };
  });
}

const pastaPrints = process.argv[2] ? resolve(process.argv[2]) : '';
if (pastaPrints) mkdirSync(pastaPrints, { recursive: true });

const originaisGit = carregarOriginaisGit();
const pw = await carregarPlaywright();
const srv = await iniciarServidor(originaisGit);
const base = `http://127.0.0.1:${srv.address().port}`;
const browser = await pw.chromium.launch({ headless: true });

try {
  const erros = [];
  const resumo = {};

  for (const cen of [
    { nome: 'painel-740-claro', w: 740, h: 850, tema: 'claro' },
    { nome: 'painel-740-escuro', w: 740, h: 850, tema: 'escuro' },
    { nome: 'desktop-1280-claro', w: 1280, h: 800, tema: 'claro' },
    { nome: 'mobile-390-claro', w: 390, h: 844, tema: 'claro', movel: true },
  ]) {
    const ctx = await browser.newContext({
      viewport: { width: cen.w, height: cen.h },
      deviceScaleFactor: 2,
      isMobile: !!cen.movel,
      hasTouch: !!cen.movel,
    });
    const page = await ctx.newPage();
    page.on('console', (m) => { if (m.type() === 'error') erros.push(`${cen.nome} console.error: ${m.text()}`); });
    page.on('pageerror', (e) => erros.push(`${cen.nome} pageerror: ${e.message}`));

    resumo[cen.nome] = {};
    for (const modo of ['antes', 'depois']) {
      await page.goto(`${base}/${modo}?tema=${cen.tema}`, { waitUntil: 'domcontentloaded' });
      await page.waitForFunction(() => window.pronto === true, null, { timeout: 10000 });
      const med = await medirCena(page);
      resumo[cen.nome][modo] = med;
      if (pastaPrints) {
        await page.screenshot({ path: join(pastaPrints, `${modo}-${cen.nome}.png`) });
      }
    }
    await ctx.close();
  }

  console.log(JSON.stringify(resumo, null, 2));

  // Asserts objetivos de ganho real e higiene
  const p740 = resumo['painel-740-claro'];
  const ganho740 = p740.depois.leituraH - p740.antes.leituraH;
  assert(!p740.depois.equipeVis, `faixa Equipe da raiz não pode vazar na filha (${p740.depois.equipeVazouH}px)`);
  assert(p740.depois.barraCtxFilhaH === 0, `barra Contexto redundante na filha deve ficar oculta sem alerta (${p740.depois.barraCtxFilhaH}px)`);
  assert(p740.depois.acessoVisiveis <= 1, `Acesso total visível não pode duplicar (${p740.depois.acessoVisiveis})`);
  assert(p740.depois.mesmaLinhaComp, 'ícones e seletores do compositor devem dividir a mesma linha em 740px');
  assert(ganho740 >= 200, `ganho em 740x850 insuficiente: +${ganho740}px (antes=${p740.antes.leituraH}px, depois=${p740.depois.leituraH}px)`);
  assert(p740.depois.leituraH >= 420, `área de leitura em 740x850 deve ser >= 420px (obtido=${p740.depois.leituraH}px)`);

  for (const [nome, par] of Object.entries(resumo)) {
    assert(!par.depois.overflowX, `${nome}: overflow horizontal detectado`);
    assert(par.depois.styles === 0, `${nome}: estilo inline detectado (${par.depois.styles})`);
    assert(par.depois.leituraH > par.antes.leituraH + 90, `${nome}: ganho esperado > 90px (antes=${par.antes.leituraH}, depois=${par.depois.leituraH})`);
  }

  assert(erros.length === 0, `erros no navegador:\n${erros.join('\n')}`);
  console.log(`OK: área de leitura 740x850 subiu de ${p740.antes.leituraH}px (${p740.antes.leituraPct}%) para ${p740.depois.leituraH}px (${p740.depois.leituraPct}%) — ganho de +${ganho740}px!`);
} finally {
  await browser.close();
  srv.close();
}
