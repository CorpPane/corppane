#!/usr/bin/env node
// CorpPane Frente C (P1 UX/UI multi-agente + Verificar conta + quick-wins P2) · Prova real Playwright.
// Valida desktop (1440×900) e mobile (360×800, 390×844, 430×932) nos temas claro e escuro:
// - overflow-x === 0, 0 atributo style, 0 violações de CSP, 0 erros JS, alvos de toque >= 40 px (>= 36 px no cabeçalho)
// - Folha/modal filha sem desmontar principal nem perder scroll, "de <principal>", "Próxima que pede", ⤢ Abrir em aba, rascunho
// - Equipe nasce recolhida, pílula do topo abre/recolhe, cartões ricos com "2 de 5 · passo", agora_faz e estado "travada"
// - Cartão "Verificar a conta ↗" + "Já verifiquei" + "Continuar com outra" (POST /verificacao, nunca SSE url_verificacao)
// - "Desfazer" de 3 s em dúvida de clique único (cancela sem POST) e zero Desfazer em permissão
// - Caminho de arquivo curto na prosa (title completo, clique copia completo, .permissao / .bloco-fer / pre intactos)
// - Cache-busting ?v= em imagens no VisualizadorArquivo e Markdown
// R2:
// - conta.estado chega pelo fluxo GLOBAL (aviso efêmero, a conversa em dados.sessao e dados.sessao_id): (a) o
//   cartão aparece na conversa aberta, (b) aviso idêntico repetido não duplica, (c) verificacao_pendente:false
//   retira; o mesmo na folha filha
// - Estado durável (contrato): o retrato da sessão não guarda o aviso; recarregar a página repõe o cartão
//   pela conta da conversa (GET /api/v1/sessoes/{s}/conta, conta.estado_conta); o fluxo global que cai e volta
//   faz a tela conferir de novo (tira o cartão cujo `false` se perdeu); e "Já verifiquei" confere a conta depois
//   do POST: segue pendente → o cartão fica e diz; saiu da verificação → o cartão sai sem aviso e sem recarregar
// - "Continuar com outra" (GET/PUT /api/v1/sessoes/{s}/conta): no meio do turno o diálogo diz que a conta não
//   troca agora (o servidor recusa com 409 conta.troca_em_turno); com o turno terminado ele começa em outra conta
//   que dá, a conta em verificação fica fora da escolha com o motivo, e a troca tira o cartão da conta que saiu
// - Desfazer de 3 s: fechar a conversa ou trocar de filha com a contagem aberta dispara o POST na hora
// - Caminho curto: rota de API (/api/v1/...) fica inteira na prosa
// - Cabeçalho com a equipe RECOLHIDA (antes de qualquer clique na pílula e depois de recarregar): título, pílula e
//   estado cabem inteiros na linha do topo (a pílula virou botão e o cabeçalho do celular cortava 7,5 px)
//
// Uso: node portal-testes/corppane-p1-p2-playwright.mjs [--saida /tmp/corppane-p1-p2-prints]

import { mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { createRequire } from 'node:module';
import { criarServidorN3a } from './n3a-servidor.mjs';

const argv = process.argv.slice(2);
const argDe = (n) => { const i = argv.indexOf(n); return i >= 0 ? argv[i + 1] : undefined; };
const SAIDA = argDe('--saida') || '/tmp/corppane-p1-p2-prints';
mkdirSync(SAIDA, { recursive: true });

async function carregarPlaywright() {
  try {
    const m = await import('playwright');
    if (m.chromium) return m;
  } catch { /* fallback require */ }
  return createRequire(import.meta.url)('playwright');
}

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
let falhas = 0;
let total = 0;
function conferir(ok, msg) {
  total++;
  if (!ok) falhas++;
  process.stdout.write(`${ok ? 'ok  ' : 'FALHA'} ${msg}\n`);
}

// Estende o simulado com rotas /verificacao e /verificacao-concluida e dados P1/P2
const sim = criarServidorN3a();
const baseReq = sim.servidor.listeners('request')[0];
sim.servidor.removeAllListeners('request');
const chamadasVerif = [];
// "Já verifiquei": o que a conferência do servidor acha da conta ('segue' pendente ou 'ok')
let conferenciaDaConta = 'ok';

const eqFrenteB = {
  mae: null,
  delegados: [
    {
      sessao: 's-eq-front', slug: 'front-ui', nome: 'Frontend', tipo: 'repasse', papel: 'delegado',
      estado: 'trabalhando', superada: false, parecer: '', assunto: 'UX multi-agente',
      plano_passo: 2, plano_total: 5, plano_titulo: 'Folha de conversa filha',
      agora_faz: 'Ajustando contraste claro/escuro na folha mobile 360px em /srv/exemplo/areas/trabalho',
      cobrancas: 0, mae_titulo: 'CorpPane Frente C', nivel: 1,
      criado_em: '2026-12-08T19:00:00Z', atualizado_em: '2026-12-08T19:55:00Z',
    },
    {
      sessao: 's-eq-sub2', slug: 'rev-codigo', nome: 'Revisor', tipo: 'revisao', papel: 'revisor',
      estado: 'travada', superada: false, parecer: '', assunto: 'Revisão cross-model',
      plano_passo: 4, plano_total: 4, plano_titulo: 'Esperando decisão do dono',
      agora_faz: 'Aguardando confirmação sobre allowlist de host',
      cobrancas: 2, mae_titulo: 'CorpPane Frente C', nivel: 1,
      criado_em: '2026-12-08T19:05:00Z', atualizado_em: '2026-12-08T19:56:00Z',
    },
    {
      sessao: 's-eq-ok', slug: 'dev-infra', nome: 'Infra', tipo: 'repasse', papel: 'delegado',
      estado: 'esperando', superada: false, parecer: '', assunto: 'Contrato SSE',
      plano_passo: 3, plano_total: 4, plano_titulo: 'Aguardando aprovação final',
      agora_faz: 'Pronto para validar payload da conta',
      cobrancas: 1, mae_titulo: 'CorpPane Frente C', nivel: 1,
      criado_em: '2026-12-08T19:10:00Z', atualizado_em: '2026-12-08T19:57:00Z',
    },
  ],
};

function interceptarRespostaJson(res, transformar) {
  const chunks = [];
  const origWrite = res.write.bind(res);
  const origEnd = res.end.bind(res);
  const origWriteHead = res.writeHead.bind(res);
  let status = 200;
  let headers = {};
  res.writeHead = (st, h) => {
    status = st;
    headers = { ...(h || {}) };
    return res;
  };
  res.write = (c) => {
    chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    return true;
  };
  res.end = (c) => {
    if (c) chunks.push(Buffer.isBuffer(c) ? c : Buffer.from(c));
    const bruto = Buffer.concat(chunks).toString('utf8');
    let out = bruto;
    try {
      const obj = JSON.parse(bruto);
      out = JSON.stringify(transformar(obj));
    } catch { /* mantém */ }
    const buf = Buffer.from(out);
    delete headers['Content-Length'];
    delete headers['content-length'];
    headers['Content-Length'] = buf.length;
    origWriteHead(status, headers);
    return origEnd(buf);
  };
}

sim.servidor.on('request', async (req, res) => {
  const u = new URL(req.url, 'http://127.0.0.1');
  if (req.method === 'POST' && /^\/api\/v1\/config\/agentes\/contas\/[^/]+\/verificacao$/.test(u.pathname)) {
    chamadasVerif.push({ rota: u.pathname, metodo: req.method });
    const b = Buffer.from(JSON.stringify({
      ok: true,
      conta_id: 'ct_demo',
      no_id: 'no-1',
      host_verificacao: 'claude.ai',
      url_verificacao: 'https://claude.ai/verify?ok=1',
    }));
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': b.length, 'Cache-Control': 'no-store' });
    res.end(b);
    return;
  }
  if (req.method === 'POST' && /^\/api\/v1\/config\/agentes\/contas\/[^/]+\/verificacao-concluida$/.test(u.pathname)) {
    chamadasVerif.push({ rota: u.pathname, metodo: req.method });
    // como o servidor (agentes_rotas.rs, verificacao_concluida): confere a conta no nó antes de responder 202 e
    // NÃO manda o aviso `verificacao_pendente: false`; quem diz o resultado é o estado durável da conta
    const contaId = decodeURIComponent(u.pathname.split('/').at(-2));
    if (conferenciaDaConta === 'ok') sim.mundo.contasEmVerificacao.delete(contaId);
    const b = Buffer.from(JSON.stringify({ ok: true, conta_id: contaId, no_id: 'no-1', confirmar_desbloqueio: true }));
    res.writeHead(202, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': b.length, 'Cache-Control': 'no-store' });
    res.end(b);
    return;
  }
  if (req.method === 'GET' && u.pathname === '/api/v1/por-ti/duvidas') {
    const b = Buffer.from(JSON.stringify({
      duvidas: [{
        id: 'd-p2-1',
        titulo: 'Subir a Frente C agora?',
        pergunta: 'Quer aplicar o lote no ambiente de validação?',
        agente: 'chefe',
        opcoes: [{ id: 'sim', rotulo: 'Aprovar lote' }, { id: 'nao', rotulo: 'Esperar revisão' }],
        criado_em: new Date().toISOString(),
        respondida: false,
      }],
    }));
    res.writeHead(200, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': b.length, 'Cache-Control': 'no-store' });
    res.end(b);
    return;
  }
  if (req.method === 'GET' && u.pathname === '/api/v1/sessoes/s-eq-mae') {
    interceptarRespostaJson(res, (obj) => {
      const s = obj && (obj.sessao || obj);
      if (s && typeof s === 'object') s.equipe = eqFrenteB;
      return obj;
    });
  } else if (req.method === 'GET' && u.pathname === '/api/v1/sessoes') {
    interceptarRespostaJson(res, (obj) => {
      const lista = obj && Array.isArray(obj.sessoes) ? obj.sessoes : [];
      for (const s of lista) if (s && s.sessao === 's-eq-mae') s.equipe = eqFrenteB;
      return obj;
    });
  }
  return baseReq(req, res);
});

const alvo = await sim.escutar(0, '127.0.0.1');
const senha = sim.credenciais.senha;

// Semeia o cenário multi_agente oficial no simulado
const rCen = await fetch(`${alvo}/_sim/cenario`, {
  method: 'POST',
  headers: { 'Content-Type': 'application/json' },
  body: JSON.stringify({ nome: 'multi_agente' }),
});
conferir(rCen.ok, 'cenário multi_agente semeado no simulado');
const { chromium } = await carregarPlaywright();
const navegador = await chromium.launch();

async function abrirCtx(largura, altura, tema) {
  const movel = largura <= 430;
  const ctx = await navegador.newContext({
    baseURL: alvo,
    viewport: { width: largura, height: altura },
    colorScheme: tema === 'escuro' ? 'dark' : 'light',
    hasTouch: movel,
    isMobile: movel,
    permissions: ['clipboard-read', 'clipboard-write'],
  });
  const page = await ctx.newPage();
  const csp = [];
  const erros = [];
  await page.exposeFunction('__cspP1', (v) => csp.push(v));
  await page.addInitScript(() => {
    window.__abertos = [];
    window.open = (u, t, f) => {
      window.__abertos.push([u, t, f]);
      return null;
    };
    document.addEventListener('securitypolicyviolation', (e) => {
      try { window.__cspP1({ diretiva: e.violatedDirective, bloqueado: e.blockedURI }); } catch { /* */ }
    }, true);
  });
  page.on('pageerror', (e) => erros.push(String(e && e.message)));
  return { ctx, page, csp, erros };
}

async function entrar(page, tema) {
  await page.goto('/');
  const form = page.locator('#acesso:not([hidden]) form[aria-label="Entrar com conta"]');
  await form.waitFor({ timeout: 15000 });
  await form.locator('input[name="pessoa"]').fill('ana');
  await form.locator('input[name="senha"]').fill(senha);
  await form.locator('button[type="submit"]').click();
  await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
  await page.evaluate((t) => {
    document.documentElement.setAttribute('data-tema', t);
  }, tema);
}

async function evento(sessao, nome, dados) {
  const r = await fetch(`${alvo}/_sim/evento`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sessao, nome, dados }),
  });
  return r.ok;
}

/**
 * Aviso efêmero conta.estado no fluxo global, como o servidor manda (sem evento_id; a conversa em dados.sessao e
 * dados.sessao_id). `calado`: só o estado durável da conta muda, o aviso não sai (o que se perde numa queda do fluxo).
 */
async function avisoConta(sessao, dados, { calado = false } = {}) {
  const r = await fetch(`${alvo}/_sim/aviso-conta`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ sessao, dados, calado }),
  });
  return r.ok;
}
/** Quantas vezes a tela leu o estado durável da conta da conversa (GET /api/v1/sessoes/{s}/conta). */
async function idasConta(sessao) {
  const { registro } = await (await fetch(`${alvo}/_n3a/registro`)).json();
  return registro.filter((r) => r.metodo === 'GET' && r.caminho === `/api/v1/sessoes/${sessao}/conta`).length;
}
const CONTA_DEMO = { conta_id: 'ct_demo', perfil: 'claude-padrao', provedor: 'anthropic' };
// url_verificacao no aviso é hostil de propósito: a tela nunca a usa (TC10-24 / EP12-04)
const pendente = (extra = {}) => ({ ...CONTA_DEMO, verificacao_pendente: true, host_verificacao: 'claude.ai', url_verificacao: 'https://evil-sse.invalid/nao-usar', ...extra });
const resolvida = (extra = {}) => ({ ...CONTA_DEMO, verificacao_pendente: false, host_verificacao: null, ...extra });
const contarVerif = (page, raiz) => page.locator(`${raiz} .n3a-verif`).count();
/** Diálogo "Conta desta conversa" (W-78), que o Continuar com outra do cartão abre. */
const dlgConta = (page) => page.locator('dialog.n3a-dlg-conta');
/** Abre o diálogo pelo Continuar com outra do cartão e lê o que ele oferece (e se cabe na tela). */
async function abrirDlgConta(page) {
  await page.locator('#conversa .n3a-verif [data-acao="continuar-outra"]').click();
  await dlgConta(page).locator('select').waitFor({ timeout: 5000 });
  return dlgConta(page).evaluate((d) => {
    const sel = d.querySelector('select');
    const r = d.getBoundingClientRect();
    const rs = sel.getBoundingClientRect();
    const m = d.querySelector('[data-motivo]');
    return {
      valor: sel.value,
      desligado: sel.disabled,
      opcoes: [...sel.options].map((o) => [o.value, o.disabled, o.textContent]),
      trocarDesligado: d.querySelector('[data-acao="conta-trocar"]').disabled,
      motivo: m ? m.textContent : '',
      cabe: r.left >= -0.5 && r.right <= window.innerWidth + 0.5 && rs.left >= r.left - 0.5 && rs.right <= r.right + 0.5,
    };
  });
}
/** Fecha o diálogo da conta sem trocar; devolve se ele saiu da página. */
async function fecharDlgConta(page) {
  await dlgConta(page).locator('.dlg-rodape .botao', { hasText: 'Fechar' }).click();
  await dlgConta(page).waitFor({ state: 'detached', timeout: 3000 }).catch(() => null);
  return (await dlgConta(page).count()) === 0;
}
/**
 * Estado da conversa principal. O cenário a deixa `rodando` (turno em andamento), e no meio do turno a conta não
 * troca: o servidor recusa (409 conta.troca_em_turno) e o diálogo diz. `livre` é o turno terminado. Espera o
 * cabeçalho da conversa mostrar o estado novo, que é quando a tela já sabe dele.
 */
async function estadoDaPrincipal(page, estado) {
  await evento('s-eq-mae', 'sessao.estado', { estado });
  await page.locator(`#conversa .conv-sub .led.estado-${estado}`).waitFor({ timeout: 5000 });
}
async function semVerif(page, raiz, limiteMs = 5000) {
  await page.locator(`${raiz} .n3a-verif`).first().waitFor({ state: 'detached', timeout: limiteMs }).catch(() => null);
  return (await contarVerif(page, raiz)) === 0;
}

/** Espera o POST da resposta no registro do simulado; devolve o instante em que foi visto (0 se não veio). */
async function esperarResposta(sessao, pergunta, limiteMs = 2500) {
  const t0 = Date.now();
  const caminho = `/api/v1/sessoes/${sessao}/perguntas/${pergunta}/responder`;
  while (Date.now() - t0 < limiteMs) {
    const { registro } = await (await fetch(`${alvo}/_n3a/registro`)).json();
    if (registro.some((r) => r.metodo === 'POST' && r.caminho === caminho)) return Date.now();
    await esperar(40);
  }
  return 0;
}

/** Pergunta de clique único na conversa `raiz`, já com a 1ª opção marcada; devolve o cartão. */
async function porPergunta(page, raiz, sessao, pergunta) {
  await evento(sessao, 'pergunta.pedida', {
    pergunta,
    titulo: 'Seguir com o lote?',
    tipo: 'escolha_unica',
    opcoes: [{ id: 'sim', rotulo: 'Seguir' }, { id: 'nao', rotulo: 'Esperar' }],
    obrigatoria: true,
  });
  const cartao = page.locator(`${raiz} .n3a-perg[data-pergunta="${pergunta}"]`);
  await cartao.waitFor({ timeout: 8000 });
  await cartao.locator('.n3a-perg-op').first().click();
  // o toque marca a opção: se a tela se mexe entre o apertar e o soltar, o clique cai fora do alvo e ela fica em branco
  if (!(await cartao.locator('input').first().isChecked())) {
    throw new Error(`${pergunta}: o toque na opção não marcou a opção (a tela se mexeu debaixo do toque?)`);
  }
  return cartao;
}
/** Toca em Responder (abre a contagem do Desfazer) e devolve o instante do toque. */
async function tocarResponder(cartao) {
  const t = Date.now();
  await cartao.locator('[data-acao="perg-responder"]').click();
  await cartao.locator('[data-acao="desfazer-resposta"]').waitFor({ timeout: 2000 });
  return t;
}
async function postsDaPergunta(sessao, pergunta) {
  const { registro } = await (await fetch(`${alvo}/_n3a/registro`)).json();
  return registro.filter((r) => r.metodo === 'POST' && r.caminho === `/api/v1/sessoes/${sessao}/perguntas/${pergunta}/responder`).length;
}

// Cabeçalho da conversa com a equipe recolhida: o bloco do título (título + pílula da equipe + estado) cabe
// inteiro na linha do topo. A pílula é botão (alvo de toque); o CSS dela vem com o da conversa (n3a.css), não
// com o da folha, que só carrega quando a faixa abre.
async function conferirCabecalho(page, rotulo) {
  await page.waitForFunction(() => {
    const l = document.getElementById('css-lazy-n3a');
    return !!(l && l.sheet);
  }, null, { timeout: 8000 }).catch(() => null);
  const m = await page.evaluate(() => {
    const c = document.getElementById('conversa');
    const cx = (sel) => {
      const el = c.querySelector(sel);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { t: Math.round(r.top * 10) / 10, b: Math.round(r.bottom * 10) / 10 };
    };
    const painel = c.querySelector('.ma-equipe-painel');
    return {
      modo: painel ? painel.getAttribute('data-ma-modo') : null,
      linha: cx('.conv-linha'),
      id: cx('.conv-id'),
      sub: cx('.conv-sub'),
      badge: cx('button.ma-cab-badge:not([hidden])'),
    };
  });
  const cabe = (x) => !!(x && m.linha && x.t >= m.linha.t - 0.5 && x.b <= m.linha.b + 0.5);
  const medido = `linha ${m.linha ? `${m.linha.t}..${m.linha.b}` : '?'}, bloco ${m.id ? `${m.id.t}..${m.id.b}` : '?'}, pílula ${m.badge ? `${m.badge.t}..${m.badge.b}` : '?'}`;
  conferir(m.modo === 'recolhida', `${rotulo}: equipe recolhida ao medir o cabeçalho (${m.modo})`);
  conferir(cabe(m.id) && cabe(m.sub) && cabe(m.badge), `${rotulo}: título, pílula e estado inteiros na linha do topo (${medido})`);
}

async function medirLayout(page, rotulo, movel) {
  const m = await page.evaluate((ehMovel) => {
    const doc = document.documentElement;
    const overflow = Math.max(0, doc.scrollWidth - window.innerWidth);
    const comStyleEls = [...document.querySelectorAll('[style]')].map((el) => `${el.tagName}.${el.className}(${el.getAttribute('style')})`);
    const comStyle = comStyleEls.length;
    const pequenos = [];
    const sel = '.n3a-folha-acoes .botao, .n3a-folha-origem, .n3a-verif-acoes .botao, .n3a-desfazer-bt, .n3a-eq-card';
    for (const el of document.querySelectorAll(sel)) {
      const r = el.getBoundingClientRect();
      if (!r.width || !r.height || el.closest('[hidden]')) continue;
      const minH = ehMovel ? 39.5 : 35.5;
      if (r.height < minH) pequenos.push(`${el.getAttribute('data-acao') || el.className}:${Math.round(r.height)}px`);
    }
    const badge = document.querySelector('#conversa button.ma-cab-badge:not([hidden])');
    const badgeH = badge ? Math.round(badge.getBoundingClientRect().height) : null;
    return { overflow, comStyle, comStyleEls, pequenos, badgeH };
  }, movel);
  conferir(m.overflow === 0, `${rotulo}: overflow-x === 0 (medido: ${m.overflow})`);
  conferir(m.comStyle === 0, `${rotulo}: 0 atributo style inline${m.comStyle ? ` (${m.comStyleEls.join(', ')})` : ''}`);
  if (movel) {
    conferir(m.pequenos.length === 0, `${rotulo}: alvos novos >= 40 px (${m.pequenos.join(', ') || 'ok'})`);
    if (m.badgeH !== null) conferir(m.badgeH >= 36, `${rotulo}: pílula topo >= 36 px (${m.badgeH}px)`);
  }
  return m;
}

// Injeta prosa longa na sessão s-eq-mae: caminhos de arquivo (encurtam) e rotas de API (ficam inteiras).
// O conta.estado NÃO entra como evento da sessão: vai pelo fluxo global, dentro de cada contexto (avisoConta).
await evento('s-eq-mae', 'mensagem.pedaco', {
  de: 'agente',
  mensagem: 'm-p2-cam',
  texto: 'Revisei `/srv/exemplo/areas/trabalho/crates/servico/web/ativos/js/lazy/n3a-conversa.js:42`, `/srv/exemplo/areas/trabalho/apps/alpha/src/index.ts` e `/srv/exemplo/areas/trabalho/apps/beta/src/index.ts`. A rota `/api/v1/sessoes/{id}/equipe` e a `/api/v1/config/agentes` ficam em `/srv/exemplo/areas/trabalho/crates/servico/src/equipe.rs`.\n\n```\n/srv/exemplo/areas/trabalho/bloco/pre/nao-encurta.rs\n```',
});

// Matriz obrigatória: desktop 1440 + mobile 360, 390, 430 × claro e escuro
const MATRIZ = [
  [1440, 900, 'claro', true],
  [1440, 900, 'escuro', true],
  [360, 800, 'claro', true],
  [360, 800, 'escuro', true],
  [390, 844, 'claro', false],
  [390, 844, 'escuro', false],
  [430, 932, 'claro', false],
  [430, 932, 'escuro', false],
];

for (const [w, h, tema, tirarPrint] of MATRIZ) {
  const rot = `${w}x${h}-${tema}`;
  const movel = w <= 430;
  const { ctx, page, csp, erros } = await abrirCtx(w, h, tema);
  try {
    await entrar(page, tema);
    await page.goto('/conversas');
    await page.locator('#vista-conversas .cartao-sessao[data-sessao="s-eq-mae"]').waitFor({ timeout: 10000 });
    await page.locator('#vista-conversas .cartao-sessao[data-sessao="s-eq-mae"]').click();
    await page.locator('#conversa:not([hidden]) .ma-equipe-painel').waitFor({ timeout: 8000 });
    await esperar(250);

    // 2. Equipe nasce recolhida e pílula do topo abre/recolhe
    const modoIni = await page.locator('#conversa .ma-equipe-painel').getAttribute('data-ma-modo');
    conferir(modoIni === 'recolhida', `${rot}: faixa de equipe nasce recolhida (${modoIni})`);
    await conferirCabecalho(page, `${rot} [cabeçalho, equipe recolhida]`);

    await page.locator('#conversa button.ma-cab-badge').click();
    await page.locator('#conversa .n3a-eq-card').first().waitFor({ timeout: 5000 });
    const modoAberto = await page.locator('#conversa .ma-equipe-painel').getAttribute('data-ma-modo');
    conferir(modoAberto === 'padrao', `${rot}: clique na pílula do topo abre equipe (${modoAberto})`);

    const cardTexts = await page.locator('#conversa .n3a-eq-card').allInnerTexts();
    conferir(cardTexts.some((t) => /2 de 5 · Folha de conversa filha/.test(t)), `${rot}: cartão rico exibe progresso estruturado`);
    conferir(cardTexts.some((t) => /Travada/.test(t) && /2 cobranças/.test(t)), `${rot}: cartão rico exibe estado travada + cobranças`);

    // 3. conta.estado pelo fluxo global: (a) o cartão Verificar a conta ↗ aparece na conversa aberta
    conferir(await contarVerif(page, '#conversa') === 0, `${rot}: sem aviso de conta, nenhum cartão de verificação`);
    await avisoConta('s-eq-mae', pendente());
    await page.locator('#conversa .n3a-verif').first().waitFor({ timeout: 5000 });
    conferir(await contarVerif(page, '#conversa') === 1, `${rot}: (a) aviso global conta.estado põe o cartão na conversa aberta`);
    // (b) o mesmo aviso de novo, duas vezes: continua um cartão só
    await avisoConta('s-eq-mae', pendente());
    await avisoConta('s-eq-mae', pendente());
    await esperar(350);
    conferir(await contarVerif(page, '#conversa') === 1, `${rot}: (b) aviso idêntico repetido não duplica o cartão (${await contarVerif(page, '#conversa')})`);
    const temTrio = await page.evaluate(() => {
      const v = document.querySelector('#conversa .n3a-verif');
      if (!v) return false;
      return !!(v.querySelector('[data-acao="verificar-conta"]')
        && v.querySelector('[data-acao="verificacao-concluida"]')
        && v.querySelector('[data-acao="continuar-outra"]'));
    });
    conferir(temTrio, `${rot}: trio Verificar a conta ↗ / Já verifiquei / Continuar com outra presente`);

    // 5. Caminhos curtos na prosa + pre intacto
    await page.locator('#conversa .prosa code.n3a-cam-curto').first().waitFor({ timeout: 5000 });
    const camCheck = await page.evaluate(() => {
      const curtos = [...document.querySelectorAll('#conversa .prosa code.n3a-cam-curto')].map((el) => ({
        txt: el.textContent,
        title: el.getAttribute('title'),
      }));
      const preCode = document.querySelector('#conversa .prosa pre code');
      return { curtos, preTxt: preCode ? preCode.textContent : '' };
    });
    conferir(camCheck.curtos.some((x) => x.txt === 'n3a-conversa.js:42' && x.title.endsWith('/n3a-conversa.js:42')), `${rot}: caminho longo encurtado na prosa com title completo`);
    conferir(camCheck.curtos.some((x) => x.txt === 'alpha/src/index.ts') && camCheck.curtos.some((x) => x.txt === 'beta/src/index.ts'), `${rot}: caminhos ambíguos desambiguados (pasta/arquivo)`);
    conferir(camCheck.preTxt.includes('/srv/exemplo/areas/trabalho/bloco/pre/nao-encurta.rs'), `${rot}: <pre><code> nunca encurtado`);
    const rotas = await page.evaluate(() => [...document.querySelectorAll('#conversa .prosa code')]
      .filter((el) => (el.getAttribute('data-caminho-completo') || el.textContent).startsWith('/api/'))
      .map((el) => ({ txt: el.textContent, curto: el.classList.contains('n3a-cam-curto') })));
    conferir(rotas.length === 2 && rotas.every((x) => !x.curto) && rotas.some((x) => x.txt === '/api/v1/sessoes/{id}/equipe') && rotas.some((x) => x.txt === '/api/v1/config/agentes'),
      `${rot}: rotas /api/v1/... ficam inteiras na prosa (${JSON.stringify(rotas)})`);
    conferir(camCheck.curtos.some((x) => x.txt === 'equipe.rs' && x.title === '/srv/exemplo/areas/trabalho/crates/servico/src/equipe.rs'), `${rot}: arquivo equipe.rs segue encurtado`);

    await medirLayout(page, `${rot} [principal+equipe+verif]`, movel);
    if (tirarPrint) {
      await page.screenshot({ path: join(SAIDA, `p1-principal-${rot}.png`), fullPage: false, caret: 'initial' });
    }

    // Testa clique em Verificar a conta ↗ no 1440 claro
    if (w === 1440 && tema === 'claro') {
      chamadasVerif.length = 0;
      await page.locator('#conversa [data-acao="verificar-conta"]').first().click();
      await esperar(300);
      const abertos = await page.evaluate(() => window.__abertos);
      conferir(chamadasVerif.some((c) => c.rota.endsWith('/verificacao')), `${rot}: Verificar a conta chamou POST /verificacao`);
      conferir(abertos.length === 1 && abertos[0][0] === 'https://claude.ai/verify?ok=1', `${rot}: abriu URL validada do servidor (nunca do SSE)`);
    }

    // 1. Scroll da principal + abrir folha de conversa filha sem desmontar a principal
    const scrollAntes = await page.evaluate(() => {
      const lt = document.querySelector('#conversa .linha-tempo');
      if (!lt) return 0;
      lt.scrollTop = 120;
      return lt.scrollTop;
    });
    await page.locator('#conversa .n3a-eq-card[data-abrir-sessao="s-eq-front"]').click();
    await page.locator('#folha-conversa-filha').waitFor({ timeout: 5000 });
    await esperar(250);

    const folhaMetricas = await page.evaluate(() => {
      const f = document.getElementById('folha-conversa-filha');
      const r = f.getBoundingClientRect();
      const cs = getComputedStyle(f);
      const mae = document.getElementById('conversa');
      const lt = mae && mae.querySelector('.linha-tempo');
      return {
        zIndex: Number(cs.zIndex) || 0,
        w: Math.round(r.width),
        h: Math.round(r.height),
        vw: window.innerWidth,
        vh: window.innerHeight,
        maeConectada: !!(mae && mae.isConnected && !mae.hidden),
        scrollMae: lt ? lt.scrollTop : -1,
        origemTxt: f.querySelector('.n3a-folha-origem')?.textContent || '',
      };
    });
    conferir(folhaMetricas.maeConectada, `${rot}: principal segue montada atrás da folha`);
    conferir(folhaMetricas.scrollMae === scrollAntes, `${rot}: scroll da principal preservado (${folhaMetricas.scrollMae} === ${scrollAntes})`);
    conferir(folhaMetricas.zIndex > 60, `${rot}: folha z-index > 60 (${folhaMetricas.zIndex})`);
    conferir(/de CorpPane Frente C/.test(folhaMetricas.origemTxt), `${rot}: etiqueta "de <principal>" (${folhaMetricas.origemTxt})`);
    if (movel) {
      conferir(folhaMetricas.w >= w - 1 && folhaMetricas.h >= h - 1, `${rot}: mobile sheet full-screen (${folhaMetricas.w}×${folhaMetricas.h} em ${w}×${h})`);
    } else {
      conferir(folhaMetricas.w >= 700 && folhaMetricas.w < w, `${rot}: desktop modal largo (${folhaMetricas.w}px)`);
    }

    await medirLayout(page, `${rot} [folha-filha]`, movel);
    if (tirarPrint) {
      await page.screenshot({ path: join(SAIDA, `p1-folha-${rot}.png`), fullPage: false, caret: 'initial' });
    }

    // 3b. aviso da conta da filha com a folha aberta: cartão na folha, a principal não muda
    await avisoConta('s-eq-front', pendente({ conta_id: 'ct_filha' }));
    await page.locator('#folha-conversa-filha .n3a-verif').first().waitFor({ timeout: 5000 });
    await avisoConta('s-eq-front', pendente({ conta_id: 'ct_filha' }));
    await esperar(300);
    conferir(await contarVerif(page, '#folha-conversa-filha') === 1 && await contarVerif(page, '#conversa') === 1,
      `${rot}: aviso da filha põe UM cartão na folha e não mexe na principal`);
    await medirLayout(page, `${rot} [folha-filha+verif]`, movel);
    if (tirarPrint) {
      await page.screenshot({ path: join(SAIDA, `r2-folha-verif-${rot}.png`), fullPage: false, caret: 'initial' });
    }
    await avisoConta('s-eq-front', resolvida({ conta_id: 'ct_filha' }));
    conferir(await semVerif(page, '#folha-conversa-filha') && await contarVerif(page, '#conversa') === 1,
      `${rot}: verificacao_pendente:false retira o cartão da folha (o da principal fica)`);

    // Rascunho + "Próxima que pede" pula pra s-eq-sub2 (travada)
    const taFilha = page.locator('#folha-conversa-filha .comp-texto');
    await taFilha.fill('Rascunho preservado na filha');
    // #10: com a contagem do Desfazer aberta na filha, trocar de filha dispara o POST na hora
    const flushFolha = (w === 1440 || w === 360) && tema === 'claro';
    const pergFolha = `q-r2-folha-${rot}`;
    let tToqueFolha = 0;
    if (flushFolha) tToqueFolha = await tocarResponder(await porPergunta(page, '#folha-conversa-filha', 's-eq-front', pergFolha));
    await page.locator('#folha-conversa-filha [data-acao="folha-proxima-pede"]').click();
    if (flushFolha) {
      const visto = await esperarResposta('s-eq-front', pergFolha);
      conferir(visto > 0 && visto - tToqueFolha < 2800, `${rot}: #10 trocar de filha com Desfazer aberto dispara o POST na hora (${visto ? visto - tToqueFolha : 'sem POST'} ms após o toque, contagem de 3000 ms)`);
    }
    await esperar(250);
    const idAposProx = await page.locator('#folha-conversa-filha').getAttribute('data-sessao-filha');
    conferir(idAposProx === 's-eq-sub2' || idAposProx === 's-eq-ok', `${rot}: Próxima que pede pulou para filha aguardando (${idAposProx})`);

    // Fecha folha com Escape sem fechar #conversa
    await page.keyboard.press('Escape');
    await esperar(150);
    conferir(await page.locator('#folha-conversa-filha').count() === 0, `${rot}: Escape fecha folha filha`);
    conferir(await page.locator('#conversa:not([hidden])').count() === 1, `${rot}: principal permanece aberta após fechar folha`);

    // (c) verificacao_pendente:false pelo fluxo global retira o cartão da principal, sem recarregar
    await avisoConta('s-eq-mae', resolvida());
    conferir(await semVerif(page, '#conversa'), `${rot}: (c) verificacao_pendente:false retira o cartão da conversa`);
    conferir((await page.locator('#avisos').innerText()).includes('não precisa mais de verificação'), `${rot}: a retirada do cartão é avisada`);
    await medirLayout(page, `${rot} [verif retirado]`, movel);

    // Estado durável (contrato): o aviso é efêmero e o retrato da sessão não o guarda. Recarregar a página
    // repõe o cartão pendente pela conta da conversa (GET /api/v1/sessoes/{s}/conta, conta.estado_conta)
    {
      await avisoConta('s-eq-mae', pendente());
      await page.locator('#conversa .n3a-verif').first().waitFor({ timeout: 5000 });
      const idasAntes = await idasConta('s-eq-mae');
      await page.reload();
      await page.locator('#casca:not([hidden])').waitFor({ timeout: 15000 });
      await page.locator('#conversa:not([hidden]) .linha-tempo').waitFor({ timeout: 10000 });
      await page.locator('#conversa .n3a-verif').first().waitFor({ timeout: 8000 }).catch(() => null);
      await esperar(400);
      conferir(await contarVerif(page, '#conversa') === 1, `${rot}: recarregar a página repõe UM cartão pendente pelo estado durável da conta (${await contarVerif(page, '#conversa')})`);
      conferir(await idasConta('s-eq-mae') > idasAntes, `${rot}: a página recarregada leu GET /sessoes/{s}/conta`);
      const reposto = await page.evaluate(() => {
        const v = document.querySelector('#conversa .n3a-verif');
        return v ? { conta: v.getAttribute('data-conta-id'), texto: v.querySelector('.n3a-verif-txt').textContent, botoes: v.querySelectorAll('.n3a-verif-acoes .botao').length } : null;
      });
      conferir(!!reposto && reposto.conta === 'ct_demo' && reposto.botoes === 3 && /verificação no provedor/.test(reposto.texto),
        `${rot}: o cartão reposto é o da conta da conversa, com o trio de ações e sem host (${JSON.stringify(reposto)})`);
      await medirLayout(page, `${rot} [verif pelo estado durável]`, movel);
      await conferirCabecalho(page, `${rot} [cabeçalho depois de recarregar]`);

      // Já verifiquei, 1ª vez: o servidor confere a conta (202) e ela segue pendente: o cartão fica e diz
      chamadasVerif.length = 0;
      conferenciaDaConta = 'segue';
      await page.locator('#conversa [data-acao="verificacao-concluida"]').click();
      await page.locator('#conversa .n3a-verif .alerta:not([hidden])').waitFor({ timeout: 5000 }).catch(() => null);
      const aindaPendente = await page.evaluate(() => {
        const a = document.querySelector('#conversa .n3a-verif .alerta');
        return a && !a.hidden ? a.textContent : '';
      });
      conferir(/ainda consta como pendente de verificação/.test(aindaPendente) && await contarVerif(page, '#conversa') === 1,
        `${rot}: Já verifiquei com a conta ainda pendente: o cartão fica e diz (${aindaPendente})`);
      await medirLayout(page, `${rot} [verif ainda pendente]`, movel);
      if (tirarPrint) {
        await page.screenshot({ path: join(SAIDA, `r2-verif-ainda-pendente-${rot}.png`), fullPage: false, caret: 'initial' });
      }
      // Continuar com outra no meio do turno (o cenário deixa a principal rodando, e é no turno que o aviso chega): o
      // diálogo lê a mesma conta da conversa e diz por que não troca agora; a conta em verificação já aparece fora
      {
        const emTurno = await abrirDlgConta(page);
        conferir(emTurno.desligado && emTurno.trocarDesligado && emTurno.motivo === 'Espere o turno terminar para trocar a conta (a troca no meio do turno é recusada).',
          `${rot}: Continuar com outra no meio do turno: seletor e Trocar desligados, com o motivo (${JSON.stringify(emTurno)})`);
        conferir(emTurno.opcoes.some(([v, fora, t]) => v === 'ct_demo' && fora && t === 'ct_demo (indisponível)'),
          `${rot}: no meio do turno a conta em verificação já aparece fora da escolha (${JSON.stringify(emTurno.opcoes)})`);
        conferir(emTurno.cabe, `${rot}: o diálogo da conta no meio do turno e o seletor cabem na tela`);
        await medirLayout(page, `${rot} [continuar com outra, em turno]`, movel);
        if (tirarPrint) {
          await page.screenshot({ path: join(SAIDA, `r2-continuar-em-turno-${rot}.png`), fullPage: false, caret: 'initial' });
        }
        conferir(await fecharDlgConta(page) && await contarVerif(page, '#conversa') === 1, `${rot}: fechar o diálogo no meio do turno deixa o cartão como estava`);
      }
      // Turno terminado: a conta em verificação (a atual) fica fora da escolha, com o motivo que o servidor deu, e o
      // seletor começa em outra conta que dá, com o Trocar ligado
      await estadoDaPrincipal(page, 'livre');
      {
        const escolha = await abrirDlgConta(page);
        conferir(escolha.valor === 'c-pessoal' && !escolha.desligado && !escolha.trocarDesligado && !escolha.motivo,
          `${rot}: turno terminado: Continuar com outra começa em outra conta que dá, com o Trocar ligado (${JSON.stringify(escolha)})`);
        conferir(escolha.opcoes.some(([v, fora, t]) => v === 'ct_demo' && fora && t === 'ct_demo (indisponível)'),
          `${rot}: a conta em verificação aparece fora da escolha, com o motivo (${JSON.stringify(escolha.opcoes)})`);
        conferir(escolha.cabe, `${rot}: o diálogo da conta e o seletor cabem na tela`);
        await medirLayout(page, `${rot} [continuar com outra]`, movel);
        if (tirarPrint) {
          await page.screenshot({ path: join(SAIDA, `r2-continuar-com-outra-${rot}.png`), fullPage: false, caret: 'initial' });
        }
        conferir(await fecharDlgConta(page) && await contarVerif(page, '#conversa') === 1, `${rot}: fechar o diálogo sem trocar deixa o cartão como estava`);
      }
      // a principal volta a rodar: o resto do roteiro mede a tela como o cenário a deixou
      await estadoDaPrincipal(page, 'rodando');
      // 2ª vez: a conferência tira a conta da verificação; o servidor não manda `false` e o cartão sai assim mesmo
      conferenciaDaConta = 'ok';
      await page.locator('#conversa [data-acao="verificacao-concluida"]').click();
      conferir(await semVerif(page, '#conversa'), `${rot}: Já verifiquei com a conta conferida: o cartão sai sem aviso do fluxo e sem recarregar`);
      conferir(chamadasVerif.filter((c) => c.rota.endsWith('/ct_demo/verificacao-concluida')).length === 2, `${rot}: dois POST /verificacao-concluida na conta da conversa (${JSON.stringify(chamadasVerif)})`);
      await medirLayout(page, `${rot} [verif conferida]`, movel);

      // Queda do fluxo global com o aviso perdido nela: a conta entra em verificação calada (sem aviso), o fluxo cai
      // e volta, e a tela confere o estado durável e põe o cartão; depois a conta sai calada e outra queda o tira
      if (tema === 'claro') {
        await avisoConta('s-eq-mae', pendente(), { calado: true });
        await esperar(400);
        conferir(await contarVerif(page, '#conversa') === 0, `${rot}: sem aviso e sem queda do fluxo, nada muda na tela`);
        await fetch(`${alvo}/_sim/cortar-sse`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
        await page.locator('#conversa .n3a-verif').first().waitFor({ timeout: 12000 }).catch(() => null);
        conferir(await contarVerif(page, '#conversa') === 1, `${rot}: fluxo global de volta: a tela confere a conta e põe o cartão que o aviso perdido não pôs`);
        await avisoConta('s-eq-mae', resolvida(), { calado: true });
        await esperar(400);
        conferir(await contarVerif(page, '#conversa') === 1, `${rot}: o cartão segue na tela enquanto o fluxo não cai`);
        await fetch(`${alvo}/_sim/cortar-sse`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
        conferir(await semVerif(page, '#conversa', 12000), `${rot}: fluxo global de volta: a tela tira o cartão cujo aviso de saída se perdeu`);
        // a faixa "Reconectando…" da conversa some quando o fluxo dela volta: o que vem depois mede a tela em repouso
        await page.locator('#conversa .faixa', { hasText: 'Reconectando ao fluxo ao vivo' }).first().waitFor({ state: 'hidden', timeout: 8000 }).catch(() => null);

        // Continuar com outra até o fim: a conta volta a pedir verificação, o turno termina, a pessoa troca de conta
        // (PUT) e o cartão da conta que saiu some na hora
        await avisoConta('s-eq-mae', pendente());
        await page.locator('#conversa .n3a-verif').first().waitFor({ timeout: 8000 }).catch(() => null);
        conferir(await contarVerif(page, '#conversa') === 1, `${rot}: a conta volta a pedir verificação: o cartão volta`);
        await estadoDaPrincipal(page, 'livre');
        const paraTrocar = await abrirDlgConta(page);
        conferir(paraTrocar.valor === 'c-pessoal' && !paraTrocar.trocarDesligado, `${rot}: com o turno terminado o diálogo deixa trocar (${JSON.stringify(paraTrocar)})`);
        // conversa estreita: sem foco no compositor e sem rascunho, os ajustes dele (modo, modelo, esforço) ficam recolhidos
        const ajustesRecolhidos = () => page.evaluate(() => getComputedStyle(document.querySelector('#conversa .comp-ajustes')).display === 'none');
        const recolhidos = await ajustesRecolhidos();
        conferir(recolhidos === movel, `${rot}: ajustes do compositor ${movel ? 'recolhidos na conversa estreita' : 'à vista na conversa larga'} (recolhidos: ${recolhidos})`);
        await dlgConta(page).locator('[data-acao="conta-trocar"]').click();
        conferir(await semVerif(page, '#conversa'), `${rot}: trocada a conta, o cartão da conta que saiu some`);
        conferir((await page.locator('#avisos').innerText()).includes('Conta trocada para Pessoal (assinatura)'), `${rot}: a troca de conta é avisada`);
        const trocas = (await (await fetch(`${alvo}/_n3a/registro`)).json()).registro.filter((r) => r.metodo === 'PUT' && r.caminho === '/api/v1/sessoes/s-eq-mae/conta');
        const troca = trocas.at(-1);
        conferir(!!troca && !!troca.corpo && troca.corpo.conta_id === 'c-pessoal' && typeof troca.corpo.etag_base === 'string' && troca.corpo.etag_base !== '',
          `${rot}: PUT /sessoes/{s}/conta com a conta escolhida e o etag lido (${JSON.stringify(troca && troca.corpo)})`);
        await dlgConta(page).waitFor({ state: 'detached', timeout: 3000 }).catch(() => null);
        conferir(await dlgConta(page).count() === 0, `${rot}: o diálogo da conta fecha depois da troca`);
        await esperar(400);
        conferir(await contarVerif(page, '#conversa') === 0, `${rot}: a conta nova não pede verificação: sem cartão`);
        // O cartão some com o foco nele (o diálogo devolve o foco ao botão que o abriu): o foco fica na conversa. No texto
        // do compositor quando os ajustes estão à vista; na linha do tempo quando estão recolhidos, que o foco no texto
        // abriria a faixa e o toque seguinte num cartão cairia fora do alvo (o "4. Por ti" abaixo toca logo em seguida)
        const foco = await page.evaluate(() => {
          const a = document.activeElement;
          return !a || !a.closest('#conversa') ? 'fora da conversa' : a.classList.contains('comp-texto') ? 'texto' : a.classList.contains('linha-tempo') ? 'linha do tempo' : a.tagName;
        });
        conferir(foco === (recolhidos ? 'linha do tempo' : 'texto') && await ajustesRecolhidos() === recolhidos,
          `${rot}: o cartão some com o foco nele: o foco fica ${recolhidos ? 'na linha do tempo, sem abrir os ajustes do compositor' : 'no texto do compositor'} (foco: ${foco})`);
        await medirLayout(page, `${rot} [conta trocada]`, movel);
        await estadoDaPrincipal(page, 'rodando');
      }
    }

    // 4. Por ti: dúvida de clique único -> contagem de 3 s + Desfazer
    if ((w === 1440 || w === 360) && tema === 'claro') {
      // #10: fechar a conversa com a contagem do Desfazer aberta dispara o POST na hora e avisa
      const pergMae = `q-r2-mae-${rot}`;
      const cartaoPerg = await porPergunta(page, '#conversa', 's-eq-mae', pergMae);
      // 1ª volta: a pessoa toca em Desfazer; nada é enviado, nem agora nem quando a conversa fechar
      await tocarResponder(cartaoPerg);
      await medirLayout(page, `${rot} [pergunta+desfazer]`, movel);
      if (tirarPrint) {
        await page.screenshot({ path: join(SAIDA, `r2-pergunta-desfazer-${rot}.png`), fullPage: false, caret: 'initial' });
      }
      await cartaoPerg.locator('[data-acao="desfazer-resposta"]').click();
      await esperar(200);
      conferir(await postsDaPergunta('s-eq-mae', pergMae) === 0, `${rot}: #10 Desfazer explícito não envia nada`);
      // 2ª volta: responde de novo e fecha a conversa dentro dos 3 s
      const tToque = await tocarResponder(cartaoPerg);
      await page.locator(`#conversa [data-acao="${movel ? 'voltar' : 'fechar'}"]`).click();
      const visto = await esperarResposta('s-eq-mae', pergMae);
      conferir(visto > 0 && visto - tToque < 2800, `${rot}: #10 fechar a conversa com Desfazer aberto dispara o POST na hora (${visto ? visto - tToque : 'sem POST'} ms após o toque, contagem de 3000 ms)`);
      await page.locator('#avisos .aviso-flutua', { hasText: 'Resposta "Seguir" enviada.' }).first().waitFor({ timeout: 3000 }).catch(() => null);
      conferir((await page.locator('#avisos').innerText()).includes('Resposta "Seguir" enviada.'), `${rot}: #10 o envio depois do desmonte é avisado`);
      if (movel) {
        await page.locator('#mob-nav-porti').click();
      } else {
        await page.locator('#aba-porti').click();
      }
      await page.locator('#vista-porti [data-subvista="duvidas"]').waitFor({ timeout: 8000 });
      await page.locator('#vista-porti [data-subvista="duvidas"]').click();
      await page.locator('[data-duvida-n3a="d-p2-1"] button[data-opcao="sim"]').waitFor({ timeout: 8000 });
      await page.locator('[data-duvida-n3a="d-p2-1"] button[data-opcao="sim"]').click();
      await page.locator('[data-duvida-n3a="d-p2-1"] [data-acao="desfazer-resposta"]').waitFor({ timeout: 2000 });
      await medirLayout(page, `${rot} [porti-desfazer]`, movel);
      if (tirarPrint) {
        await page.screenshot({ path: join(SAIDA, `p2-desfazer-${rot}.png`), fullPage: false, caret: 'initial' });
      }
      await page.locator('[data-duvida-n3a="d-p2-1"] [data-acao="desfazer-resposta"]').click();
      await esperar(200);
      conferir(await page.locator('[data-duvida-n3a="d-p2-1"] button[data-opcao="sim"]').isEnabled(), `${rot}: Desfazer cancelou envio e reabilitou opções`);
      // já passou a janela de 3 s das contagens abertas nas conversas: o relógio não mandou de novo
      await esperar(Math.max(0, 3400 - (Date.now() - tToque)));
      conferir(await postsDaPergunta('s-eq-mae', pergMae) === 1 && await postsDaPergunta('s-eq-front', pergFolha) === 1,
        `${rot}: #10 um POST por resposta (o relógio não repete depois do flush)`);
    }

    conferir(csp.length === 0, `${rot}: 0 violações de CSP (${JSON.stringify(csp)})`);
    conferir(erros.length === 0, `${rot}: 0 erros JS na página (${erros.join('; ')})`);
  } finally {
    await ctx.close();
    // o contexto seguinte começa sem verificação pendente no estado durável das contas
    await avisoConta('s-eq-mae', resolvida());
    await avisoConta('s-eq-front', resolvida({ conta_id: 'ct_filha' }));
  }
}

await navegador.close();
await sim.fechar();

process.stdout.write(`\nResumo Playwright P1/P2: ${total - falhas}/${total} OK, ${falhas} falhas. Prints em ${SAIDA}\n`);
process.exit(falhas ? 1 : 0);
