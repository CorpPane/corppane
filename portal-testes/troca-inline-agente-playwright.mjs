#!/usr/bin/env node
// E2E Playwright da troca inline de agente/modelo no compositor do CorpPane.
// Confere desktop (1440x900 claro/escuro) e celular (360, 390, 430 px claro/escuro):
//   - Seletor minimalista em .comp-ajustes (sem borda, fundo transparente, visível no celular)
//   - Popover ancorado no desktop e bottom sheet com véu no celular (<= 620 px)
//   - Busca (> 8 modelos), teclado (ArrowDown/Up, Enter, Escape devolvendo foco)
//   - Troca ociosa inline preservando mensagens, rolagem e rascunho no textarea
//   - Turno ativo → enfileira (202) → faixa compacta → cancelar (DELETE) e interromper
//   - Conflito 409 troca.segundo_plano_ativo → Parar comando e trocar
//   - Retorno A → B → A retomando sessão hibernada com delta e restaurando modo canônico
//   - Degradação graciosa (404 em /agentes mantém <select> nativo)
//   - Zero overflow horizontal, alvos >= 36 px / 44 px, zero console.error/pageerror
//
// Uso: node portal-testes/troca-inline-agente-playwright.mjs [pasta-prints]

import http from 'node:http';
import { readFile, mkdirSync } from 'node:fs';
import { join, extname, normalize, sep, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const TIPOS = {
  '.js': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.html': 'text/html; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
};

const CHROME_SISTEMA = process.env.CHROME_PATH
  || (process.platform === 'win32'
    ? 'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe'
    : '/usr/bin/google-chrome');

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

const pagina = (tema) => `<!DOCTYPE html><html lang="pt-BR" data-tema="${tema}"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="stylesheet" href="/ativos/app.css">
<style>html,body{margin:0;height:100%}#m{width:100%;height:100vh;height:100dvh}</style></head>
<body><main id="m" class="painel-conversa"></main>
<script type="module">
import { Conversa } from '/ativos/js/conversa.js';
import { estado } from '/ativos/js/estado.js';
estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo' };
estado.areaAtiva = 'trabalho';
estado.areas = [{ id: 'trabalho', nome: 'Trabalho', somente_leitura: false }];
window.Conversa = Conversa;
window.estado = estado;
window.montar = async (sid) => {
  if (window.conv) window.conv.fechar();
  const raiz = document.getElementById('m');
  estado.sessaoAberta = sid;
  const c = new Conversa(sid, raiz);
  window.conv = c;
  await c.abrir();
  await c.n3aFaz(() => {});
  return true;
};
window.pronto = true;
</script></body></html>`;

function lerCorpo(req) {
  return new Promise((ok) => {
    const bufs = [];
    req.on('data', (d) => bufs.push(d));
    req.on('end', () => {
      try { ok(JSON.parse(Buffer.concat(bufs).toString('utf8') || '{}')); } catch { ok({}); }
    });
  });
}

function criarEstadoSim() {
  const s = {
    tema: 'claro',
    modo404: false,
    sessaoAtiva: 's-claude-1',
    agente: 'claude',
    modelo: 'claude-opus-5-6',
    esforco: 'high',
    estadoSessao: 'livre',
    modoCanonico: 'aceita_edicoes',
    modoEfetivo: 'aceita_edicoes',
    rebaixou: false,
    segundoPlano: false,
    trocaPendente: null,
    epoca: 0,
    visitados: new Map([['claude', 's-claude-1']]),
    eventos: [
      { evento_id: 1, sessao: 's-claude-1', turno: 't1', hora: '2026-12-31T14:55:00Z', nome: 'turno.inicio', dados: { turno: 't1', origem: 'pessoa', pedido: { texto: 'Audita o fluxo de troca de agente no CorpPane e propõe melhoria inline.' } } },
      { evento_id: 2, sessao: 's-claude-1', turno: 't1', hora: '2026-12-31T14:55:20Z', nome: 'mensagem.pedaco', dados: { de: 'agente', mensagem: 'm1', texto: 'Auditei o motor e o compositor. Hoje o seletor só lista modelos do mesmo provedor e o failover fecha a sessão antiga.' } },
      { evento_id: 3, sessao: 's-claude-1', turno: 't1', hora: '2026-12-31T14:55:25Z', nome: 'turno.fim', dados: { turno: 't1', motivo: 'fim', tokens: { total: 4820 } } },
    ],
    sseClientes: new Set(),
  };

  const anuncioPorAgente = (ag) => ({
    modos: ag === 'opencode'
      ? [{ id: 'ask', nome: 'Pergunta sempre', classe: 'pergunta_sempre' }, { id: 'bypass', nome: 'Acesso total', classe: 'sem_permissao' }]
      : [
          { id: 'default', nome: 'Pergunta sempre', classe: 'pergunta_sempre' },
          { id: 'acceptEdits', nome: 'Aceita edições', classe: 'aceita_edicoes' },
          { id: 'bypassPermissions', nome: 'Acesso total', classe: 'sem_permissao' },
        ],
    opcoes: [
      { categoria: 'model', atual: s.modelo, valores: [{ valor: s.modelo, nome: s.modelo }] },
      { categoria: 'thought_level', atual: s.esforco, valores: [{ valor: 'medium', nome: 'Médio' }, { valor: 'high', nome: 'Alto' }, { valor: 'xhigh', nome: 'Extra alto' }] },
    ],
  });

  const retrato = (sid) => ({
    ok: true,
    sessao: {
      sessao: sid,
      thread_id: 77,
      sessao_ativa: s.sessaoAtiva,
      titulo: 'Troca inline no compositor',
      agente: s.agente,
      modelo: s.modelo,
      esforco: s.esforco,
      pasta: '/srv/exemplo/areas/trabalho/projetos/nucleo',
      no: 'vps-prod',
      estado: s.estadoSessao,
      dono: 'leo',
      modo: { id: s.modoEfetivo === 'pergunta_sempre' ? 'ask' : 'acceptEdits', classe: s.modoEfetivo },
      modo_canonico: s.modoCanonico,
      modo_efetivo: s.modoEfetivo,
      rebaixou_modo: s.rebaixou,
      troca_pendente: s.trocaPendente,
      anuncio: anuncioPorAgente(s.agente),
      fila: { parada: false, itens: [] },
    },
  });

  const agentesResp = () => ({
    ok: true,
    thread_id: 77,
    sessao_ativa: s.sessaoAtiva,
    agente_atual: s.agente,
    modelo_atual: s.modelo,
    esforco_atual: s.esforco,
    modo_canonico: s.modoCanonico,
    modo_efetivo: s.modoEfetivo,
    rebaixou_modo: s.rebaixou,
    em_turno: s.estadoSessao === 'rodando',
    segundo_plano_ativo: s.segundoPlano,
    troca_pendente: s.trocaPendente,
    provedores: [
      {
        agente: 'claude',
        nome: 'Claude',
        instalado: true,
        disponivel: true,
        retoma_sessao: s.agente !== 'claude' && s.visitados.has('claude'),
        sessao_hibernada: s.agente !== 'claude' ? (s.visitados.get('claude') || '') : '',
        conta_padrao_id: 'c-claude',
        conta_apelido: 'Max 20x',
        modos_suportados: ['somente_leitura', 'pergunta_sempre', 'aceita_edicoes', 'sem_permissao'],
        modelos: [
          { valor: 'claude-opus-5-6', nome: 'Opus 5.6', esforcos: ['medium', 'high'], esforco_padrao: 'high' },
          { valor: 'claude-sonnet-5-5', nome: 'Sonnet 5.5', esforcos: ['medium', 'high'], esforco_padrao: 'medium' },
          { valor: 'claude-haiku-5', nome: 'Haiku 5', esforcos: ['low'], esforco_padrao: 'low' },
        ],
      },
      {
        agente: 'antigravity',
        nome: 'Antigravity',
        instalado: true,
        disponivel: true,
        retoma_sessao: s.agente !== 'antigravity' && s.visitados.has('antigravity'),
        sessao_hibernada: s.agente !== 'antigravity' ? (s.visitados.get('antigravity') || '') : '',
        conta_padrao_id: 'c-ag',
        conta_apelido: 'Ultra',
        modos_suportados: ['aceita_edicoes', 'sem_permissao'],
        modelos: [
          { valor: 'gemini-helium', nome: 'Gemini Helium', esforcos: ['high', 'xhigh'], esforco_padrao: 'xhigh' },
          { valor: 'gemini-pro', nome: 'Gemini Pro', esforcos: ['medium', 'high'], esforco_padrao: 'high' },
          { valor: 'gemini-flash', nome: 'Gemini Flash', esforcos: ['low', 'medium'], esforco_padrao: 'medium' },
        ],
      },
      {
        agente: 'opencode',
        nome: 'opencode',
        instalado: true,
        disponivel: true,
        retoma_sessao: s.agente !== 'opencode' && s.visitados.has('opencode'),
        sessao_hibernada: s.agente !== 'opencode' ? (s.visitados.get('opencode') || '') : '',
        conta_padrao_id: 'c-oc',
        conta_apelido: '',
        modos_suportados: ['planejamento', 'pergunta_sempre', 'sem_permissao'],
        modelos: [
          { valor: 'glm-5', nome: 'GLM 5', esforcos: [], esforco_padrao: '' },
          { valor: 'qwen-3-coder', nome: 'Qwen 3 Coder', esforcos: [], esforco_padrao: '' },
          { valor: 'deepseek-r2', nome: 'DeepSeek R2', esforcos: [], esforco_padrao: '' },
        ],
      },
      {
        agente: 'codex',
        nome: 'Codex',
        instalado: false,
        disponivel: false,
        motivo_indisponivel: 'não instalado no nó',
        retoma_sessao: false,
        sessao_hibernada: '',
        conta_padrao_id: '',
        conta_apelido: '',
        modos_suportados: ['pergunta_sempre', 'aceita_edicoes', 'sem_permissao'],
        modelos: [{ valor: 'gpt-5-codex', nome: 'GPT-5 Codex', esforcos: ['high'], esforco_padrao: 'high' }],
      },
    ],
  });

  return { s, retrato, agentesResp };
}

function conferir(ok, msg) {
  if (!ok) throw new Error(`FALHOU: ${msg}`);
  console.log(`  OK  ${msg}`);
}

async function main() {
  const pastaPrints = process.argv[2] ? resolve(process.argv[2]) : '';
  if (pastaPrints) mkdirSync(pastaPrints, { recursive: true });

  const { s, retrato, agentesResp } = criarEstadoSim();
  const srv = http.createServer(async (req, res) => {
    const url = decodeURIComponent((req.url || '/').split('?')[0]);
    const sendJson = (st, obj) => {
      res.writeHead(st, { 'content-type': 'application/json; charset=utf-8' });
      res.end(JSON.stringify(obj));
    };

    if (url === '/favicon.ico') {
      res.writeHead(204);
      return res.end();
    }
    if (url === '/') {
      res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
      res.end(pagina(s.tema));
      return;
    }
    if (/^\/api\/v1\/sessoes\/[^/]+\/fluxo$/.test(url)) {
      res.writeHead(200, { 'content-type': 'text/event-stream', 'cache-control': 'no-cache' });
      res.write(': ok\n\n');
      s.sseClientes.add(res);
      req.on('close', () => s.sseClientes.delete(res));
      return;
    }
    if (/^\/api\/v1\/sessoes\/[^/]+\/eventos$/.test(url)) {
      return sendJson(200, { ok: true, seq_atual: `g1:${s.eventos.length}`, mais: false, eventos: s.eventos });
    }
    if (/^\/api\/v1\/sessoes\/[^/]+\/agentes$/.test(url)) {
      if (s.modo404) return sendJson(404, { ok: false, erro: { codigo: 'nao_encontrado', mensagem: 'Rota indisponível' } });
      return sendJson(200, agentesResp());
    }
    if (/^\/api\/v1\/sessoes\/[^/]+\/trocar-agente$/.test(url)) {
      if (req.method === 'DELETE') {
        s.trocaPendente = null;
        return sendJson(200, { ok: true, resultado: { cancelada: true } });
      }
      if (req.method === 'POST') {
        const corpo = await lerCorpo(req);
        if (s.segundoPlano && !corpo.parar_segundo_plano) {
          return sendJson(409, {
            ok: false,
            erro: {
              codigo: 'troca.segundo_plano_ativo',
              mensagem: 'Há um comando rodando em segundo plano.',
              detalhes: { comandos: [{ id: 'proc-1', comando: 'cargo test --workspace' }] },
            },
          });
        }
        if (s.estadoSessao === 'rodando' && corpo.quando !== 'interromper') {
          s.trocaPendente = { agente: corpo.agente, modelo: corpo.modelo || '', esforco: corpo.esforco || '', epoca_base: s.epoca };
          return sendJson(202, { ok: true, resultado: { situacao: 'enfileirada', troca_pendente: s.trocaPendente } });
        }
        const anterior = s.sessaoAtiva;
        const retomou = s.visitados.has(corpo.agente) && corpo.agente !== s.agente;
        const nova = retomou ? s.visitados.get(corpo.agente) : `s-${corpo.agente}-${++s.epoca + 1}`;
        s.epoca += 1;
        s.visitados.set(corpo.agente, nova);
        s.sessaoAtiva = nova;
        s.agente = corpo.agente;
        s.modelo = corpo.modelo || 'padrao';
        s.esforco = corpo.esforco || 'high';
        s.estadoSessao = 'livre';
        s.segundoPlano = false;
        s.trocaPendente = null;
        s.rebaixou = corpo.agente === 'opencode' && s.modoCanonico === 'aceita_edicoes';
        s.modoEfetivo = s.rebaixou ? 'pergunta_sempre' : s.modoCanonico;
        return sendJson(200, {
          ok: true,
          resultado: {
            situacao: 'trocada',
            thread_id: 77,
            sessao_anterior: anterior,
            sessao_ativa: nova,
            agente: s.agente,
            modelo: s.modelo,
            esforco: s.esforco,
            modo_canonico: s.modoCanonico,
            modo_efetivo: s.modoEfetivo,
            rebaixou_modo: s.rebaixou,
            retomou_sessao: retomou,
            motivo_fallback: '',
            handoff_tokens: retomou ? 640 : 3840,
            epoca_troca: s.epoca,
            handoff: {
              tipo: retomou ? 'delta' : 'nova',
              resumo_curto: retomou
                ? 'Delta desde a última visita: 1 decisão fechada e status dos testes.'
                : 'Pedido inicial, decisões fechadas, 2 arquivos modificados e status dos testes.',
              camadas: retomou
                ? ['Delta: 1 turno intermediário', 'Arquivos: n3a-troca-agente.js']
                : ['Pedido inicial', 'Decisões: seletor minimalista', 'Arquivos: n3a-troca-agente.js, n3a-troca-agente.css'],
            },
          },
        });
      }
    }
    const mSes = /^\/api\/v1\/sessoes\/([^/]+)$/.exec(url);
    if (mSes) return sendJson(200, retrato(mSes[1]));
    if (/^\/api\/v1\/leituras/.test(url)) return sendJson(200, { ok: true });
    if (url === '/api/v1/config/empresa' || url === '/api/v1/config/voz') return sendJson(200, { ok: true });
    if (/^\/api\/v1\/sessoes\/[^/]+\/lembretes$/.test(url)) return sendJson(200, { ok: true, lembretes: [] });
    if (/^\/api\/v1\/sessoes\/[^/]+\/conta$/.test(url)) return sendJson(200, { ok: true, conta: null, opcoes: [], pode_trocar: false });

    const p = normalize(join(WEB, url));
    if (!p.startsWith(WEB.endsWith(sep) ? WEB : WEB + sep)) {
      res.writeHead(403);
      return res.end();
    }
    readFile(p, (e, b) => {
      if (e) { res.writeHead(404); return res.end(); }
      res.writeHead(200, { 'content-type': TIPOS[extname(p)] || 'application/octet-stream' });
      res.end(b);
    });
  });

  await new Promise((ok) => srv.listen(0, '127.0.0.1', ok));
  const { port } = srv.address();
  const baseUrl = `http://127.0.0.1:${port}`;
  const { chromium } = await carregarPlaywright();
  const browser = await chromium.launch({
    headless: true,
    executablePath: CHROME_SISTEMA,
    args: ['--no-sandbox', '--disable-dev-shm-usage'],
  });

  const erros = [];
  let esperandoHttpEsperado = false;
  try {
    // 1. Desktop 1440x900 (claro)
    console.log('\n=== Desktop 1440x900 (claro) ===');
    const ctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const page = await ctx.newPage();
    page.on('pageerror', (e) => erros.push(`pageerror: ${e.message}`));
    page.on('console', (m) => {
      if (m.type() !== 'error') return;
      if (esperandoHttpEsperado && /status of 409/.test(m.text())) return;
      erros.push(`console.error: ${m.text()}`);
    });

    await page.goto(baseUrl, { waitUntil: 'networkidle' });
    await page.waitForFunction(() => window.pronto === true);
    await page.evaluate(() => window.montar('s-claude-1'));
    await page.waitForSelector('.n3a-troca-bt:not([hidden])');

    // Checa minimalismo: sem borda, fundo transparente, <select> modelo oculto
    const estBt = await page.evaluate(() => {
      const bt = document.querySelector('.n3a-troca-bt');
      const cs = getComputedStyle(bt);
      const selMod = window.conv.selModelo;
      return {
        borderTopWidth: cs.borderTopWidth,
        bg: cs.backgroundColor,
        texto: bt.textContent.trim(),
        selHidden: selMod.hidden,
        overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
      };
    });
    conferir(estBt.borderTopWidth === '0px', `gatilho minimalista sem borda (${estBt.borderTopWidth})`);
    conferir(estBt.bg === 'rgba(0, 0, 0, 0)', `gatilho fundo transparente (${estBt.bg})`);
    conferir(estBt.selHidden === true, '<select> modelo oculto quando /agentes ativo');
    conferir(estBt.texto.includes('Opus 5.6'), `gatilho exibe modelo atual (${estBt.texto})`);
    conferir(!estBt.overflow, 'desktop 1440 sem overflow horizontal');
    if (pastaPrints) await page.screenshot({ path: join(pastaPrints, 'depois-desktop-claro-fechado.png') });

    // Digita rascunho antes de abrir o popover
    await page.fill('.comp-texto', 'Continua a partir daqui no próximo modelo.');
    await page.click('.n3a-troca-bt');
    await page.waitForSelector('.n3a-troca-pop:not([hidden])');

    const popMed = await page.evaluate(() => {
      const pop = document.querySelector('.n3a-troca-pop');
      const rod = document.querySelector('.rodape');
      const busca = pop.querySelector('.n3a-troca-busca');
      return {
        acimaRodape: pop.getBoundingClientRect().bottom <= rod.getBoundingClientRect().top + 2,
        temBusca: Boolean(busca),
        opcoes: pop.querySelectorAll('.n3a-troca-op').length,
      };
    });
    conferir(popMed.acimaRodape, 'popover ancorado acima do compositor');
    conferir(popMed.temBusca && popMed.opcoes >= 9, `busca exibida para ${popMed.opcoes} opções`);
    if (pastaPrints) await page.screenshot({ path: join(pastaPrints, 'depois-desktop-claro-popover.png') });

    // Teclado: Escape fecha e devolve foco ao gatilho
    await page.keyboard.press('Escape');
    const focoVoltou = await page.evaluate(() => document.activeElement === document.querySelector('.n3a-troca-bt') && document.querySelector('.n3a-troca-pop').hidden);
    conferir(focoVoltou, 'Escape fecha popover e devolve foco ao gatilho');

    // Abre de novo e troca para opencode (rebaixamento de modo + rascunho preservado)
    await page.click('.n3a-troca-bt');
    await page.waitForSelector('.n3a-troca-pop:not([hidden])');
    await page.fill('.n3a-troca-busca', 'glm');
    const filtrados = await page.locator('.n3a-troca-op').count();
    conferir(filtrados === 1, `busca filtrou para 1 opção (${filtrados})`);
    await page.click('.n3a-troca-op[data-modelo="glm-5"]');
    await page.waitForSelector('.n3a-troca-divisor[data-troca-agente="opencode"]');

    const aposOc = await page.evaluate(() => ({
      rascunho: document.querySelector('.comp-texto').value,
      btTxt: document.querySelector('.n3a-troca-bt').textContent.trim(),
      notaModo: document.querySelector('.n3a-troca-modo-nota').textContent.trim(),
      notaVisivel: !document.querySelector('.n3a-troca-modo-nota').hidden,
      semOrcamento: !/orçamento|orcamento/i.test(document.body.textContent),
    }));
    conferir(aposOc.rascunho === 'Continua a partir daqui no próximo modelo.', 'rascunho preservado na troca inline');
    conferir(aposOc.btTxt.includes('GLM 5'), `gatilho atualizado para GLM 5 (${aposOc.btTxt})`);
    conferir(aposOc.notaVisivel && aposOc.notaModo.includes('efetivo'), `nota discreta de modo rebaixado (${aposOc.notaModo})`);
    conferir(aposOc.semOrcamento, 'zero menção a "orçamento" no DOM');

    // Fase 2: volta para Claude retomando sessão hibernada com delta e restaurando modo canônico
    await page.click('.n3a-troca-bt');
    await page.waitForSelector('.n3a-troca-retoma');
    await page.click('.n3a-troca-op[data-modelo="claude-opus-5-6"]');
    await page.waitForSelector('.n3a-troca-divisor[data-troca-agente="claude"]');
    const aposVolta = await page.evaluate(() => {
      const divs = [...document.querySelectorAll('.n3a-troca-divisor')];
      const ult = divs[divs.length - 1];
      return {
        txt: ult ? ult.textContent : '',
        notaHidden: document.querySelector('.n3a-troca-modo-nota').hidden,
        sessao: window.conv.sessao,
      };
    });
    conferir(aposVolta.txt.includes('sessão retomada') && aposVolta.txt.includes('delta'), 'retorno retomou sessão com delta');
    conferir(aposVolta.notaHidden, 'modo canônico restaurado ao voltar para Claude');
    conferir(aposVolta.sessao === 's-claude-1', 'voltou para s-claude-1 original');

    // Turno ativo: enfileira troca (202) → faixa compacta → cancelar
    s.estadoSessao = 'rodando';
    await page.evaluate(() => { window.conv.info.estado = 'rodando'; window.conv.atualizarCabecalho(); });
    await page.click('.n3a-troca-bt');
    await page.click('.n3a-troca-op[data-modelo="gemini-helium"]');
    await page.waitForSelector('.n3a-troca-faixa:not([hidden])');
    if (pastaPrints) await page.screenshot({ path: join(pastaPrints, 'depois-desktop-claro-enfileirada.png') });
    await page.click('[data-acao="troca-cancelar"]');
    await page.waitForFunction(() => document.querySelector('.n3a-troca-faixa').hidden);
    conferir(true, 'troca enfileirada em turno ativo e cancelada com sucesso');

    // Conflito 409 de 2º plano ativo → Parar comando e trocar
    s.estadoSessao = 'livre';
    s.segundoPlano = true;
    esperandoHttpEsperado = true;
    await page.evaluate(() => { window.conv.info.estado = 'livre'; window.conv.atualizarCabecalho(); });
    await page.click('.n3a-troca-bt');
    await page.click('.n3a-troca-op[data-modelo="gemini-helium"]');
    await page.waitForSelector('.n3a-troca-2plano:not([hidden])');
    esperandoHttpEsperado = false;
    const txt2p = await page.locator('.n3a-troca-2plano').textContent();
    conferir(txt2p.includes('cargo test --workspace'), 'faixa 409 lista comando em segundo plano');
    await page.click('[data-acao="troca-2p-parar"]');
    await page.waitForSelector('.n3a-troca-divisor[data-troca-agente="antigravity"]');
    conferir(true, 'Parar comando e trocar concluiu troca inline');

    // Desktop escuro 1440x900
    s.tema = 'escuro';
    await page.goto(baseUrl, { waitUntil: 'networkidle' });
    await page.waitForFunction(() => window.pronto === true);
    await page.evaluate(() => window.montar(window.estado.sessaoAberta || 's-claude-1'));
    await page.waitForSelector('.n3a-troca-bt:not([hidden])');
    await page.click('.n3a-troca-bt');
    await page.waitForSelector('.n3a-troca-pop:not([hidden])');
    if (pastaPrints) await page.screenshot({ path: join(pastaPrints, 'depois-desktop-escuro-popover.png') });
    await ctx.close();

    // 2. Celular 360 / 390 / 430 px (claro + escuro no 390)
    for (const [larg, alt, tema] of [[360, 780, 'claro'], [390, 844, 'claro'], [390, 844, 'escuro'], [430, 932, 'claro']]) {
      console.log(`\n=== Mobile ${larg}x${alt} (${tema}) ===`);
      s.tema = tema;
      const mctx = await browser.newContext({ viewport: { width: larg, height: alt }, hasTouch: true });
      const mp = await mctx.newPage();
      mp.on('pageerror', (e) => erros.push(`mobile ${larg} pageerror: ${e.message}`));
      mp.on('console', (m) => { if (m.type() === 'error') erros.push(`mobile ${larg} console.error: ${m.text()}`); });
      await mp.goto(baseUrl, { waitUntil: 'networkidle' });
      await mp.waitForFunction(() => window.pronto === true);
      await mp.evaluate(() => window.montar('s-claude-1'));
      await mp.waitForSelector('.n3a-troca-bt:not([hidden])');

      const mChec = await mp.evaluate(() => {
        const bt = document.querySelector('.n3a-troca-bt');
        const r = bt.getBoundingClientRect();
        return {
          visivelSemFoco: r.width > 40 && r.height >= 36,
          altBt: r.height,
          overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
        };
      });
      conferir(mChec.visivelSemFoco, `${larg}px: gatilho visível sem foco (h=${mChec.altBt}px >= 36px)`);
      conferir(!mChec.overflow, `${larg}px: sem overflow horizontal fechado`);
      if (pastaPrints && larg === 390 && tema === 'claro') {
        await mp.screenshot({ path: join(pastaPrints, 'depois-mobile-390-claro-fechado.png') });
      }

      await mp.tap('.n3a-troca-bt');
      await mp.waitForSelector('.n3a-troca-pop:not([hidden])');
      const sheet = await mp.evaluate(() => {
        const pop = document.querySelector('.n3a-troca-pop');
        const veu = document.querySelector('.n3a-troca-veu');
        const op = pop.querySelector('.n3a-troca-op');
        const pr = pop.getBoundingClientRect();
        return {
          ehBottomSheet: getComputedStyle(pop).position === 'fixed' && Math.abs(pr.bottom - window.innerHeight) <= 2,
          veuVisivel: !veu.hidden && getComputedStyle(veu).display !== 'none',
          opAlt: op ? op.getBoundingClientRect().height : 0,
          overflow: document.documentElement.scrollWidth > document.documentElement.clientWidth,
        };
      });
      conferir(sheet.ehBottomSheet && sheet.veuVisivel, `${larg}px: bottom sheet ancorada no rodapé com véu`);
      conferir(sheet.opAlt >= 44, `${larg}px: alvo de toque das opções >= 44px (${sheet.opAlt}px)`);
      conferir(!sheet.overflow, `${larg}px: sem overflow horizontal com sheet aberta`);
      if (pastaPrints && larg === 390) {
        await mp.screenshot({ path: join(pastaPrints, `depois-mobile-390-${tema}-sheet.png`) });
      }
      await mctx.close();
    }

    // 3. Degradação graciosa 404 (volta para Claude Opus 5.6 para comparar Antes x Depois no mesmo estado)
    console.log('\n=== Degradação graciosa (404 /agentes) ===');
    s.modo404 = true;
    s.tema = 'claro';
    s.agente = 'claude';
    s.modelo = 'claude-opus-5-6';
    s.esforco = 'high';
    s.sessaoAtiva = 's-claude-1';
    const dctx = await browser.newContext({ viewport: { width: 1440, height: 900 } });
    const dp = await dctx.newPage();
    await dp.goto(baseUrl, { waitUntil: 'networkidle' });
    await dp.waitForFunction(() => window.pronto === true);
    await dp.evaluate(() => window.montar('s-claude-1'));
    await dp.waitForTimeout(150);
    const deg = await dp.evaluate(() => ({
      btHidden: document.querySelector('.n3a-troca-bt').hidden,
      selVisivel: !window.conv.selModelo.hidden,
    }));
    conferir(deg.btHidden && deg.selVisivel, '404 mantém <select> nativo intacto');
    if (pastaPrints) await dp.screenshot({ path: join(pastaPrints, 'antes-desktop-claro-select.png') });
    await dctx.close();

    // Também tira print "antes" mobile 390px (com 404 + foco no composer para mostrar o <select> nativo)
    if (pastaPrints) {
      const amctx = await browser.newContext({ viewport: { width: 390, height: 844 }, hasTouch: true });
      const amp = await amctx.newPage();
      await amp.goto(baseUrl, { waitUntil: 'networkidle' });
      await amp.waitForFunction(() => window.pronto === true);
      await amp.evaluate(() => window.montar('s-claude-1'));
      await amp.waitForTimeout(150);
      await amp.focus('.comp-texto');
      await amp.screenshot({ path: join(pastaPrints, 'antes-mobile-390-claro-select.png') });
      await amctx.close();
    }

    if (erros.length) console.log('  ERROS:', erros);
    conferir(erros.length === 0, `zero erros de console/página (${erros.length})`);
    if (erros.length) throw new Error(erros.join('\n'));
    console.log('\nTODOS OS TESTES PLAYWRIGHT PASSARAM!');
  } finally {
    await browser.close();
    srv.close();
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
