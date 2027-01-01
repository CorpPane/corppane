// Validação visual Playwright do Side Panel (360 px e 430 px, temas claro e escuro)
// e do overlay discreto na aba (Shadow DOM sem armadilha all:initial, ocultamento em captura).

import test from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync, statSync } from 'node:fs';
import { extname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

import { contraste, lerCor } from '../portal-testes/cor.mjs';

const DIR_TESTES = fileURLToPath(new URL('.', import.meta.url));
const DIR_EXTENSAO = resolve(DIR_TESTES, '..', 'extensao');

const MIMES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.woff2': 'font/woff2',
  '.png': 'image/png',
  '.txt': 'text/plain; charset=utf-8',
};

async function iniciarServidorEstatico() {
  const manifest = JSON.parse(readFileSync(join(DIR_EXTENSAO, 'manifest.json'), 'utf8'));
  const csp = manifest.content_security_policy.extension_pages;

  const server = http.createServer((req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    if (u.pathname === '/pagina-hostil') {
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end(
        '<!doctype html><html><head><style>*{font-family:"Times New Roman",serif !important;}</style></head><body><h1>Página de Teste</h1></body></html>',
      );
      return;
    }

    const rel = u.pathname === '/' ? '/sidepanel.html' : u.pathname;
    const caminho = resolve(DIR_EXTENSAO, `.${rel}`);
    if (!caminho.startsWith(DIR_EXTENSAO)) {
      res.writeHead(403);
      res.end('Proibido');
      return;
    }
    try {
      const st = statSync(caminho);
      if (!st.isFile()) throw new Error('não é arquivo');
      const dados = readFileSync(caminho);
      const mime = MIMES[extname(caminho).toLowerCase()] || 'application/octet-stream';
      const headers = { 'Content-Type': mime };
      if (caminho.endsWith('.html')) {
        headers['Content-Security-Policy'] = csp;
      }
      res.writeHead(200, headers);
      res.end(dados);
    } catch {
      res.writeHead(404);
      res.end('Não encontrado');
    }
  });

  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const { port } = server.address();
  return {
    baseUrl: `http://127.0.0.1:${port}`,
    fechar: () => new Promise((r) => server.close(r)),
  };
}

function criarEstadoInicialMock({ conectado, tema }) {
  return {
    ok: true,
    versao: '0.5.1',
    cfg: {
      url_base: conectado ? 'https://orquestrador.exemplo.com' : '',
      conectado,
      sessao: conectado
        ? { id: 1, slug: 'chrome-trabalho', nome: 'Chrome do trabalho', tokenDica: '…a1b2c3', modo: 'todas', estado: 'ativo' }
        : null,
      chave_servidor: conectado ? 'AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE' : null,
      modo: 'grupo',
      pausada: false,
      perguntar_dominio_novo: true,
      allowlist_transfer: [],
      dominios_bloqueados: ['banco.exemplo.com'],
      mensageiros_protegidos: ['web.whatsapp.com', 'web.telegram.org'],
      muse_aprovacao: 'perguntar',
      muse_auto_aprovar: false,
      muse_expandir_pendentes: false,
      muse_preferir_sempre_permitir: false,
      muse_interface_ativa: true,
      muse_mostrar_horarios: true,
      muse_canais_no_final: true,
      muse_som_concluir: true,
      muse_som_aprovar: true,
      paleta: 'grade',
      tema,
      usar_debugger: true,
    },
    runtime: {
      estado_conexao: conectado ? 'conectado' : 'desconectado',
      ultimo_erro: '',
      versao_disponivel: conectado ? '0.3.1' : null,
      atualizar: conectado,
      atividade: conectado ? { comando_id: 12, acao: 'ler', contexto: 'Conferindo tabela de preços' } : null,
      ajuda: conectado ? { motivo: 'Confirme o código 2FA enviado ao seu celular.', tab_id: 10, em: Date.now() } : null,
      aprovacoes_pendentes: conectado
        ? [
            { id: 'apr_1', tipo: 'dominio_novo', acao: 'abrir', dominio: 'parceiro.exemplo.com', contexto: 'Abrir página do relatório' },
            { id: 'apr_2', tipo: 'mensageiro_protegido', acao: 'clicar', dominio: 'web.whatsapp.com', contexto: 'Clicar em botão no canal' },
            { id: 'apr_3', tipo: 'muse_aprovacao', acao: 'muse:aprovar', dominio: 'muse.ai', resumo: 'Enviar e-mail de teste', contexto: 'Risco: escrita · Enviar relatório' },
          ]
        : [],
      historico: conectado
        ? [
            { em: Date.now() - 4_000, acao: 'abrir', resumo: 'Abriu loja.exemplo.com em 2º plano', ok: true },
            { em: Date.now() - 12_000, acao: 'print', resumo: 'Captura concluída (142 KB)', ok: true },
          ]
        : [],
    },
    abaAtiva: { id: 10, titulo: 'Relatório mensal de vendas', url: 'https://loja.exemplo.com/relatorios/mensal' },
    abasGrupo: 3,
    muse: {
      aba_aberta: conectado,
      tab_id: conectado ? 42 : null,
      cota: conectado ? { restante_pct: 82, usado_pct: 18, plano: 'Muse Pro' } : null,
      aprovacoes_hoje: conectado ? 2 : 0,
      ultimas_aprovacoes: conectado
        ? [{ status: 'aprovado', tipo: 'leitura', ferramenta: 'Ler calendário', ts: Date.now() - 30_000 }]
        : [],
      gatilhos: conectado
        ? [{ id: 'g_1', gatilho: '/resumo', atalho: 'Alt+1', texto: 'Resumir entrega' }]
        : [],
      pastas: conectado
        ? { grupos: [{ id: 'p_1', nome: 'Campanhas', cor: 'ultramar', recolhido: false }], atribuicoes: {} }
        : { grupos: [], atribuicoes: {} },
    },
  };
}

async function auditarViewport(page, { largura, tema, tela }) {
  const medicao = await page.evaluate(() => {
    const docEl = document.documentElement;
    const overflowX = docEl.scrollWidth - window.innerWidth;
    const bgHtml = getComputedStyle(docEl).backgroundColor;
    const textoHtml = getComputedStyle(docEl).color;

    const visivel = (el) => {
      if (!el || el.closest('[hidden]')) return false;
      const st = getComputedStyle(el);
      if (st.display === 'none' || st.visibility === 'hidden') return false;
      const r = el.getBoundingClientRect();
      return r.width > 0 && r.height > 0;
    };

    const alvosPequenos = [];
    const seletoresAlvo = 'button, input:not([type="radio"]):not([type="checkbox"]):not([type="hidden"]), select, textarea, .seg-opcao, .aba-item, .check-linha';
    for (const el of document.querySelectorAll(seletoresAlvo)) {
      if (!visivel(el)) continue;
      const r = el.getBoundingClientRect();
      if (r.height < 39.5 || (el.tagName === 'BUTTON' && r.width < 39.5)) {
        alvosPequenos.push({
          tag: el.tagName,
          id: el.id || el.className,
          w: Math.round(r.width),
          h: Math.round(r.height),
        });
      }
    }

    // Verifica <canvas> do avatar 16x16 desenhado de verdade (pixels não-uniformes)
    const cv = document.querySelector('#avatar-marca canvas.av-canvas');
    let avatarDesenhado = false;
    if (cv) {
      const ctx = cv.getContext('2d');
      const data = ctx.getImageData(0, 0, cv.width, cv.height).data;
      const cores = new Set();
      for (let i = 0; i < data.length; i += 4) {
        cores.add(`${data[i]},${data[i + 1]},${data[i + 2]}`);
      }
      avatarDesenhado = cores.size >= 5;
    }

    const barrasAgAtivo = document.querySelectorAll('#indicador-ativo.ag-ativo > i').length;

    const fontesCarregadas = [...document.fonts]
      .filter((f) => f.status === 'loaded')
      .map((f) => f.family.replace(/^["']|["']$/g, ''));

    return {
      overflowX,
      paleta: document.documentElement.getAttribute('data-paleta') || 'grade',
      bgHtml,
      textoHtml,
      alvosPequenos,
      avatarDesenhado,
      barrasAgAtivo,
      fontesCarregadas: [...new Set(fontesCarregadas)],
    };
  });

  assert.equal(medicao.overflowX, 0, `Overflow horizontal (${largura}px, ${tema}, ${tela}): ${medicao.overflowX}px`);
  assert.deepEqual(medicao.alvosPequenos, [], `Alvos < 40px (${largura}px, ${tema}, ${tela}): ${JSON.stringify(medicao.alvosPequenos)}`);
  assert.equal(medicao.avatarDesenhado, true, `Avatar <canvas> 16x16 não foi pintado (${largura}px, ${tema})`);
  assert.equal(medicao.barrasAgAtivo, 3, 'Indicador .ag-ativo deve ter exatamente 3 barrinhas');

  const esperadoBg =
    medicao.paleta === 'oldschool'
      ? tema === 'escuro'
        ? 'rgb(16, 14, 11)'
        : 'rgb(239, 236, 231)'
      : tema === 'escuro'
        ? 'rgb(8, 10, 14)'
        : 'rgb(245, 246, 250)';
  assert.equal(medicao.bgHtml, esperadoBg, `Fundo fora da paleta (${medicao.paleta}/${tema}): ${medicao.bgHtml}`);

  const razaoTexto = contraste(lerCor(medicao.textoHtml), lerCor(medicao.bgHtml));
  assert.ok(razaoTexto >= 10, `Contraste principal baixo (${tema}): ${razaoTexto.toFixed(2)}:1`);
}

test('Playwright: Side Panel em 360px e 430px (claro e escuro), 0 overflow, alvos >= 40px, 0 erros CSP/console', async (t) => {
  const srv = await iniciarServidorEstatico();
  t.after(() => srv.fechar());

  const browser = await chromium.launch({ headless: true });
  t.after(() => browser.close());

  for (const largura of [360, 430]) {
    for (const tema of ['claro', 'escuro']) {
      // 1. Tela de Pareamento (desconectado)
      const ctxParear = await browser.newContext({ viewport: { width: largura, height: 780 } });
      const pageParear = await ctxParear.newPage();
      const errosParear = [];
      pageParear.on('console', (m) => { if (m.type() === 'error') errosParear.push(m.text()); });
      pageParear.on('pageerror', (e) => errosParear.push(String(e)));

      const estadoDesc = criarEstadoInicialMock({ conectado: false, tema });
      await pageParear.addInitScript((st) => {
        window.__ORQ_VIOLACOES_CSP__ = [];
        document.addEventListener('securitypolicyviolation', (ev) => {
          window.__ORQ_VIOLACOES_CSP__.push(`${ev.violatedDirective}:${ev.blockedURI}`);
        });
        window.__ORQ_BRIDGE__ = {
          enviar: async (msg) => (msg.tipo === 'ORQ_OBTER_ESTADO' ? st : { ok: true }),
          assinar: () => {},
        };
      }, estadoDesc);

      await pageParear.goto(`${srv.baseUrl}/sidepanel.html`, { waitUntil: 'networkidle' });
      await pageParear.evaluate(() => document.fonts.ready);
      await auditarViewport(pageParear, { largura, tema, tela: 'parear' });
      const cspParear = await pageParear.evaluate(() => window.__ORQ_VIOLACOES_CSP__);
      assert.deepEqual(errosParear, [], `Erros console (${largura}px ${tema} parear): ${errosParear.join('; ')}`);
      assert.deepEqual(cspParear, [], `Violações CSP (${largura}px ${tema} parear): ${cspParear.join('; ')}`);
      await ctxParear.close();

      // 2. Tela Conectada (Painel, Caixa e Ajustes)
      const ctxCon = await browser.newContext({ viewport: { width: largura, height: 780 } });
      const pageCon = await ctxCon.newPage();
      const errosCon = [];
      pageCon.on('console', (m) => { if (m.type() === 'error') errosCon.push(m.text()); });
      pageCon.on('pageerror', (e) => errosCon.push(String(e)));

      const estadoCon = criarEstadoInicialMock({ conectado: true, tema });
      await pageCon.addInitScript((st) => {
        window.__ORQ_VIOLACOES_CSP__ = [];
        document.addEventListener('securitypolicyviolation', (ev) => {
          window.__ORQ_VIOLACOES_CSP__.push(`${ev.violatedDirective}:${ev.blockedURI}`);
        });
        window.__ORQ_BRIDGE__ = {
          enviar: async (msg) => {
            if (msg.tipo === 'ORQ_OBTER_ESTADO') return st;
            if (msg.tipo === 'ORQ_LISTAR_EQUIPE') {
              return {
                ok: true,
                funcionarios: [
                  { id: 1, slug: 'coordenador', nome: 'Coordenação', papel: 'Gestão' },
                  { id: 2, slug: 'frontend', nome: 'Interface', papel: 'UI' },
                ],
              };
            }
            if (msg.tipo === 'ORQ_SALVAR_CONFIG') {
              Object.assign(st.cfg, msg.parcial || {});
              return { ok: true, cfg: st.cfg };
            }
            return { ok: true };
          },
          assinar: () => {},
        };
      }, estadoCon);

      await pageCon.goto(`${srv.baseUrl}/sidepanel.html`, { waitUntil: 'networkidle' });
      await pageCon.evaluate(() => document.fonts.ready);
      await auditarViewport(pageCon, { largura, tema, tela: 'painel' });

      await pageCon.click('#aba-btn-muse');
      await auditarViewport(pageCon, { largura, tema, tela: 'muse' });
      const valMuse = await pageCon.locator('#sel-muse-aprovacao').inputValue();
      assert.equal(valMuse, 'perguntar', 'Política padrão da Meta Muse AI deve iniciar em perguntar');
      assert.equal(await pageCon.locator('#chk-muse-auto-aprovar').isChecked(), false);
      assert.equal(await pageCon.locator('#chk-muse-interface').isChecked(), true);

      await pageCon.click('#aba-btn-caixa');
      await auditarViewport(pageCon, { largura, tema, tela: 'caixa' });
      const opcoesEquipe = await pageCon.locator('#sel-equipe option').count();
      assert.equal(opcoesEquipe, 3, 'Seletor de equipe deve mostrar Automático + 2 funcionários');

      await pageCon.click('#aba-btn-ajustes');
      await auditarViewport(pageCon, { largura, tema, tela: 'ajustes' });
      assert.equal(await pageCon.locator('#sel-paleta').inputValue(), 'grade');
      assert.equal(await pageCon.locator('#inp-convite').count(), 1);

      const cspCon = await pageCon.evaluate(() => window.__ORQ_VIOLACOES_CSP__);
      assert.deepEqual(errosCon, [], `Erros console (${largura}px ${tema} conectado): ${errosCon.join('; ')}`);
      assert.deepEqual(cspCon, [], `Violações CSP (${largura}px ${tema} conectado): ${cspCon.join('; ')}`);
      await ctxCon.close();
    }
  }
});

test('Playwright: content-overlay.js (Achado 1: Shadow DOM closed, só isTrusted, sem Retomar, oculta em captura)', async (t) => {
  const srv = await iniciarServidorEstatico();
  t.after(() => srv.fechar());

  const browser = await chromium.launch({ headless: true });
  t.after(() => browser.close());

  const ctx = await browser.newContext({ viewport: { width: 390, height: 844 } });
  const page = await ctx.newPage();
  const erros = [];
  page.on('pageerror', (e) => erros.push(String(e)));

  // Espião de teste apenas para medir fonte/coordenadas sem alterar o comportamento mode: 'closed' para a página.
  await page.addInitScript(() => {
    window.__ORQ_OVERLAY_MSGS__ = [];
    window.__ORQ_OUVINTES__ = [];
    window.__ORQ_SHADOW_TESTE__ = null;
    const origAttach = Element.prototype.attachShadow;
    Element.prototype.attachShadow = function (init) {
      const sr = origAttach.call(this, init);
      if (this.id === 'orquestrador-chrome-overlay-v3') {
        window.__ORQ_SHADOW_MODO__ = init?.mode;
        window.__ORQ_SHADOW_TESTE__ = sr;
      }
      return sr;
    };
    window.chrome = {
      runtime: {
        sendMessage: async (m) => { window.__ORQ_OVERLAY_MSGS__.push(m); },
        onMessage: { addListener: (fn) => window.__ORQ_OUVINTES__.push(fn) },
      },
    };
  });

  await page.goto(`${srv.baseUrl}/pagina-hostil`, { waitUntil: 'load' });
  await page.addScriptTag({ url: `${srv.baseUrl}/content-overlay.js` });

  // 1. Monta overlay e verifica Shadow DOM fechado, fonte sans-serif, 3 barrinhas, ocultamento em captura e recusa de clique sintético
  const fase1 = await page.evaluate(() => {
    for (const fn of window.__ORQ_OUVINTES__) {
      fn({ tipo: 'ORQ_OVERLAY_ATUALIZAR', estado: 'executando', acao: 'ler', contexto: 'Lendo página de teste' }, {}, () => {});
    }
    const host = document.getElementById('orquestrador-chrome-overlay-v3');
    const sr = window.__ORQ_SHADOW_TESTE__;
    const dock = sr.querySelector('.dock');
    const fonteDock = getComputedStyle(dock).fontFamily;
    const visivelAntes = getComputedStyle(host).display !== 'none';
    const barras = sr.querySelectorAll('.sinal > i').length;

    // Página hostil não enxerga shadowRoot (mode: closed)
    const shadowPublico = host.shadowRoot;

    // Cliques sintéticos (isTrusted === false) devem ser 100% ignorados
    const botoes = [...sr.querySelectorAll('button')];
    for (const b of botoes) b.click();
    const msgsAposSintetico = [...window.__ORQ_OVERLAY_MSGS__];

    // Ocultamento em print/capturar
    for (const fn of window.__ORQ_OUVINTES__) {
      fn({ tipo: 'ORQ_OVERLAY_OCULTAR_CAPTURA', oculto: true }, {}, () => {});
    }
    const displayDuranteCaptura = getComputedStyle(host).display;

    for (const fn of window.__ORQ_OUVINTES__) {
      fn({ tipo: 'ORQ_OVERLAY_OCULTAR_CAPTURA', oculto: false }, {}, () => {});
    }
    const displayAposCaptura = getComputedStyle(host).display;

    const rPausar = botoes.find((b) => b.textContent === 'Pausar').getBoundingClientRect();
    const rParar = botoes.find((b) => b.textContent === 'Parar').getBoundingClientRect();

    return {
      modoShadow: window.__ORQ_SHADOW_MODO__,
      shadowPublico,
      fonteDock,
      visivelAntes,
      barras,
      msgsAposSintetico,
      displayDuranteCaptura,
      displayAposCaptura,
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
      posPausar: { x: rPausar.left + rPausar.width / 2, y: rPausar.top + rPausar.height / 2 },
      posParar: { x: rParar.left + rParar.width / 2, y: rParar.top + rParar.height / 2 },
    };
  });

  assert.equal(fase1.modoShadow, 'closed', 'Overlay deve usar Shadow DOM mode: closed');
  assert.equal(fase1.shadowPublico, null, 'host.shadowRoot deve ser null para a página');
  assert.equal(fase1.visivelAntes, true);
  assert.equal(fase1.barras, 3);
  assert.deepEqual(fase1.msgsAposSintetico, [], 'Cliques sintéticos (isTrusted=false) nunca devem disparar Pausar/Parar');
  assert.equal(fase1.displayDuranteCaptura, 'none', 'Overlay deve ficar oculto durante print/capturar');
  assert.notEqual(fase1.displayAposCaptura, 'none', 'Overlay deve reaparecer após captura');
  assert.ok(!/Times New Roman/i.test(fase1.fonteDock), `Armadilha all:initial detectada na fonte: ${fase1.fonteDock}`);
  assert.equal(fase1.overflowX, 0);

  // 2. Cliques confiáveis reais do Chromium (isTrusted === true) disparam ORQ_PAUSAR e ORQ_PARAR
  await page.mouse.click(fase1.posPausar.x, fase1.posPausar.y);
  await page.mouse.click(fase1.posParar.x, fase1.posParar.y);

  // 3. No estado pausado, o overlay NÃO oferece Retomar e nunca envia ORQ_RETOMAR mesmo em clique confiável
  const fase2 = await page.evaluate(() => {
    for (const fn of window.__ORQ_OUVINTES__) {
      fn({ tipo: 'ORQ_OVERLAY_ATUALIZAR', estado: 'pausado' }, {}, () => {});
    }
    const sr = window.__ORQ_SHADOW_TESTE__;
    const textosBotoes = [...sr.querySelectorAll('button')].map((b) => ({ texto: b.textContent, desabilitado: b.disabled }));
    return {
      textosBotoes,
      mensagens: [...window.__ORQ_OVERLAY_MSGS__],
    };
  });

  await page.mouse.click(fase1.posPausar.x, fase1.posPausar.y);
  const msgsFinais = await page.evaluate(() => [...window.__ORQ_OVERLAY_MSGS__]);

  assert.deepEqual(fase2.mensagens.map((m) => m.tipo), ['ORQ_PAUSAR', 'ORQ_PARAR']);
  assert.equal(fase2.textosBotoes.some((b) => /retomar/i.test(b.texto)), false, 'Overlay nunca deve oferecer Retomar');
  assert.equal(fase2.textosBotoes[0].desabilitado, true, 'Botão Pausar deve ficar desabilitado quando pausado');
  assert.equal(msgsFinais.some((m) => m.tipo === 'ORQ_RETOMAR'), false, 'Overlay nunca pode emitir ORQ_RETOMAR');

  // 4. Após retomar() no Side Panel, o overlay recebe atualização 'concluido' e reativa o botão Pausar
  const fase3 = await page.evaluate(() => {
    window.__ORQ_OVERLAY_MSGS__.length = 0;
    for (const fn of window.__ORQ_OUVINTES__) {
      fn(
        {
          tipo: 'ORQ_OVERLAY_ATUALIZAR',
          estado: 'concluido',
          contexto: 'CorpPane retomado. Aguardando próximo passo.',
        },
        {},
        () => {},
      );
    }
    const sr = window.__ORQ_SHADOW_TESTE__;
    const dock = sr.querySelector('.dock');
    const btnPausar = sr.querySelectorAll('button')[0];
    const rPausar = btnPausar.getBoundingClientRect();
    return {
      estadoDock: dock.getAttribute('data-estado'),
      textoPausar: btnPausar.textContent,
      desabilitado: btnPausar.disabled,
      posPausar: { x: rPausar.left + rPausar.width / 2, y: rPausar.top + rPausar.height / 2 },
    };
  });
  assert.equal(fase3.estadoDock, 'concluido');
  assert.equal(fase3.textoPausar, 'Pausar');
  assert.equal(fase3.desabilitado, false, 'Botão Pausar deve voltar ativo após retomar()');

  await page.mouse.click(fase3.posPausar.x, fase3.posPausar.y);
  const msgsAposRetomar = await page.evaluate(() => [...window.__ORQ_OVERLAY_MSGS__]);
  assert.deepEqual(msgsAposRetomar.map((m) => m.tipo), ['ORQ_PAUSAR']);

  // 5. Estado ajuda (v0.5.7): auto-expande mesmo se estava recolhido, exibe texto completo sem ellipsis,
  // mostra botão "Já fiz" (exigindo isTrusted) e mantém 0 overflow horizontal em 390 px
  const faseAjuda = await page.evaluate(() => {
    window.__ORQ_OVERLAY_MSGS__.length = 0;
    const sr = window.__ORQ_SHADOW_TESTE__;
    const dock = sr.querySelector('.dock');
    // Simula que a pessoa tinha recolhido antes
    const btnOcultar = [...sr.querySelectorAll('button')].find((b) => b.textContent === 'Ocultar');
    dock.setAttribute('data-recolhido', '1');
    const instrucaoLonga =
      'Faça login no portal com gov.br (certificado digital A1), selecione o perfil de Procuração e clique em Continuar para prosseguir.';
    for (const fn of window.__ORQ_OUVINTES__) {
      fn(
        {
          tipo: 'ORQ_OVERLAY_ATUALIZAR',
          estado: 'ajuda',
          acao: 'ajuda',
          titulo: 'Sua ação é necessária nesta aba',
          contexto: instrucaoLonga,
          detalhe: 'Quando terminar, clique em "Já fiz" aqui ou no painel lateral.',
        },
        {},
        () => {},
      );
    }
    const sub = sr.querySelector('.subtitulo');
    const btnJaFiz = sr.querySelector('button.confirmar');
    // Clique sintético deve ser ignorado
    btnJaFiz.click();
    const msgsSintetico = [...window.__ORQ_OVERLAY_MSGS__];
    const rJaFiz = btnJaFiz.getBoundingClientRect();
    return {
      recolhidoDepois: dock.getAttribute('data-recolhido'),
      estadoDock: dock.getAttribute('data-estado'),
      textoSubtitulo: sub.textContent,
      jaFizVisivel: !btnJaFiz.hidden && rJaFiz.width > 0 && rJaFiz.height >= 36,
      msgsSintetico,
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
      posJaFiz: { x: rJaFiz.left + rJaFiz.width / 2, y: rJaFiz.top + rJaFiz.height / 2 },
      btnOcultarExiste: Boolean(btnOcultar),
    };
  });
  assert.equal(faseAjuda.estadoDock, 'ajuda');
  assert.match(faseAjuda.textoSubtitulo, /certificado digital A1.*Continuar para prosseguir/);
  assert.equal(faseAjuda.jaFizVisivel, true, 'Botão Já fiz deve aparecer visível no modo ajuda');
  assert.deepEqual(faseAjuda.msgsSintetico, [], 'Clique sintético em Já fiz deve ser ignorado');
  assert.equal(faseAjuda.overflowX, 0, 'Overlay em ajuda não pode causar overflow em 390 px');

  await page.mouse.click(faseAjuda.posJaFiz.x, faseAjuda.posJaFiz.y);
  const msgsJaFiz = await page.evaluate(() => [...window.__ORQ_OVERLAY_MSGS__]);
  assert.deepEqual(msgsJaFiz.map((m) => m.tipo), ['ORQ_LIMPAR_AJUDA']);

  // 6. Estado aprovação: NÃO exibe botão "Já fiz" (aprovação continua exclusiva do Side Panel)
  const faseAprov = await page.evaluate(() => {
    for (const fn of window.__ORQ_OUVINTES__) {
      fn(
        {
          tipo: 'ORQ_OVERLAY_ATUALIZAR',
          estado: 'ajuda',
          acao: 'aprovacao',
          titulo: 'Aprovação necessária',
          contexto: 'Aprovação pendente (web.whatsapp.com): Clicando em "Enviar" — clique no ícone CorpPane para aprovar.',
        },
        {},
        () => {},
      );
    }
    const sr = window.__ORQ_SHADOW_TESTE__;
    return {
      jaFizHidden: sr.querySelector('button.confirmar').hidden,
      selo: sr.querySelector('.selo').textContent,
    };
  });
  assert.equal(faseAprov.jaFizHidden, true, 'Modo aprovação nunca pode exibir botão Já fiz na aba');
  assert.equal(faseAprov.selo, 'Aprovação');

  // 7. Trilha de passos em executando/concluido sem overflow
  const faseTrilha = await page.evaluate(() => {
    for (const fn of window.__ORQ_OUVINTES__) {
      fn(
        {
          tipo: 'ORQ_OVERLAY_ATUALIZAR',
          estado: 'concluido',
          acao: 'clicar',
          titulo: 'CorpPane pronto',
          contexto: 'Clique em "Gerar DARF" concluído',
          passos: ['Página carregada', 'Conteúdo lido', 'Clique em "Gerar DARF"'],
        },
        {},
        () => {},
      );
    }
    const sr = window.__ORQ_SHADOW_TESTE__;
    const trilha = sr.querySelector('.trilha');
    return {
      trilhaVisivel: !trilha.hidden,
      trilhaTexto: trilha.textContent,
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
    };
  });
  assert.equal(faseTrilha.trilhaVisivel, true);
  assert.match(faseTrilha.trilhaTexto, /Feito:.*Página carregada → Conteúdo lido → Clique em "Gerar DARF"/);
  assert.equal(faseTrilha.overflowX, 0);

  assert.deepEqual(erros, []);
  await ctx.close();
});
