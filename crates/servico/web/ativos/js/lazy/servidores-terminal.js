// Terminal SSH interativo (POST + SSE, PTY real, ANSI CSP-safe, mobile sticky Ctrl, ABNT2)
// (CADERNO-TELA-SERVIDORES v1.1 W-149, W-152). Sem HTML cru, sem estilo inline, sem log de stdin.

import { h, botao, limpar } from '../dom.js';
import { revelarEm, contarOcultos } from '../revelar.js';
import { ehSoApps } from '../estado.js';
import { ErroApi, mensagemAmigavel } from '../api.js';
import { abrirDialogo, confirmar, avisar } from '../dialogos.js';
import { txt } from '../util.js';
import {
  apiServidores, storeServidores, ROTULO_AMBIENTE,
  ambienteCritico, servidorBloqueado, clampTerminal, revelarSpan, revelarTexto,
  garantirCssServidores, copiarTextoSeguro, podeGerirServidores,
} from './servidores-api.js';

const MAX_LINHAS_SCROLLBACK = 5000;
const MAX_CARGA_ENTRADA = 65536;
const ESC = String.fromCharCode(27);
// CSI completa (ESC [ params interm final), OSC (BEL ou ST), charset ESC(X/ESC)X e ESC simples
const RE_ANSI = new RegExp(
  `${ESC}(?:\\[([0-?]*)([ -/]*)([@-~])|\\][^\\x07${ESC}]*(?:\\x07|${ESC}\\\\)|[()][0-9A-Za-z]|[=>78cDEHM])`,
  'g',
);

/** Converte tecla alfabética combinada com Ctrl sticky em caractere de controle (\x01..\x1a). */
export function converterTeclaCtrl(tecla) {
  const s = txt(tecla);
  if (s.length !== 1) return '';
  const code = s.toUpperCase().charCodeAt(0);
  if (code >= 65 && code <= 90) return String.fromCharCode(code - 64);
  if (s === '[') return ESC;
  return '';
}

function classesDoEstado(est) {
  const c = [];
  if (est.bold) c.push('ansi-bold');
  if (est.inv) c.push('ansi-inv');
  if (est.fg !== null) c.push(`ansi-fg-${est.fg}`);
  if (est.bg !== null) c.push(`ansi-bg-${est.bg}`);
  return c;
}

function aplicarSgr(est, params) {
  const cods = (params || '0').split(';').map((x) => (x === '' ? 0 : Number(x)));
  for (let i = 0; i < cods.length; i++) {
    const n = cods[i];
    if (n === 0) { est.fg = null; est.bg = null; est.bold = false; est.inv = false; }
    else if (n === 1) est.bold = true;
    else if (n === 22) est.bold = false;
    else if (n === 7) est.inv = true;
    else if (n === 27) est.inv = false;
    else if (n >= 30 && n <= 37) est.fg = n - 30;
    else if (n >= 90 && n <= 97) est.fg = n - 82;
    else if (n === 39) est.fg = null;
    else if (n >= 40 && n <= 47) est.bg = n - 40;
    else if (n >= 100 && n <= 107) est.bg = n - 92;
    else if (n === 49) est.bg = null;
    else if (n === 38 || n === 48) {
      const modo = cods[i + 1];
      if (modo === 5) {
        const idx = Number(cods[i + 2]);
        i += 2;
        if (Number.isInteger(idx) && idx >= 0 && idx <= 15) {
          if (n === 38) est.fg = idx;
          else est.bg = idx;
        }
      } else if (modo === 2) {
        i += 4; // consome r;g;b sem vazar como códigos SGR
      }
    }
  }
}

/** Parser SGR puro que devolve segmentos de texto com classes CSS estáticas (.ansi-*). */
export function segmentarAnsi(texto, estadoInicial = { fg: null, bg: null, bold: false, inv: false }) {
  const est = { ...estadoInicial };
  const out = [];
  const str = txt(texto);
  let ult = 0;

  RE_ANSI.lastIndex = 0;
  let m;
  while ((m = RE_ANSI.exec(str))) {
    if (m.index > ult) out.push({ texto: str.slice(ult, m.index), classes: classesDoEstado(est) });
    ult = RE_ANSI.lastIndex;
    if (m[3] === 'm' && !m[2]) aplicarSgr(est, m[1]);
  }
  if (ult < str.length) out.push({ texto: str.slice(ult), classes: classesDoEstado(est) });
  return { segmentos: out, estado: est };
}

/** Sincroniza resolução HiDPI do <canvas> apenas por atributos width/height (sem estilo inline). */
export function sincronizarCanvasHiDpi(canvas, largCss, altCss, dpr = 1) {
  const esc = Math.max(1, Number(dpr) || 1);
  canvas.width = Math.max(1, Math.round((Number(largCss) || 320) * esc));
  canvas.height = Math.max(1, Math.round((Number(altCss) || 200) * esc));
  const ctx = canvas.getContext && canvas.getContext('2d');
  if (ctx && typeof ctx.setTransform === 'function') ctx.setTransform(esc, 0, 0, esc, 0, 0);
  return { width: canvas.width, height: canvas.height };
}

/** Monta aba de Terminal SSH interativo (W-149, W-152). */
export function montarTerminalSsh(el, deps = {}) {
  const srv = deps.servidor || {};
  const apiSrv = deps.api || apiServidores;
  const store = deps.store || storeServidores;
  if (ehSoApps()) {
    limpar(el, h('div.faixa.erro', { role: 'alert' }, 'Terminal SSH indisponível no escopo somente aplicativos (403).'));
    return {
      async abrir() {}, enviarTexto() {}, colarSeguro() {}, redimensionar() {}, encerrarPorSeguranca() {},
      obterEstado: () => ({ situacao: 'bloqueado' }), destruir() {},
    };
  }
  garantirCssServidores();

  let terminalId = txt(deps.terminal_id);
  let situacao = 'ocioso'; // ocioso | conectando | conectado | reconectando | encerrado | bloqueado
  let ultimoSeq = 0;
  let colsAtuais = 80;
  let rowsAtuais = 24;
  let fonte = null;
  let filaEntrada = '';
  let timerEnvio = null;
  let timerResize = null;
  let ctrlArmado = false;
  let estAnsi = { fg: null, bg: null, bold: false, inv: false };
  let linhas = []; // { celulas: [{ ch, cls }], texto: string, no: HTMLElement }
  let colCursor = 0;
  let decodificadorUtf8 = typeof TextDecoder === 'function' ? new TextDecoder('utf-8', { fatal: false }) : null;
  let destruido = false;
  let ro = null;

  const badgeEstado = h('span.selo', 'Conectando…');
  const spanTitulo = h('span.apoio');
  const faixaBloqueio = h('div.srv-alerta-critico', { hidden: true, role: 'alert' });
  const btIrFim = botao('Ir ao fim', { classe: 'primario pequeno', hidden: true }, () => {
    palco.scrollTop = palco.scrollHeight;
    btIrFim.hidden = true;
  });
  const btReabrir = botao('Abrir novo terminal', { classe: 'primario pequeno', hidden: true }, () => {
    terminalId = '';
    ultimoSeq = 0;
    btReabrir.hidden = true;
    abrir();
  });

  const sondaCelula = h('span.srv-medida-celula', { 'aria-hidden': 'true' }, 'MMMMMMMMMM');
  const listaLinhasEl = h('div');
  const palco = h('div.srv-term-palco', {
    role: 'region',
    'aria-label': `Terminal SSH ${revelarTexto(srv.nome, srv.id)}`,
    tabindex: '0',
    on: {
      scroll: () => {
        const noFundo = (palco.scrollHeight - palco.scrollTop - palco.clientHeight) < 28;
        btIrFim.hidden = noFundo;
      },
    },
  }, sondaCelula, listaLinhasEl);

  const campoIme = h('input.srv-term-ime', {
    type: 'text',
    autocomplete: 'off',
    autocapitalize: 'off',
    autocorrect: 'off',
    spellcheck: 'false',
    placeholder: 'Digite comandos aqui ou toque nas teclas abaixo (Shift+Esc devolve foco)…',
    'aria-label': 'Entrada do terminal SSH',
  });

  function reiniciarDecodificador() {
    decodificadorUtf8 = typeof TextDecoder === 'function' ? new TextDecoder('utf-8', { fatal: false }) : null;
  }

  function decodificarBase64Stream(b64) {
    const bin = typeof atob === 'function' ? atob(txt(b64)) : Buffer.from(txt(b64), 'base64').toString('binary');
    const bytesArr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytesArr[i] = bin.charCodeAt(i);
    if (decodificadorUtf8) return decodificadorUtf8.decode(bytesArr, { stream: true });
    return bin;
  }

  function definirSituacao(nova, detalhe = '') {
    situacao = nova;
    const rot = {
      ocioso: 'Pronto', conectando: 'Conectando…', conectado: 'Conectado',
      reconectando: 'Reconectando…', encerrado: detalhe || 'Encerrado', bloqueado: detalhe || 'Bloqueado',
    };
    badgeEstado.textContent = rot[nova] || nova;
    const travado = nova === 'encerrado' || nova === 'bloqueado';
    campoIme.disabled = travado;
  }

  function criarLinhaAberta() {
    const no = h('div.srv-term-linha');
    const linha = { celulas: [], texto: '', no };
    linhas.push(linha);
    listaLinhasEl.append(no);
    while (linhas.length > MAX_LINHAS_SCROLLBACK) {
      const removida = linhas.shift();
      if (removida && removida.no) removida.no.remove();
    }
    return linha;
  }

  function linhaAtual() {
    return linhas.length ? linhas[linhas.length - 1] : criarLinhaAberta();
  }

  function renderizarLinha(linha) {
    linha.texto = linha.celulas.map((c) => c.ch).join('');
    if (!linha.celulas.length) {
      limpar(linha.no, ' ');
      return;
    }
    const runs = [];
    let cls = linha.celulas[0].cls;
    let buf = '';
    for (const cel of linha.celulas) {
      if (cel.cls !== cls) {
        runs.push({ cls, texto: buf });
        cls = cel.cls;
        buf = cel.ch;
      } else {
        buf += cel.ch;
      }
    }
    if (buf) runs.push({ cls, texto: buf });

    const filhos = runs.map((r) => {
      const sp = h(r.cls ? `span.${r.cls.split(' ').join('.')}` : 'span');
      revelarEm(sp, r.texto);
      return sp;
    });
    limpar(linha.no, ...filhos);
  }

  function limparTela(resetarSgr = true) {
    linhas = [];
    colCursor = 0;
    if (resetarSgr) estAnsi = { fg: null, bg: null, bold: false, inv: false };
    limpar(listaLinhasEl);
  }

  function anexarSaida(texto) {
    if (destruido || situacao === 'bloqueado') return;
    const str = txt(texto);
    if (!str) return;
    const estavaNoFundo = !palco.scrollHeight || (palco.scrollHeight - palco.scrollTop - palco.clientHeight) < 28;
    const sujas = new Set();

    const gravarTexto = (trecho) => {
      const clsAtual = classesDoEstado(estAnsi).join(' ');
      for (const ch of trecho) {
        if (ch === '\r') {
          colCursor = 0;
        } else if (ch === '\n') {
          const prev = linhaAtual();
          sujas.add(prev);
          const nova = criarLinhaAberta();
          sujas.add(nova);
          colCursor = 0;
        } else if (ch === '\b') {
          colCursor = Math.max(0, colCursor - 1);
        } else {
          const lin = linhaAtual();
          while (lin.celulas.length < colCursor) lin.celulas.push({ ch: ' ', cls: '' });
          lin.celulas[colCursor] = { ch, cls: clsAtual };
          colCursor++;
          sujas.add(lin);
        }
      }
    };

    RE_ANSI.lastIndex = 0;
    let ult = 0;
    let m;
    while ((m = RE_ANSI.exec(str))) {
      if (m.index > ult) gravarTexto(str.slice(ult, m.index));
      ult = RE_ANSI.lastIndex;
      const fin = m[3];
      if (!fin) continue; // OSC, charset ou ESC simples consumidos sem vazar
      if (fin === 'm' && !m[2]) {
        aplicarSgr(estAnsi, m[1]);
      } else if (fin === 'K' && !m[2]) {
        const lin = linhaAtual();
        const modo = Number(m[1] || 0);
        if (modo === 0) lin.celulas.length = Math.min(lin.celulas.length, colCursor);
        else if (modo === 1) {
          for (let j = 0; j < Math.min(colCursor, lin.celulas.length); j++) lin.celulas[j] = { ch: ' ', cls: '' };
        } else if (modo === 2) lin.celulas.length = 0;
        sujas.add(lin);
      } else if (fin === 'J' && !m[2]) {
        const modo = Number(m[1] || 0);
        if (modo === 2 || modo === 3) {
          sujas.clear();
          limparTela(false);
        }
      } else if ((fin === 'H' || fin === 'f') && !m[2]) {
        colCursor = 0;
      } else if (fin === 'G' && !m[2]) {
        colCursor = Math.max(0, Number(m[1] || 1) - 1);
      } else if (fin === 'D' && !m[2]) {
        colCursor = Math.max(0, colCursor - Math.max(1, Number(m[1] || 1)));
      } else if (fin === 'C' && !m[2]) {
        colCursor += Math.max(1, Number(m[1] || 1));
      }
    }
    if (ult < str.length) gravarTexto(str.slice(ult));

    for (const lin of sujas) renderizarLinha(lin);

    if (estavaNoFundo) {
      palco.scrollTop = palco.scrollHeight;
      btIrFim.hidden = true;
    } else {
      btIrFim.hidden = false;
    }
  }

  async function descarregarEntrada() {
    timerEnvio = null;
    if (!filaEntrada || !terminalId || situacao !== 'conectado') return;
    const lote = filaEntrada.slice(0, MAX_CARGA_ENTRADA);
    filaEntrada = filaEntrada.slice(MAX_CARGA_ENTRADA);
    try {
      await apiSrv.enviarEntradaTerminal(srv.id, terminalId, { dados: lote });
      if (filaEntrada) timerEnvio = setTimeout(descarregarEntrada, 16);
    } catch (e) {
      if (e instanceof ErroApi && e.status === 429) {
        filaEntrada = lote + filaEntrada;
        timerEnvio = setTimeout(descarregarEntrada, (e.esperarS || 1) * 1000);
        return;
      }
      avisar(mensagemAmigavel(e), true);
    }
  }

  function enviarTexto(texto) {
    if (!texto || !terminalId || situacao === 'bloqueado' || situacao === 'encerrado') return;
    filaEntrada += String(texto);
    if (!timerEnvio) timerEnvio = setTimeout(descarregarEntrada, 16);
  }

  function fecharFonte() {
    if (fonte && typeof fonte.close === 'function') {
      try { fonte.close(); } catch { /* noop */ }
    }
    fonte = null;
  }

  function conectarFluxo() {
    fecharFonte();
    const EsCtor = deps.EventSourceImpl || globalThis.EventSource;
    if (typeof EsCtor !== 'function') {
      definirSituacao('conectado');
      return;
    }
    const url = apiSrv.urlFluxoTerminal(srv.id, terminalId, ultimoSeq || undefined);
    fonte = new EsCtor(url, { withCredentials: true });
    fonte.addEventListener('open', () => definirSituacao('conectado'));
    fonte.addEventListener('saida', (ev) => {
      try {
        const d = JSON.parse(ev.data || '{}');
        if (Number.isFinite(Number(d.seq))) ultimoSeq = Number(d.seq);
        if (d.dados_b64) anexarSaida(decodificarBase64Stream(d.dados_b64));
        else if (d.dados) anexarSaida(d.dados);
      } catch { /* payload malformado ignorado */ }
    });
    fonte.addEventListener('titulo', (ev) => {
      try {
        const d = JSON.parse(ev.data || '{}');
        revelarEm(spanTitulo, txt(d.titulo));
        if (deps.aoAtualizarTitulo) deps.aoAtualizarTitulo(revelarTexto(d.titulo));
      } catch { /* noop */ }
    });
    fonte.addEventListener('truncado', () => {
      anexarSaida('\n[Saída anterior truncada pelo buffer]\n');
    });
    fonte.addEventListener('encerrado', (ev) => {
      let det = 'sem código';
      try {
        const d = JSON.parse(ev.data || '{}');
        det = Number.isInteger(d.codigo_saida) ? `código ${d.codigo_saida}` : txt(d.motivo, 'sem código');
      } catch { /* noop */ }
      fecharFonte();
      reiniciarDecodificador();
      definirSituacao('encerrado', `Encerrado · ${det}`);
      btReabrir.hidden = false;
    });
    fonte.addEventListener('error', () => {
      if (situacao === 'encerrado' || situacao === 'bloqueado') return;
      if (fonte && fonte.readyState === 2) {
        encerrarPorSeguranca('Conexão encerrada pelo servidor (401/revogada) — terminal bloqueado e buffer limpo.');
        return;
      }
      definirSituacao('reconectando');
    });
  }

  async function abrir() {
    if (servidorBloqueado(srv.estado_conexao)) {
      encerrarPorSeguranca(`Servidor bloqueado (${txt(srv.estado_conexao)}).`);
      return;
    }
    reiniciarDecodificador();
    faixaBloqueio.hidden = true;
    definirSituacao('conectando');
    try {
      if (!terminalId) {
        if (ambienteCritico(srv.ambiente) && !podeGerirServidores()) {
          encerrarPorSeguranca('Abrir terminal em produção/banco exige papel administrador + Nível 3 (403).');
          return;
        }
        const dim = clampTerminal(colsAtuais, rowsAtuais);
        const { dados } = await apiSrv.abrirTerminal(srv.id, {
          cols: dim.cols,
          rows: dim.rows,
          pasta_inicial: deps.pasta_inicial || srv.pasta_padrao || undefined,
          nivel3: ambienteCritico(srv.ambiente),
        });
        terminalId = txt(dados.terminal_id);
        if (dados.cols) colsAtuais = Number(dados.cols);
        if (dados.rows) rowsAtuais = Number(dados.rows);
      }
      conectarFluxo();
      definirSituacao('conectado');
    } catch (e) {
      definirSituacao('encerrado', 'Falha na abertura');
      faixaBloqueio.hidden = false;
      faixaBloqueio.textContent = mensagemAmigavel(e);
      btReabrir.hidden = false;
    }
  }

  async function redimensionar(cols, rows) {
    const dim = clampTerminal(cols, rows);
    if (dim.cols === colsAtuais && dim.rows === rowsAtuais) return dim;
    colsAtuais = dim.cols;
    rowsAtuais = dim.rows;
    if (terminalId && situacao === 'conectado') {
      try { await apiSrv.redimensionarTerminal(srv.id, terminalId, dim.cols, dim.rows); } catch { /* noop */ }
    }
    return dim;
  }

  function encerrarPorSeguranca(motivo = 'Chave do servidor alterada ou sessão revogada. Fluxo encerrado e tela limpa.') {
    fecharFonte();
    reiniciarDecodificador();
    filaEntrada = '';
    if (timerEnvio) { clearTimeout(timerEnvio); timerEnvio = null; }
    limparTela();
    definirSituacao('bloqueado', 'Bloqueado');
    faixaBloqueio.hidden = false;
    faixaBloqueio.textContent = motivo;
    btReabrir.hidden = true;
  }

  function confirmarColagemSegura(texto, ocultos) {
    return new Promise((resolver) => {
      let ok = false;
      const pre = h('pre.srv-s24-cru.mono', { tabindex: '0' });
      revelarEm(pre, texto);
      const aviso = h('p',
        `O conteúdo contém ${texto.length} caractere(s)${ocultos > 0 ? `, incluindo ${ocultos} caractere(s) oculto(s) M-73` : ''} ou múltiplas linhas. Revise antes de enviar ao servidor `,
        revelarSpan('mono', srv.nome || srv.id),
        ':');
      const dlg = abrirDialogo({
        titulo: 'Confirmar colagem no terminal SSH',
        corpo: [aviso, pre],
        rodape: [
          botao('Cancelar', {}, () => dlg.close()),
          botao('Colar no terminal', { classe: ambienteCritico(srv.ambiente) ? 'perigo' : 'primario', 'data-confirmar': '' }, () => {
            ok = true;
            dlg.close();
          }),
        ],
        aoFechar: () => resolver(ok),
      });
    });
  }

  async function colarSeguro(textoBruto) {
    let texto = textoBruto;
    if (texto === undefined && typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.readText) {
      try { texto = await navigator.clipboard.readText(); } catch { texto = ''; }
    }
    if (!texto) return false;
    const ocultos = contarOcultos(texto);
    const perigoso = texto.includes('\n') || ocultos > 0;
    if (perigoso) {
      const ok = await confirmarColagemSegura(texto, ocultos);
      if (!ok) return false;
    }
    enviarTexto(texto);
    return true;
  }

  // Botão sticky Ctrl (W-152)
  const btCtrl = botao('Ctrl', {
    classe: 'term-tecla',
    'aria-pressed': 'false',
    'data-tecla-ctrl': '1',
  }, () => {
    ctrlArmado = !ctrlArmado;
    btCtrl.setAttribute('aria-pressed', String(ctrlArmado));
    campoIme.focus();
  });

  function desarmarCtrl() {
    if (!ctrlArmado) return;
    ctrlArmado = false;
    btCtrl.setAttribute('aria-pressed', 'false');
  }

  // Captura de teclado respeitando ABNT2 AltGr (D-11), Ctrl+Shift+V/C e Shift+Esc
  function tratarTecla(e) {
    if (e.isComposing) return;
    if (e.ctrlKey && e.altKey) return; // Preserva AltGr ABNT2
    if (typeof e.getModifierState === 'function' && e.getModifierState('AltGraph')) return;

    // Deixa Ctrl+Shift+V e Ctrl+Shift+C passarem para colagem/cópia do navegador
    if (e.ctrlKey && e.shiftKey && (e.key === 'V' || e.key === 'v' || e.key === 'C' || e.key === 'c')) return;

    if (e.shiftKey && e.key === 'Escape') {
      e.preventDefault();
      cab.focus();
      return;
    }
    // Suprime atalhos da casca enquanto focado no terminal
    if ((e.ctrlKey && (e.key === 'k' || e.key === 'b' || e.key === 'K' || e.key === 'B'))
      || (e.altKey && (e.key === 'w' || /^[1-9]$/.test(e.key)))) {
      e.preventDefault();
      e.stopPropagation();
    }

    if (ctrlArmado && e.key && e.key.length === 1) {
      const seq = converterTeclaCtrl(e.key);
      desarmarCtrl();
      if (seq) {
        e.preventDefault();
        enviarTexto(seq);
        return;
      }
    }
    if (e.ctrlKey && !e.altKey && !e.shiftKey && e.key && e.key.length === 1) {
      const seq = converterTeclaCtrl(e.key);
      if (seq) {
        e.preventDefault();
        enviarTexto(seq);
        return;
      }
    }
    const especiais = {
      Enter: '\r', Backspace: '\x7f', Tab: '\t', Escape: ESC,
      ArrowUp: `${ESC}[A`, ArrowDown: `${ESC}[B`, ArrowRight: `${ESC}[C`, ArrowLeft: `${ESC}[D`,
    };
    if (especiais[e.key]) {
      e.preventDefault();
      enviarTexto(especiais[e.key]);
    }
  }

  const tratarPaste = (e) => {
    e.preventDefault();
    const texto = e.clipboardData && typeof e.clipboardData.getData === 'function'
      ? e.clipboardData.getData('text/plain')
      : '';
    colarSeguro(texto);
  };

  campoIme.addEventListener('keydown', tratarTecla);
  campoIme.addEventListener('paste', tratarPaste);
  campoIme.addEventListener('input', (e) => {
    const val = txt(campoIme.value);
    if (!val) return;
    campoIme.value = '';
    if (e && e.inputType === 'insertFromPaste') {
      colarSeguro(val);
      return;
    }
    if (ctrlArmado) {
      const seq = converterTeclaCtrl(val[0]);
      desarmarCtrl();
      if (seq) {
        enviarTexto(seq + val.slice(1));
        return;
      }
    }
    enviarTexto(val);
  });
  palco.addEventListener('keydown', tratarTecla);
  palco.addEventListener('paste', tratarPaste);

  // Barra virtual mobile (.term-teclas-mob, W-152)
  const teclasFixas = [
    ['Esc', ESC], ['Tab', '\t'],
    ['↑', `${ESC}[A`], ['↓', `${ESC}[B`], ['←', `${ESC}[D`], ['→', `${ESC}[C`],
    ['/', '/'], ['-', '-'], ['|', '|'],
  ];
  const barraTeclas = h('div.term-teclas-mob',
    { role: 'toolbar', 'aria-label': 'Teclas especiais do terminal' },
    ...teclasFixas.slice(0, 2).map(([rot, seq]) => botao(rot, { classe: 'term-tecla' }, () => enviarTexto(seq))),
    btCtrl,
    ...teclasFixas.slice(2).map(([rot, seq]) => botao(rot, { classe: 'term-tecla' }, () => enviarTexto(seq))),
    botao('Colar', { classe: 'term-tecla' }, () => colarSeguro()),
  );

  // Cabeçalho da aba (W-149 #2, M-73)
  const cab = h('div.srv-term-cab', { tabindex: '-1' },
    h('div.srv-card-meta',
      h('strong', revelarSpan('', srv.nome || srv.id, 'Terminal SSH')),
      revelarSpan('mono', `${txt(srv.usuario_remoto)}@${txt(srv.host)}`),
      srv.ambiente ? h('span', { classe: ambienteCritico(srv.ambiente) ? 'selo srv-amb-prod' : 'selo' }, ROTULO_AMBIENTE[srv.ambiente] || txt(srv.ambiente)) : null,
      badgeEstado,
      Number.isFinite(Number(srv.rtt_ms)) ? h('span.srv-rtt', `${Math.round(Number(srv.rtt_ms))} ms`) : null,
      spanTitulo,
    ),
    h('div.srv-card-acoes',
      botao('Colar', { classe: 'fantasma pequeno' }, () => colarSeguro()),
      botao('Copiar', { classe: 'fantasma pequeno', icone: 'copiar' }, async () => {
        const ok = await copiarTextoSeguro(linhas.map((l) => l.texto).join('\n'));
        avisar(ok ? 'Saída copiada.' : 'Nada para copiar.', !ok);
      }),
      botao('Limpar tela', { classe: 'fantasma pequeno' }, () => limparTela(true)),
      deps.aoAbrirSftp ? botao('Arquivos SFTP', { classe: 'fantasma pequeno', icone: 'pasta' }, () => deps.aoAbrirSftp(srv)) : null,
      deps.aoDividir ? botao('Dividir', { classe: 'fantasma pequeno', icone: 'dividir' }, () => deps.aoDividir()) : null,
      botao('Encerrar', { classe: 'perigo pequeno', icone: 'fechar' }, async () => {
        if (terminalId && situacao === 'conectado') {
          const ok = await confirmar({
            titulo: 'Encerrar terminal SSH',
            texto: `Encerrar a sessão PTY ativa em ${revelarTexto(srv.nome, srv.id)}?`,
            rotuloOk: 'Encerrar',
            perigo: true,
          });
          if (!ok) return;
          try { await apiSrv.fecharTerminal(srv.id, terminalId); } catch (e) { avisar(mensagemAmigavel(e), true); }
        }
        fecharFonte();
        definirSituacao('encerrado', 'Encerrado');
        if (deps.aoEncerrar) deps.aoEncerrar();
      }),
    ),
  );

  const faixaProd = ambienteCritico(srv.ambiente)
    ? h('div.srv-term-faixa-prod', { role: 'status' }, `Atenção: terminal conectado em ambiente ${ROTULO_AMBIENTE[srv.ambiente] || txt(srv.ambiente)}.`)
    : null;

  limpar(el, h('div.srv-term-wrap', cab, faixaProd, faixaBloqueio, palco, btIrFim, btReabrir, campoIme, barraTeclas));

  // Assinatura de segurança (chave_alterada / logout / 401)
  const desassinarSeg = store.aoBloquearServidor((ev) => {
    if (ev.motivo === 'sessao_encerrada' || ev.servidor_id === srv.id) {
      encerrarPorSeguranca('Chave do servidor alterada ou sessão encerrada — terminal bloqueado e buffer limpo.');
    }
  });

  // Retomada pós-suspensão (D-17)
  const onRetomou = () => {
    if (terminalId && situacao !== 'encerrado' && situacao !== 'bloqueado') conectarFluxo();
  };
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('app:retomou', onRetomou);
  }

  // ResizeObserver com debounce 120 ms e medição real da célula Geist Mono (W-149 #3)
  function medirCelula() {
    if (typeof sondaCelula.getBoundingClientRect === 'function') {
      const r = sondaCelula.getBoundingClientRect();
      if (r && r.width > 0 && r.height > 0) return { larg: r.width / 10, alt: r.height };
    }
    return { larg: 8, alt: 19 };
  }

  if (typeof ResizeObserver === 'function') {
    ro = new ResizeObserver((entries) => {
      const rect = entries[0] && entries[0].contentRect;
      if (!rect || !rect.width || !rect.height) return;
      if (timerResize) clearTimeout(timerResize);
      timerResize = setTimeout(() => {
        const cel = medirCelula();
        const c = Math.floor((rect.width - 20) / cel.larg);
        const r = Math.floor((rect.height - 20) / cel.alt);
        redimensionar(c, r);
      }, 120);
    });
    ro.observe(palco);
  }

  return {
    abrir,
    enviarTexto,
    colarSeguro,
    redimensionar,
    encerrarPorSeguranca,
    obterLinhas: () => linhas.map((l) => l.texto),
    obterEstado: () => ({ terminalId, situacao, cols: colsAtuais, rows: rowsAtuais, linhas: linhas.length, ctrlArmado }),
    destruir() {
      destruido = true;
      fecharFonte();
      desassinarSeg();
      if (timerEnvio) clearTimeout(timerEnvio);
      if (timerResize) clearTimeout(timerResize);
      if (ro && typeof ro.disconnect === 'function') ro.disconnect();
      if (typeof window !== 'undefined' && typeof window.removeEventListener === 'function') {
        window.removeEventListener('app:retomou', onRetomou);
      }
      limparTela();
    },
  };
}
