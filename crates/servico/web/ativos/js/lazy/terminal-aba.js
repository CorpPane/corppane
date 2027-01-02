// Aba de Terminal Interativo da área (Onda 3: POST + SSE com Last-Event-ID, DOM seguro + ANSI 16 cores,
// toggle M-73, redimensionamento cols×rows, barra rápida mobile, estados honestos, limpeza PS-C2/W-95).
// 100% CSP C-8 / Trusted Types: zero element.style, zero HTML cru no DOM, zero log de stdin.

import { h, botao, limpar } from '../dom.js';
import {
  estado, logado, aindaValido, sinalAreaAtual, areaAtual,
} from '../estado.js';
import {
  chamar, enc, novaChave, ErroApi, mensagemAmigavel,
} from '../api.js';
import { Fluxo } from '../sse.js';
import { revelarEm, contarOcultos } from '../revelar.js';
import { abrirDialogo, avisar } from '../dialogos.js';
import { txt, bytesUtf8 } from '../util.js';
import { botaoPedirIa, pedidoInvestigarM73, pedidoCorrigirErro } from './pedir-ia.js';

const RE_COLAGEM_PERIGOSA = /\b(?:sudo|rm\s+-rf|chmod\s+777|dd\s+if=|mkfs|shutdown|reboot)\b/i;

/** Converte tecla combinada com Ctrl sticky em caractere de controle (\x01..\x1a). */
export function converterTeclaCtrl(tecla) {
  const s = String(tecla ?? '');
  if (s.length !== 1) return '';
  const code = s.toUpperCase().charCodeAt(0);
  if (code >= 65 && code <= 90) return String.fromCharCode(code - 64);
  if (s === '[') return '\u001b';
  return '';
}

/** Indica se a colagem merece confirmação (multilinha, ocultos M-73 ou comando perigoso). */
export function colagemExigeConfirmacao(texto, ocultos = 0) {
  const s = String(texto ?? '');
  return s.includes('\n') || ocultos > 0 || RE_COLAGEM_PERIGOSA.test(s);
}

export const ESTADOS_TERM = Object.freeze(['conectando', 'ativo', 'encerrado', 'ocioso']);
export const MAX_ENTRADA_TERM_BYTES = 16 * 1024;
export const MAX_LINHAS_SCROLLBACK = 1500;
export const TETO_TERMINAIS_PADRAO = 8;

const ROTULO_ESTADO_TERM = {
  conectando: 'Conectando',
  ativo: 'Ativo',
  encerrado: 'Encerrado',
  ocioso: 'Ocioso',
};

/** Carrega o CSS estático lazy do Terminal (style-src 'self', zero inline). */
export function garantirCssTerminal() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-lazy-terminal')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-terminal';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/terminal.css', import.meta.url).href;
  document.head.append(link);
}
garantirCssTerminal();

export function limitarDimensoesTerminal(cols, rows) {
  return {
    cols: Math.max(20, Math.min(300, Math.round(Number(cols) || 80))),
    rows: Math.max(5, Math.min(120, Math.round(Number(rows) || 24))),
  };
}

export function estadoSgrInicial() {
  return { bold: false, dim: false, fg: null, bg: null };
}

function aplicarCodigoSgr(st, codigo) {
  if (codigo === 0) {
    st.bold = false;
    st.dim = false;
    st.fg = null;
    st.bg = null;
  } else if (codigo === 1) st.bold = true;
  else if (codigo === 2) st.dim = true;
  else if (codigo === 22) { st.bold = false; st.dim = false; }
  else if (codigo >= 30 && codigo <= 37) st.fg = codigo - 30;
  else if (codigo === 39) st.fg = null;
  else if (codigo >= 90 && codigo <= 97) st.fg = codigo - 90 + 8;
  else if (codigo >= 40 && codigo <= 47) st.bg = codigo - 40;
  else if (codigo === 49) st.bg = null;
  else if (codigo >= 100 && codigo <= 107) st.bg = codigo - 100 + 8;
}

export function classesSgr(st) {
  const cls = [];
  if (st.bold) cls.push('ansi-bold');
  if (st.dim) cls.push('ansi-dim');
  if (st.fg !== null) cls.push(`ansi-fg-${st.fg}`);
  if (st.bg !== null) cls.push(`ansi-bg-${st.bg}`);
  return cls.join(' ');
}

/**
 * Converte saída com sequências ANSI básicas (16 cores/negrito) em segmentos puros
 * `{ texto, classe }`, descartando sequências CSI/OSC não SGR com segurança.
 */
export function analisarAnsi(bruto, sgr = estadoSgrInicial()) {
  const s = String(bruto ?? '').replace(/\r\n/g, '\n');
  const segs = [];
  let buf = '';
  let i = 0;

  const descarregar = () => {
    if (!buf) return;
    segs.push({ texto: buf, classe: classesSgr(sgr) });
    buf = '';
  };

  while (i < s.length) {
    const ch = s[i];
    if (ch === '\u001b') {
      const prox = s[i + 1];
      if (prox === '[') {
        descarregar();
        let j = i + 2;
        while (j < s.length && !/[@-~]/.test(s[j])) j++;
        if (j < s.length) {
          const fin = s[j];
          if (fin === 'm') {
            const params = s.slice(i + 2, j);
            const lista = params ? params.split(';').map((x) => (x === '' ? 0 : Number(x))) : [0];
            for (const c of lista) if (Number.isInteger(c)) aplicarCodigoSgr(sgr, c);
          }
          i = j + 1;
          continue;
        }
        break;
      }
      if (prox === ']') {
        // OSC: ignora até BEL ou ST
        descarregar();
        let j = i + 2;
        while (j < s.length && s[j] !== '\u0007' && !(s[j] === '\u001b' && s[j + 1] === '\\')) j++;
        i = j < s.length ? (s[j] === '\u0007' ? j + 1 : j + 2) : s.length;
        continue;
      }
      i += 2;
      continue;
    }
    if (ch === '\r') {
      // Retorno de carro simples sem \n
      buf += '\r';
      i++;
      continue;
    }
    buf += ch;
    i++;
  }
  descarregar();
  return segs;
}

const termUrl = (area, rota) => `/api/v1/areas/${enc(area)}/terminal/${rota}`;

const instancias = new Map(); // abaId -> AbaTerminal

export class AbaTerminal {
  constructor(aba, raiz, area, opcoes = {}) {
    this.aba = aba;
    this.raiz = raiz;
    this.area = area;
    this.geracao = estado.geracaoArea;
    this.o = opcoes;

    this.destruida = false;
    this.sessaoId = (aba && aba.sessaoTerm) || null;
    this.estadoTerm = 'conectando';
    this.codigoSaida = null;
    this.cols = 80;
    this.rows = 24;
    this.vivosQtd = 0;
    this.teto = TETO_TERMINAIS_PADRAO;
    this.revelarM73 = false;
    this.ctrlArmado = false;
    this.ocultosDetectados = 0;
    this.ultimoSeq = 0;
    this.sgr = estadoSgrInicial();
    this.historicoSaida = []; // chunks brutos para re-renderizar ao alternar M-73
    this.fluxo = null;
    this.ro = null;
    this.timerResize = null;
    this.ctl = typeof AbortController === 'function' ? new AbortController() : null;

    this.montarDom();
    this.iniciar();
  }

  valida() {
    return !this.destruida && aindaValido(this.geracao, this.area);
  }

  sinal() {
    return this.ctl ? this.ctl.signal : sinalAreaAtual();
  }

  montarDom() {
    this.elEstadoSelo = h('span.selo', 'Conectando');
    this.elDims = h('span.selo.mono.term-dims', `${this.cols}×${this.rows}`);
    this.elCont = h('span.apoio.mono.term-dims', '');

    this.btM73 = botao('M-73', {
      classe: 'fantasma pequeno',
      'aria-pressed': 'false',
      'data-term-acao': 'm73',
      title: 'Revelar caracteres ocultos e bidi (M-73)',
    }, () => {
      this.revelarM73 = !this.revelarM73;
      this.btM73.setAttribute('aria-pressed', this.revelarM73 ? 'true' : 'false');
      this.btM73.classList.toggle('primario', this.revelarM73);
      this.btM73.classList.toggle('fantasma', !this.revelarM73);
      this.reconstruirSaida();
    });

    this.btCtrlC = botao('Ctrl+C', { classe: 'fantasma pequeno mono', 'data-term-acao': 'ctrl-c' }, () => this.enviarDados('\u0003'));
    this.btCtrlD = botao('Ctrl+D', { classe: 'fantasma pequeno mono', 'data-term-acao': 'ctrl-d' }, () => this.enviarDados('\u0004'));
    this.btLimpar = botao('Limpar', { classe: 'fantasma pequeno', 'data-term-acao': 'limpar' }, () => this.limparTela());
    this.btReconectar = botao('Reconectar', { classe: 'fantasma pequeno', 'data-term-acao': 'reconectar' }, () => this.reconectar());
    this.btFechar = botao('Fechar', { classe: 'fantasma pequeno perigo', 'data-term-acao': 'fechar' }, () => this.fecharSessaoRemota());

    this.cab = h('div.term-cab', { tabindex: '-1' },
      h('div.term-grp', this.elEstadoSelo, this.elDims, this.elCont),
      h('div.term-grp', this.btM73, this.btCtrlC, this.btCtrlD, this.btLimpar, this.btReconectar, this.btFechar),
    );
    const cab = this.cab;

    this.faixaM73 = h('div.alerta.term-m73-alerta', { role: 'status', hidden: true });

    this.sondaCelula = h('span.term-medida-celula', { 'aria-hidden': 'true' }, 'MMMMMMMMMM');
    this.btIrFim = botao('↓ Ir ao fim', {
      classe: 'primario pequeno term-ir-fim',
      hidden: true,
      'data-term-acao': 'ir-fim',
    }, () => {
      this.saida.scrollTop = this.saida.scrollHeight;
      this.btIrFim.hidden = true;
    });

    this.saida = h('div.term-saida', {
      role: 'log',
      'aria-live': 'off',
      'aria-label': 'Saída do terminal interativo',
      tabindex: '0',
    });
    this.saida.addEventListener('scroll', () => {
      const noFundo = !this.saida.scrollHeight || (this.saida.scrollHeight - this.saida.scrollTop - this.saida.clientHeight) < 28;
      this.btIrFim.hidden = noFundo;
    });
    this.saida.addEventListener('keydown', (e) => this.tratarTeclaTela(e));
    this.saida.addEventListener('paste', (e) => {
      const t = e.clipboardData ? e.clipboardData.getData('text/plain') : '';
      if (!t) return;
      e.preventDefault();
      this.colarSeguro(t);
    });

    this.palco = h('div.term-palco', this.sondaCelula, this.saida, this.btIrFim);

    this.faixaEstado = h('div.term-estado-faixa', { role: 'status', hidden: true });

    this.campoEntrada = h('input.campo.term-input', {
      type: 'text',
      placeholder: 'Digite um comando e pressione Enter…',
      'aria-label': 'Entrada do terminal',
      autocomplete: 'off',
      spellcheck: 'false',
    });
    this.campoEntrada.addEventListener('keydown', (e) => this.tratarTeclaEntrada(e));
    this.campoEntrada.addEventListener('paste', (e) => {
      const t = e.clipboardData ? e.clipboardData.getData('text/plain') : '';
      if (!t) return;
      if (colagemExigeConfirmacao(t, contarOcultos(t))) {
        e.preventDefault();
        this.colarSeguro(t);
      }
    });
    this.campoEntrada.addEventListener('input', () => {
      if (!this.ctrlArmado) return;
      const val = txt(this.campoEntrada.value);
      if (!val) return;
      const seq = converterTeclaCtrl(val[0]);
      this.desarmarCtrl();
      if (seq) {
        this.campoEntrada.value = '';
        this.enviarDados(seq + val.slice(1));
      }
    });
    this.btEnviar = botao('Enviar', { classe: 'primario pequeno', 'data-term-acao': 'enviar' }, () => this.submeterCampo());
    const barraEntrada = h('div.term-entrada-barra',
      h('span.term-prompt-simb', { 'aria-hidden': 'true' }, '$'),
      this.campoEntrada,
      this.btEnviar,
    );

    this.btCtrl = botao('Ctrl', {
      classe: 'fantasma pequeno mono',
      'aria-pressed': 'false',
      'data-tecla-ctrl': '1',
      'data-term-mob': 'ctrl',
    }, () => {
      this.ctrlArmado = !this.ctrlArmado;
      this.btCtrl.setAttribute('aria-pressed', String(this.ctrlArmado));
      if (typeof this.campoEntrada.focus === 'function') this.campoEntrada.focus();
    });

    const barraMob = h('div.term-mob-barra', { role: 'toolbar', 'aria-label': 'Teclas rápidas mobile do terminal' },
      botao('Esc', { classe: 'fantasma pequeno mono', 'data-term-mob': 'esc' }, () => this.enviarDados('\u001b')),
      botao('Tab', { classe: 'fantasma pequeno mono', 'data-term-mob': 'tab' }, () => this.enviarDados('\t')),
      this.btCtrl,
      botao('Ctrl+C', { classe: 'fantasma pequeno mono', 'data-term-mob': 'ctrl-c' }, () => this.enviarDados('\u0003')),
      botao('↑', { classe: 'fantasma pequeno mono', 'data-term-mob': 'cima', rotuloAria: 'Seta para cima' }, () => this.enviarDados('\u001b[A')),
      botao('↓', { classe: 'fantasma pequeno mono', 'data-term-mob': 'baixo', rotuloAria: 'Seta para baixo' }, () => this.enviarDados('\u001b[B')),
      botao('←', { classe: 'fantasma pequeno mono', 'data-term-mob': 'esq', rotuloAria: 'Seta para esquerda' }, () => this.enviarDados('\u001b[D')),
      botao('→', { classe: 'fantasma pequeno mono', 'data-term-mob': 'dir', rotuloAria: 'Seta para direita' }, () => this.enviarDados('\u001b[C')),
      botao('/', { classe: 'fantasma pequeno mono', 'data-term-mob': 'barra' }, () => this.enviarDados('/')),
      botao('-', { classe: 'fantasma pequeno mono', 'data-term-mob': 'hifen' }, () => this.enviarDados('-')),
      botao('|', { classe: 'fantasma pequeno mono', 'data-term-mob': 'pipe' }, () => this.enviarDados('|')),
      botao('Colar', { classe: 'fantasma pequeno', 'data-term-mob': 'colar' }, () => this.colarSeguro()),
    );

    this.el = h('section.term-aba', {
      'data-term-estado': this.estadoTerm,
      'aria-label': 'Terminal interativo',
    }, cab, this.faixaM73, this.palco, this.faixaEstado, barraEntrada, barraMob);

    limpar(this.raiz, this.el);

    if (typeof ResizeObserver === 'function') {
      this.ro = new ResizeObserver(() => this.agendarRedimensionamento());
      this.ro.observe(this.palco);
    }
  }

  definirEstado(st, extra = null) {
    this.estadoTerm = ESTADOS_TERM.includes(st) ? st : 'conectando';
    this.el.setAttribute('data-term-estado', this.estadoTerm);
    this.elEstadoSelo.textContent = ROTULO_ESTADO_TERM[this.estadoTerm] || this.estadoTerm;
    this.elEstadoSelo.className = `selo${this.estadoTerm === 'ativo' ? ' ok' : this.estadoTerm === 'ocioso' ? ' vez' : ''}`;

    const podeDigitar = this.estadoTerm === 'ativo';
    this.campoEntrada.disabled = !podeDigitar;
    this.btEnviar.disabled = !podeDigitar;
    this.btCtrlC.disabled = !podeDigitar;
    this.btCtrlD.disabled = !podeDigitar;

    if (this.estadoTerm === 'encerrado') {
      const cod = this.codigoSaida !== null && this.codigoSaida !== undefined ? ` (código ${this.codigoSaida})` : '';
      const msgEnc = extra || `Sessão encerrada${cod}.`;
      const teveErro = Boolean(extra) || (this.codigoSaida !== null && this.codigoSaida !== undefined && Number(this.codigoSaida) !== 0);
      const btIa = teveErro
        ? botaoPedirIa(
          () => pedidoCorrigirErro({ onde: 'Terminal', mensagem: msgEnc }),
          { classe: 'pequeno', origem: 'terminal-erro', rotuloAria: 'Pedir pra IA investigar erro do terminal' },
        )
        : null;
      limpar(this.faixaEstado,
        h('span', msgEnc),
        h('div.acoes',
          botao('Nova sessão', { classe: 'primario pequeno', 'data-term-acao': 'nova-sessao' }, () => {
            this.sessaoId = null;
            this.codigoSaida = null;
            this.iniciar();
          }),
          btIa,
        ),
      );
      this.faixaEstado.hidden = false;
    } else if (this.estadoTerm === 'ocioso') {
      limpar(this.faixaEstado,
        h('span', extra || 'Sessão ociosa ou pausada.'),
        botao('Reconectar', { classe: 'primario pequeno' }, () => this.reconectar()),
      );
      this.faixaEstado.hidden = false;
    } else if (extra) {
      limpar(this.faixaEstado,
        h('span', extra),
        h('div.acoes',
          botao('Tentar novamente', { classe: 'primario pequeno' }, () => this.iniciar()),
          botaoPedirIa(
            () => pedidoCorrigirErro({ onde: 'Terminal', mensagem: extra }),
            { classe: 'pequeno', origem: 'terminal-erro', rotuloAria: 'Pedir pra IA corrigir erro do terminal' },
          ),
        ),
      );
      this.faixaEstado.hidden = false;
    } else {
      this.faixaEstado.hidden = true;
    }
  }

  desarmarCtrl() {
    if (!this.ctrlArmado) return;
    this.ctrlArmado = false;
    if (this.btCtrl) this.btCtrl.setAttribute('aria-pressed', 'false');
  }

  confirmarColagemSegura(texto, ocultos) {
    return new Promise((resolver) => {
      let ok = false;
      const pre = h('pre.term-s24-cru.mono', { tabindex: '0' });
      revelarEm(pre, texto);
      const aviso = h('p',
        `O conteúdo contém ${texto.length} caractere(s)${ocultos > 0 ? `, incluindo ${ocultos} caractere(s) oculto(s) M-73` : ''}, múltiplas linhas ou comando sensível. Revise antes de colar no terminal:`);
      const dlg = abrirDialogo({
        titulo: 'Confirmar colagem no terminal',
        corpo: [aviso, pre],
        rodape: [
          botao('Cancelar', {}, () => dlg.close()),
          botao('Colar no terminal', { classe: 'perigo', 'data-confirmar': '' }, () => {
            ok = true;
            dlg.close();
          }),
        ],
        aoFechar: () => resolver(ok),
      });
    });
  }

  async colarSeguro(textoBruto) {
    let texto = textoBruto;
    if (texto === undefined && typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.readText) {
      try { texto = await navigator.clipboard.readText(); } catch { texto = ''; }
    }
    if (!texto) return false;
    const ocultos = contarOcultos(texto);
    if (colagemExigeConfirmacao(texto, ocultos)) {
      const ok = await this.confirmarColagemSegura(texto, ocultos);
      if (!ok) return false;
    }
    return this.enviarDados(texto);
  }

  medirCelula() {
    if (this.sondaCelula && typeof this.sondaCelula.getBoundingClientRect === 'function') {
      const rc = this.sondaCelula.getBoundingClientRect();
      if (rc && rc.width > 0 && rc.height > 0) return { larg: rc.width / 10, alt: rc.height };
    }
    return { larg: 8, alt: 19 };
  }

  calcularColsRows() {
    const r = this.palco && typeof this.palco.getBoundingClientRect === 'function' ? this.palco.getBoundingClientRect() : null;
    if (!r || r.width < 120 || r.height < 80) return limitarDimensoesTerminal(this.cols, this.rows);
    const cel = this.medirCelula();
    const cols = Math.floor((r.width - 28) / Math.max(1, cel.larg));
    const rows = Math.floor((r.height - 24) / Math.max(1, cel.alt));
    return limitarDimensoesTerminal(cols, rows);
  }

  async iniciar() {
    if (!logado()) return;
    this.pararFluxo();
    this.definirEstado('conectando');
    const dims = this.calcularColsRows();
    this.cols = dims.cols;
    this.rows = dims.rows;
    this.elDims.textContent = `${this.cols}×${this.rows}`;

    try {
      const rLista = await chamar(termUrl(this.area, 'sessoes'), { sinal: this.sinal() }).catch(() => null);
      if (!this.valida()) return;
      if (rLista && rLista.dados) {
        const lista = Array.isArray(rLista.dados.sessoes) ? rLista.dados.sessoes : [];
        this.vivosQtd = lista.filter((x) => x && x.ativo !== false).length;
        this.teto = Number(rLista.dados.teto) || TETO_TERMINAIS_PADRAO;
        if (this.sessaoId) {
          const ex = lista.find((x) => x && x.id === this.sessaoId);
          if (ex && ex.ativo === false) {
            this.definirEstado('encerrado');
            this.atualizarContador();
            return;
          }
          if (ex && Number(ex.ocioso_s) >= 1500) {
            this.definirEstado('ocioso');
          }
        }
      }

      if (!this.sessaoId) {
        const area = areaAtual();
        const { dados } = await chamar(termUrl(this.area, 'sessoes'), {
          metodo: 'POST',
          corpo: { cols: this.cols, rows: this.rows, titulo: `Terminal · ${area.nome || this.area}` },
          chave: novaChave(),
          sinal: this.sinal(),
        });
        if (!this.valida()) return;
        const ses = dados.sessao || dados;
        this.sessaoId = txt(ses.id);
        if (this.aba) this.aba.sessaoTerm = this.sessaoId;
        if (ses.cols && ses.rows) {
          const d = limitarDimensoesTerminal(ses.cols, ses.rows);
          this.cols = d.cols;
          this.rows = d.rows;
          this.elDims.textContent = `${this.cols}×${this.rows}`;
        }
        this.vivosQtd = Math.min(this.teto, this.vivosQtd + 1);
      }

      this.atualizarContador();
      this.abrirFluxo();
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!this.valida()) return;
      if (e instanceof ErroApi && e.status === 401) return;
      this.definirEstado('encerrado', mensagemAmigavel(e));
    }
  }

  atualizarContador() {
    this.elCont.textContent = `${this.vivosQtd}/${this.teto} ativos`;
  }

  abrirFluxo() {
    this.pararFluxo();
    if (!this.sessaoId || !this.valida()) return;
    this.fluxo = new Fluxo({
      url: termUrl(this.area, `sessoes/${enc(this.sessaoId)}/fluxo`),
      ultimoId: () => (this.ultimoSeq > 0 ? String(this.ultimoSeq) : ''),
      aoEstado: (st) => {
        if (!this.valida()) return;
        if (st === 'aberto') this.definirEstado('ativo');
        else if (st === 'reconectando') this.definirEstado('conectando');
      },
      aoEvento: (evento, dados, id) => {
        if (!this.valida()) return;
        if (id && /^\d+$/.test(String(id))) this.ultimoSeq = Math.max(this.ultimoSeq, Number(id));
        if (evento === 'saida') {
          if (Number.isFinite(Number(dados.seq))) this.ultimoSeq = Math.max(this.ultimoSeq, Number(dados.seq));
          if (typeof dados.dados === 'string' && dados.dados.length) this.acrescentarSaida(dados.dados);
        } else if (evento === 'fim') {
          this.codigoSaida = dados && dados.codigo_saida !== undefined ? dados.codigo_saida : 0;
          this.pararFluxo();
          this.definirEstado('encerrado');
        } else if (evento === 'ocioso') {
          this.definirEstado('ocioso', txt(dados && dados.mensagem, 'Terminal ocioso.'));
        }
      },
      ao401: () => {
        this.pararFluxo();
        if (this.o.ao401) this.o.ao401();
      },
      aoErroFatal: (status) => {
        this.pararFluxo();
        const msg = status === 403
          ? 'Sem permissão para acessar este terminal (S-22/S-23).'
          : 'Sessão de terminal não encontrada ou já encerrada.';
        this.definirEstado('encerrado', msg);
      },
    }).iniciar();
  }

  pararFluxo() {
    if (this.fluxo) {
      this.fluxo.parar();
      this.fluxo = null;
    }
  }

  acrescentarSaida(pedaco) {
    const estavaNoFundo = !this.saida.scrollHeight || (this.saida.scrollHeight - this.saida.scrollTop - this.saida.clientHeight) < 28;
    this.historicoSaida.push(pedaco);
    if (this.historicoSaida.length > MAX_LINHAS_SCROLLBACK) {
      this.historicoSaida.splice(0, this.historicoSaida.length - MAX_LINHAS_SCROLLBACK);
    }
    const oc = contarOcultos(pedaco.replace(/\u001b\[[0-9;]*[A-Za-z]/g, ''));
    if (oc > 0) {
      this.ocultosDetectados += oc;
      this.atualizarAlertaM73();
    }
    this.anexarSegmentos(analisarAnsi(pedaco, this.sgr));
    this.podarLinhasDom();
    if (estavaNoFundo) {
      this.saida.scrollTop = this.saida.scrollHeight;
      this.btIrFim.hidden = true;
    } else {
      this.btIrFim.hidden = false;
    }
  }

  atualizarAlertaM73() {
    if (this.ocultosDetectados <= 0) {
      this.faixaM73.hidden = true;
      return;
    }
    const btIa = botaoPedirIa(
      () => pedidoInvestigarM73({ origem: 'na saída do terminal', quantidade: this.ocultosDetectados }),
      { classe: 'pequeno', origem: 'terminal-m73', rotuloAria: 'Pedir pra IA investigar alerta M-73 no terminal' },
    );
    limpar(this.faixaM73,
      h('span', `Alerta M-73: ${this.ocultosDetectados} caractere(s) oculto(s) na saída do terminal. `),
      !this.revelarM73
        ? botao('Revelar M-73', { classe: 'pequeno' }, () => this.btM73.click())
        : h('strong', 'Revelação M-73 ativa.'),
      btIa,
    );
    this.faixaM73.hidden = false;
  }

  anexarSegmentos(segs) {
    for (const seg of segs) {
      const span = document.createElement('span');
      if (seg.classe) span.className = seg.classe;
      if (this.revelarM73) revelarEm(span, seg.texto);
      else span.textContent = seg.texto;
      this.saida.append(span);
    }
  }

  podarLinhasDom() {
    while (this.saida.childNodes.length > MAX_LINHAS_SCROLLBACK) {
      this.saida.removeChild(this.saida.firstChild);
    }
  }

  reconstruirSaida() {
    this.saida.replaceChildren();
    this.sgr = estadoSgrInicial();
    for (const ped of this.historicoSaida) {
      this.anexarSegmentos(analisarAnsi(ped, this.sgr));
    }
    this.atualizarAlertaM73();
    this.saida.scrollTop = this.saida.scrollHeight;
  }

  limparTela() {
    this.historicoSaida = [];
    this.ocultosDetectados = 0;
    this.sgr = estadoSgrInicial();
    this.saida.replaceChildren();
    this.atualizarAlertaM73();
  }

  async enviarDados(dados) {
    if (!this.sessaoId || this.estadoTerm !== 'ativo') return false;
    const texto = String(dados ?? '');
    if (!texto) return false;
    if (bytesUtf8(texto) > MAX_ENTRADA_TERM_BYTES) {
      avisar('Entrada passa do limite de 16 KiB por envio.', true);
      return false;
    }
    try {
      await chamar(termUrl(this.area, `sessoes/${enc(this.sessaoId)}/entrada`), {
        metodo: 'POST',
        corpo: { dados: texto },
        sinal: this.sinal(),
      });
      return true;
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(mensagemAmigavel(e), true);
      return false;
    }
  }

  async submeterCampo() {
    const val = this.campoEntrada.value;
    this.campoEntrada.value = '';
    await this.enviarDados(`${val}\r`);
  }

  tratarTeclaEntrada(e) {
    if (e.shiftKey && e.key === 'Escape') {
      e.preventDefault();
      if (this.cab && typeof this.cab.focus === 'function') this.cab.focus();
      return;
    }
    if (this.ctrlArmado && e.key && e.key.length === 1) {
      const seq = converterTeclaCtrl(e.key);
      this.desarmarCtrl();
      if (seq) {
        e.preventDefault();
        e.stopPropagation();
        this.enviarDados(seq);
        return;
      }
    }
    if (e.key === 'Enter' && !e.isComposing) {
      e.preventDefault();
      e.stopPropagation();
      this.submeterCampo();
    } else if (e.ctrlKey && !e.altKey && (e.key === 'c' || e.key === 'C')) {
      e.preventDefault();
      e.stopPropagation();
      this.enviarDados('\u0003');
    } else if (e.ctrlKey && !e.altKey && (e.key === 'd' || e.key === 'D')) {
      e.preventDefault();
      e.stopPropagation();
      this.enviarDados('\u0004');
    } else if (e.key === 'ArrowUp' && !this.campoEntrada.value) {
      e.preventDefault();
      this.enviarDados('\u001b[A');
    } else if (e.key === 'ArrowDown' && !this.campoEntrada.value) {
      e.preventDefault();
      this.enviarDados('\u001b[B');
    }
  }

  tratarTeclaTela(e) {
    if (this.estadoTerm !== 'ativo') return;
    if (e.shiftKey && e.key === 'Escape') {
      e.preventDefault();
      if (this.cab && typeof this.cab.focus === 'function') this.cab.focus();
      return;
    }
    if ((e.ctrlKey && (e.key === 'k' || e.key === 'b' || e.key === 'K' || e.key === 'B'))
      || (e.altKey && (e.key === 'w' || /^[1-9]$/.test(e.key)))) {
      e.preventDefault();
      e.stopPropagation();
      return;
    }
    if (this.ctrlArmado && e.key && e.key.length === 1) {
      const seq = converterTeclaCtrl(e.key);
      this.desarmarCtrl();
      if (seq) {
        e.preventDefault();
        e.stopPropagation();
        this.enviarDados(seq);
        return;
      }
    }
    if (e.ctrlKey && !e.altKey && (e.key === 'c' || e.key === 'C')) {
      e.preventDefault();
      e.stopPropagation();
      this.enviarDados('\u0003');
      return;
    }
    if (e.ctrlKey && !e.altKey && (e.key === 'd' || e.key === 'D')) {
      e.preventDefault();
      e.stopPropagation();
      this.enviarDados('\u0004');
      return;
    }
    if (e.ctrlKey && !e.altKey && (e.key === 'l' || e.key === 'L')) {
      e.preventDefault();
      e.stopPropagation();
      this.limparTela();
      return;
    }
    const especiais = {
      Enter: '\r',
      Backspace: '\u007f',
      Tab: '\t',
      Escape: '\u001b',
      ArrowUp: '\u001b[A',
      ArrowDown: '\u001b[B',
      ArrowRight: '\u001b[C',
      ArrowLeft: '\u001b[D',
    };
    if (Object.prototype.hasOwnProperty.call(especiais, e.key)) {
      e.preventDefault();
      e.stopPropagation();
      this.enviarDados(especiais[e.key]);
      return;
    }
    if (!e.ctrlKey && !e.metaKey && !e.altKey && e.key.length === 1) {
      e.preventDefault();
      e.stopPropagation();
      this.enviarDados(e.key);
    }
  }

  agendarRedimensionamento() {
    if (!this.sessaoId || this.estadoTerm !== 'ativo') return;
    clearTimeout(this.timerResize);
    this.timerResize = setTimeout(() => {
      if (!this.valida() || !this.sessaoId || this.estadoTerm !== 'ativo') return;
      const d = this.calcularColsRows();
      if (d.cols === this.cols && d.rows === this.rows) return;
      this.redimensionar(d.cols, d.rows);
    }, 150);
  }

  async redimensionar(cols, rows) {
    const d = limitarDimensoesTerminal(cols, rows);
    this.cols = d.cols;
    this.rows = d.rows;
    this.elDims.textContent = `${d.cols}×${d.rows}`;
    if (!this.sessaoId || this.estadoTerm !== 'ativo') return;
    try {
      await chamar(termUrl(this.area, `sessoes/${enc(this.sessaoId)}/redimensionar`), {
        metodo: 'POST',
        corpo: d,
        sinal: this.sinal(),
      });
    } catch {
      // ignora erro transitório
    }
  }

  reconectar() {
    if (!this.sessaoId || this.estadoTerm === 'encerrado') {
      this.sessaoId = null;
      this.iniciar();
      return;
    }
    this.definirEstado('conectando');
    this.abrirFluxo();
  }

  async fecharSessaoRemota() {
    const id = this.sessaoId;
    this.sessaoId = null;
    clearTimeout(this.timerResize);
    this.timerResize = null;
    this.pararFluxo();
    this.definirEstado('encerrado', 'Terminal encerrado pela pessoa.');
    if (!id) return;
    try {
      await chamar(termUrl(this.area, `sessoes/${enc(id)}/fechar`), {
        metodo: 'POST',
        corpo: {},
        sinal: this.sinal(),
      });
      this.vivosQtd = Math.max(0, this.vivosQtd - 1);
      this.atualizarContador();
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(mensagemAmigavel(e), true);
    }
  }

  destruir() {
    this.destruida = true;
    this.pararFluxo();
    clearTimeout(this.timerResize);
    this.timerResize = null;
    if (this.ro) {
      try { this.ro.disconnect(); } catch { /* ignora */ }
      this.ro = null;
    }
    if (this.ctl) {
      try { this.ctl.abort(); } catch { /* ignora */ }
      this.ctl = null;
    }
    this.historicoSaida = [];
    if (this.raiz) limpar(this.raiz);
  }
}

export function montarAbaTerminal(aba, box, area, opcoes = {}) {
  garantirCssTerminal();
  desmontarAbaTerminal(aba.id);
  const inst = new AbaTerminal(aba, box, area, opcoes);
  instancias.set(aba.id, inst);
  return inst;
}

export function desmontarAbaTerminal(abaId) {
  const inst = instancias.get(abaId);
  if (inst) {
    inst.destruir();
    instancias.delete(abaId);
  }
}

export function limparAbasTerminal() {
  for (const inst of instancias.values()) inst.destruir();
  instancias.clear();
}
