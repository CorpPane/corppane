// Aba de Navegador Interno ao Vivo (Onda 3: POST + SSE, <canvas> 2D, Assistir/Assumir,
// sub-abas remotas, colar mascarado, upload seguro PS-N4, pausa PLT-TELA-26 e limpeza PS-C2/W-95).
// 100% CSP C-8 / Trusted Types: zero element.style, zero HTML cru no DOM, zero log de segredo.

import { h, botao, limpar, icone } from '../dom.js';
import {
  estado, logado, aindaValido, sinalAreaAtual, areaAtual,
} from '../estado.js';
import {
  chamar, enc, novaChave, ErroApi, mensagemAmigavel,
} from '../api.js';
import { Fluxo } from '../sse.js';
import { criarAvatar } from '../avatar.js';
import { revelarEm, contarOcultos } from '../revelar.js';
import { abrirDialogo, avisar } from '../dialogos.js';
import { txt, bytesUtf8, bytes } from '../util.js';
import { botaoPedirIa, pedidoInvestigarM73, pedidoCorrigirErro } from './pedir-ia.js';

export const ESCALAS_NAV = Object.freeze(['caber', 'real']);
export const ESTADOS_NAV = Object.freeze([
  'desligado', 'ligando', 'ao_vivo', 'aguardando_ajuda', 'pausado_em_segundo_plano', 'erro',
]);
export const LOTE_ENTRADA_MS = 50;
export const MAX_EVENTOS_LOTE = 32;
export const MAX_COLAR_BYTES = 64 * 1024;
export const MAX_COPIAR_BYTES = 256 * 1024;
export const MAX_UPLOAD_BYTES = 50 * 1024 * 1024;
export const PAUSA_OCULTA_DESKTOP_MS = 120000;
export const PAUSA_OCULTA_MOBILE_MS = 30000;
export const JANELA_ESC_DUPLO_MS = 600;

export const PERFIS_PADRAO = Object.freeze([
  { id: 'padrao', tipo: 'persistente_pessoa', rotulo: 'Meu navegador (VPS)' },
  { id: 'anonimo', tipo: 'efemero', rotulo: 'Anônimo' },
  { id: 'funcionario', tipo: 'persistente_funcionario', rotulo: 'Funcionários (@slug)' },
  { id: 'site', tipo: 'persistente_site', rotulo: 'Por site' },
  { id: 'nuvem', tipo: 'nuvem', rotulo: 'Na nuvem' },
]);

/** Carrega o CSS estático lazy do Navegador (style-src 'self', zero inline). */
export function garantirCssNavegador() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-lazy-navegador')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-navegador';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/navegador.css', import.meta.url).href;
  document.head.append(link);
}
garantirCssNavegador();

export function validarEscalaNav(v) {
  const s = String(v || '').trim();
  return ESCALAS_NAV.includes(s) ? s : 'caber';
}

export function validarEstadoNav(v) {
  const s = String(v || '').trim();
  return ESTADOS_NAV.includes(s) ? s : 'desligado';
}

/** Valida URL digitada permitindo apenas http:, https: e about:blank (R12 / PS-N2). */
export function normalizarUrlNavegacao(bruto) {
  const s = String(bruto || '').trim();
  if (!s) return null;
  if (s === 'about:blank') return 'about:blank';
  let candidato = s;
  if (!/^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(candidato)) {
    candidato = `https:${'//'.slice(0)}${candidato}`;
  }
  let u;
  try {
    u = new URL(candidato);
  } catch {
    return null;
  }
  if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
  if (!u.hostname) return null;
  return u.href;
}

/** PS-C2: retorna apenas a origem (sem caminho nem query) para persistência de aba. */
export function extrairOrigemSegura(url) {
  if (!url || url === 'about:blank') return null;
  try {
    const u = new URL(String(url));
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    return u.origin;
  } catch {
    return null;
  }
}

export function limitarViewport(largura, altura, dpr = 1) {
  const w = Math.max(320, Math.min(2560, Math.round(Number(largura) || 1280)));
  const hgt = Math.max(320, Math.min(1600, Math.round(Number(altura) || 800)));
  const d = Math.max(1, Math.min(2, Number(dpr) || 1));
  return { largura: w, altura: hgt, dpr: Math.round(d * 100) / 100 };
}

/** Mapeia coordenadas do ponteiro no elemento canvas para o viewport remoto (object-fit: contain). */
export function mapearCoordenadasCanvas(clientX, clientY, rect, viewW, viewH, escala = 'caber') {
  const vw = Math.max(1, Number(viewW) || 1280);
  const vh = Math.max(1, Number(viewH) || 800);
  if (!rect || !(rect.width > 0) || !(rect.height > 0)) return { x: 0, y: 0 };

  let rx = rect.left;
  let ry = rect.top;
  let rw = rect.width;
  let rh = rect.height;

  if (escala === 'caber') {
    const propRemota = vw / vh;
    const propCaixa = rw / rh;
    if (propCaixa > propRemota) {
      const largEfetiva = rh * propRemota;
      rx += (rw - largEfetiva) / 2;
      rw = largEfetiva;
    } else if (propCaixa < propRemota) {
      const altEfetiva = rw / propRemota;
      ry += (rh - altEfetiva) / 2;
      rh = altEfetiva;
    }
  }

  const nx = Math.max(0, Math.min(1, (clientX - rx) / Math.max(1, rw)));
  const ny = Math.max(0, Math.min(1, (clientY - ry) / Math.max(1, rh)));
  return { x: Math.round(nx * vw), y: Math.round(ny * vh) };
}

/** Fila de entrada com lote >= 50 ms e <= 32 eventos por POST (PS-N3). */
export class FilaEntradaNavegador {
  constructor(enviarFn, intervaloMs = LOTE_ENTRADA_MS, maxLote = MAX_EVENTOS_LOTE) {
    this.enviarFn = enviarFn;
    this.intervaloMs = Math.max(LOTE_ENTRADA_MS, Number(intervaloMs) || LOTE_ENTRADA_MS);
    this.maxLote = Math.min(MAX_EVENTOS_LOTE, Math.max(1, Number(maxLote) || MAX_EVENTOS_LOTE));
    this.fila = [];
    this.timer = null;
    this.emVoo = false;
    this.ultimoEnvio = 0;
  }

  enfileirar(ev) {
    if (!ev || typeof ev !== 'object') return;
    // Coalesce movimentos consecutivos de ponteiro para não estourar a taxa
    if (ev.tipo === 'mouse' && ev.acao === 'mover' && this.fila.length) {
      const ult = this.fila[this.fila.length - 1];
      if (ult.tipo === 'mouse' && ult.acao === 'mover') {
        this.fila[this.fila.length - 1] = ev;
        this.agendar();
        return;
      }
    }
    this.fila.push(ev);
    this.agendar();
  }

  agendar() {
    if (this.timer || this.emVoo || !this.fila.length) return;
    const espera = Math.max(0, this.intervaloMs - (Date.now() - this.ultimoEnvio));
    this.timer = setTimeout(() => {
      this.timer = null;
      this.descarregar();
    }, espera);
  }

  async descarregar() {
    if (this.emVoo || !this.fila.length) return;
    const lote = this.fila.splice(0, this.maxLote);
    this.emVoo = true;
    this.ultimoEnvio = Date.now();
    try {
      await this.enviarFn(lote);
    } catch {
      // erro já tratado no chamador
    } finally {
      this.emVoo = false;
      if (this.fila.length) this.agendar();
    }
  }

  parar() {
    clearTimeout(this.timer);
    this.timer = null;
    this.fila.length = 0;
  }
}

const navUrl = (area, rota) => `/api/v1/areas/${enc(area)}/navegador/${rota}`;

function base64ParaBytes(b64) {
  const bin = atob(String(b64 || ''));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function arquivoParaBase64(arq) {
  return arq.arrayBuffer().then((buf) => {
    const b = new Uint8Array(buf);
    let s = '';
    for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000));
    return btoa(s);
  });
}

function ehMobileAtual() {
  return typeof matchMedia === 'function' ? matchMedia('(max-width: 720px), (pointer: coarse)').matches : false;
}

function ehMac() {
  return typeof navigator !== 'undefined' && /Mac|iPhone|iPad/i.test(navigator.platform || navigator.userAgent || '');
}

const instancias = new Map(); // abaId -> AbaNavegador

export class AbaNavegador {
  constructor(aba, raiz, area, opcoes = {}) {
    this.aba = aba;
    this.raiz = raiz;
    this.area = area;
    this.geracao = estado.geracaoArea;
    this.o = opcoes;

    this.destruida = false;
    this.estadoNav = 'desligado';
    this.modo = 'observar'; // 'observar' (Assistir) | 'assumir' (Assumir)
    this.escala = 'caber';
    this.perfilId = (aba && aba.perfilNav) || 'padrao';
    this.perfis = [...PERFIS_PADRAO];
    this.subAbas = [];
    this.abaRemotaId = null;
    this.urlAtual = (aba && aba.origemNav) || '';
    this.tituloAtual = '';
    this.podeVoltar = false;
    this.podeAvancar = false;
    this.carregando = false;
    this.ajudaInfo = null; // { agente, motivo }
    this.erroAtual = null;
    this.viewW = 1280;
    this.viewH = 800;
    this.ultimoSeq = 0;
    this.quadroEmVoo = false;
    this.visivelNoPalco = true;
    this.ultimoEscMs = 0;
    this.ultimoPonto = null;
    this.cliqueDireitoArmado = false;
    this.menuMaisAberto = false;
    this.timerLongPress = null;
    this.inicioLongPress = null;
    this.longPressDisparou = false;
    this.fluxo = null;
    this.timerPausa = null;
    this.timerResize = null;
    this.ro = null;
    this.modalUploadAberto = null;
    this.ctl = typeof AbortController === 'function' ? new AbortController() : null;

    this.filaEntrada = new FilaEntradaNavegador((eventos) => this.enviarLoteEntrada(eventos));

    this.onVisChange = () => this.avaliarVisibilidade();
    if (typeof document !== 'undefined') document.addEventListener('visibilitychange', this.onVisChange);

    this.montarDom();
    this.carregarEstadoInicial();
  }

  valida() {
    return !this.destruida && aindaValido(this.geracao, this.area);
  }

  sinal() {
    return this.ctl ? this.ctl.signal : sinalAreaAtual();
  }

  montarDom() {
    this.btVoltar = botao('', { classe: 'fantasma pequeno icone', icone: 'voltar', rotuloAria: 'Voltar página', disabled: true, 'data-nav-acao': 'voltar' }, () => this.acaoNavegacao('voltar'));
    this.btAvancar = botao('', { classe: 'fantasma pequeno icone', icone: 'chevron', rotuloAria: 'Avançar página', disabled: true, 'data-nav-acao': 'avancar' }, () => this.acaoNavegacao('avancar'));
    this.btRecarregar = botao('', { classe: 'fantasma pequeno icone', icone: 'recarregar', rotuloAria: 'Recarregar página', disabled: true, 'data-nav-acao': 'recarregar' }, () => this.acaoNavegacao('recarregar'));

    this.campoUrl = h('input.campo.nav-url.mono', {
      type: 'text',
      inputmode: 'url',
      placeholder: 'Digite um endereço web…',
      'aria-label': 'Endereço da página',
      autocomplete: 'off',
      spellcheck: 'false',
      value: this.urlAtual,
    });
    this.btIr = botao('Ir', { classe: 'pequeno', tipo: 'submit', 'data-nav-acao': 'ir' });
    this.formUrl = h('form.nav-url-form', { 'aria-label': 'Barra de endereço do navegador' }, this.campoUrl, this.btIr);
    this.formUrl.addEventListener('submit', (e) => {
      e.preventDefault();
      this.navegarPara(this.campoUrl.value);
    });

    this.selPerfil = h('select.campo.nav-perfil', { 'aria-label': 'Perfil do navegador', 'data-nav-perfil': '' });
    this.selPerfil.addEventListener('change', () => {
      this.perfilId = this.selPerfil.value || 'padrao';
      if (this.aba) this.aba.perfilNav = this.perfilId;
      if (this.estadoNav === 'ao_vivo' || this.estadoNav === 'aguardando_ajuda') {
        this.ligarNavegador();
      } else {
        this.renderEstadoOverlay();
      }
    });
    this.btLigar = botao('Ligar', { classe: 'primario pequeno', 'data-nav-acao': 'ligar-desligar' }, () => {
      if (this.estadoNav === 'desligado' || this.estadoNav === 'erro') this.ligarNavegador();
      else if (this.estadoNav === 'pausado_em_segundo_plano') this.retomarFluxo();
      else this.desligarNavegador();
    });

    this.btAssistir = h('button.nav-seg-bt', {
      type: 'button',
      'aria-pressed': 'true',
      'data-nav-modo-bt': 'observar',
      on: { click: () => this.definirModo('observar') },
    }, 'Assistir');
    this.btAssumir = h('button.nav-seg-bt', {
      type: 'button',
      'aria-pressed': 'false',
      'data-nav-modo-bt': 'assumir',
      on: { click: () => this.definirModo('assumir') },
    }, 'Assumir');
    const segModo = h('div.nav-seg', { role: 'group', 'aria-label': 'Modo de interação' }, this.btAssistir, this.btAssumir);

    this.btColar = botao('Colar', { classe: 'fantasma pequeno', 'data-nav-acao': 'colar' }, () => this.abrirModalColar());
    this.btCopiar = botao('Copiar', { classe: 'fantasma pequeno', icone: 'copiar', 'data-nav-acao': 'copiar' }, () => this.copiarDoRemoto());
    this.btPrint = botao('Print', { classe: 'fantasma pequeno', icone: 'imagem', 'data-nav-acao': 'captura', rotuloAria: 'Capturar print' }, () => this.capturarPrint());
    this.btEscala = botao('Caber', { classe: 'fantasma pequeno', 'data-nav-acao': 'escala', title: 'Alternar escala caber / tamanho real 1:1' }, () => {
      this.escala = this.escala === 'caber' ? 'real' : 'caber';
      this.palco.setAttribute('data-escala', this.escala);
      this.btEscala.textContent = this.escala === 'caber' ? 'Caber' : '1:1';
    });

    this.btMenuMais = botao('⋯', {
      classe: 'fantasma pequeno nav-menu-mais-bt',
      rotuloAria: 'Mais controles do navegador',
      'aria-expanded': 'false',
      'data-nav-acao': 'menu-mais',
    }, () => this.alternarMenuMais());

    const barraNav = h('div.nav-barra',
      h('div.nav-grp', this.btVoltar, this.btAvancar, this.btRecarregar),
      this.formUrl,
      this.btMenuMais,
    );

    const barraControles = h('div.nav-controles', { 'data-nav-controles': '1' },
      h('div.nav-grp', this.selPerfil, this.btLigar, segModo),
      h('div.nav-grp', this.btColar, this.btCopiar, this.btPrint, this.btEscala),
    );

    this.barraSubAbas = h('div.nav-subabas', { role: 'tablist', 'aria-label': 'Sub-abas do Chrome remoto', hidden: true });

    this.faixaControle = h('div.nav-faixa-controle', { role: 'status', hidden: true },
      h('span', 'Você está no controle · Esc 2× solta o foco do teclado'),
      botao('Devolver ao agente', { classe: 'pequeno', 'data-nav-acao': 'devolver' }, () => this.definirModo('observar')),
    );

    this.faixaAjuda = h('div.nav-faixa-ajuda', { role: 'status', hidden: true });
    this.faixaM73 = h('div.alerta.nav-m73', { role: 'status', hidden: true });

    this.canvas = h('canvas.nav-tela', {
      tabindex: '0',
      width: String(this.viewW),
      height: String(this.viewH),
      'aria-label': 'Tela ao vivo do navegador interno',
    });
    this.vincularEventosCanvas();

    this.overlayEstado = h('div.nav-estado');
    this.palco = h('div.nav-palco', { 'data-escala': this.escala }, this.canvas, this.overlayEstado);

    // Barra auxiliar mobile 40x40 (UX §5.1)
    this.mobTecInput = h('input.campo.nav-mob-tec-input', {
      type: 'text',
      placeholder: 'Digite para enviar ao navegador…',
      'aria-label': 'Entrada do teclado virtual',
      autocomplete: 'off',
    });
    const btMobEnviarTxt = botao('Enviar', { classe: 'primario pequeno' }, () => {
      const val = this.mobTecInput.value;
      this.mobTecInput.value = '';
      if (!val) return;
      this.enviarTextoColar(val);
    });
    this.mobTecWrap = h('div.nav-mob-tec-wrap', { hidden: true }, this.mobTecInput, btMobEnviarTxt);

    this.btMobDevolver = botao('Assumir', { classe: 'pequeno', 'data-nav-mob': 'modo' }, () => {
      this.definirModo(this.modo === 'assumir' ? 'observar' : 'assumir');
    });
    this.btMobDir = botao('Clique direito', {
      classe: 'fantasma pequeno',
      'data-nav-mob': 'dir',
      'aria-pressed': 'false',
    }, () => {
      if (this.modo !== 'assumir') {
        avisar('Mude para Assumir para clicar na página.');
        return;
      }
      if (this.cliqueDireitoArmado && this.ultimoPonto) {
        this.dispararCliqueDireito(this.ultimoPonto.x, this.ultimoPonto.y);
        return;
      }
      if (this.cliqueDireitoArmado) {
        this.definirCliqueDireitoArmado(false);
        avisar('Toque na página para escolher o ponto.');
        return;
      }
      this.definirCliqueDireitoArmado(true);
      avisar('Toque no ponto da página para disparar o clique direito.');
    });
    this.mobBarra = h('div.nav-mob-barra', { 'aria-label': 'Controles auxiliares mobile do navegador' },
      botao('Teclado', { classe: 'fantasma pequeno', 'data-nav-mob': 'teclado' }, () => {
        this.mobTecWrap.hidden = !this.mobTecWrap.hidden;
        if (!this.mobTecWrap.hidden) this.mobTecInput.focus();
      }),
      botao('Colar', { classe: 'fantasma pequeno', 'data-nav-mob': 'colar' }, () => this.abrirModalColar()),
      this.btMobDir,
      this.btMobDevolver,
      this.mobTecWrap,
    );

    this.el = h('section.nav-aba', {
      'data-nav-estado': this.estadoNav,
      'data-nav-modo': this.modo,
      'data-nav-menu-aberto': '0',
      'aria-label': 'Navegador interno ao vivo',
    },
      barraNav,
      barraControles,
      this.barraSubAbas,
      this.faixaControle,
      this.faixaAjuda,
      this.faixaM73,
      this.palco,
      this.mobBarra,
    );

    limpar(this.raiz, this.el);
    this.renderPerfis();
    this.renderEstadoOverlay();

    if (typeof ResizeObserver === 'function') {
      this.ro = new ResizeObserver(() => this.agendarRedimensionamento());
      this.ro.observe(this.palco);
    }
  }

  alternarMenuMais(forcar) {
    this.menuMaisAberto = forcar === undefined ? !this.menuMaisAberto : !!forcar;
    this.el.setAttribute('data-nav-menu-aberto', this.menuMaisAberto ? '1' : '0');
    if (this.btMenuMais) this.btMenuMais.setAttribute('aria-expanded', String(this.menuMaisAberto));
  }

  definirCliqueDireitoArmado(ativo) {
    this.cliqueDireitoArmado = !!ativo;
    if (this.btMobDir) this.btMobDir.setAttribute('aria-pressed', String(this.cliqueDireitoArmado));
    if (this.canvas) {
      if (this.cliqueDireitoArmado) this.canvas.setAttribute('data-clique-dir', '1');
      else this.canvas.removeAttribute('data-clique-dir');
    }
  }

  dispararCliqueDireito(x, y) {
    this.ultimoPonto = { x, y };
    this.definirCliqueDireitoArmado(false);
    this.filaEntrada.enfileirar({ tipo: 'mouse', acao: 'pressionar', botao: 'direito', x, y });
    this.filaEntrada.enfileirar({ tipo: 'mouse', acao: 'soltar', botao: 'direito', x, y });
  }

  cancelarLongPress() {
    if (this.timerLongPress) {
      clearTimeout(this.timerLongPress);
      this.timerLongPress = null;
    }
    this.inicioLongPress = null;
  }

  vincularEventosCanvas() {
    const mapPt = (e) => mapearCoordenadasCanvas(
      e.clientX,
      e.clientY,
      this.canvas.getBoundingClientRect(),
      this.viewW,
      this.viewH,
      this.escala,
    );

    const nomeBotao = (b) => (b === 2 ? 'direito' : b === 1 ? 'meio' : 'esquerdo');

    this.canvas.addEventListener('pointerdown', (e) => {
      if (this.modo !== 'assumir' || !this.abaRemotaId) return;
      this.canvas.focus();
      const { x, y } = mapPt(e);
      this.ultimoPonto = { x, y };
      this.longPressDisparou = false;
      this.cancelarLongPress();
      if (this.cliqueDireitoArmado) {
        if (typeof e.preventDefault === 'function') e.preventDefault();
        this.dispararCliqueDireito(x, y);
        return;
      }
      if (e.pointerType === 'touch') {
        this.inicioLongPress = { clientX: Number(e.clientX) || 0, clientY: Number(e.clientY) || 0 };
        this.timerLongPress = setTimeout(() => {
          this.timerLongPress = null;
          this.longPressDisparou = true;
          this.canvas.classList.add('nav-longpress');
          const tLimpa = setTimeout(() => this.canvas.classList.remove('nav-longpress'), 260);
          if (tLimpa && typeof tLimpa.unref === 'function') tLimpa.unref();
          this.dispararCliqueDireito(x, y);
        }, 500);
        if (this.timerLongPress && typeof this.timerLongPress.unref === 'function') this.timerLongPress.unref();
        this.filaEntrada.enfileirar({ tipo: 'toque', acao: 'inicio', x, y });
      } else {
        this.filaEntrada.enfileirar({ tipo: 'mouse', acao: 'pressionar', botao: nomeBotao(e.button), x, y });
      }
    });

    this.canvas.addEventListener('pointermove', (e) => {
      if (this.modo !== 'assumir' || !this.abaRemotaId) return;
      const { x, y } = mapPt(e);
      this.ultimoPonto = { x, y };
      if (this.inicioLongPress) {
        const dx = (Number(e.clientX) || 0) - this.inicioLongPress.clientX;
        const dy = (Number(e.clientY) || 0) - this.inicioLongPress.clientY;
        if (Math.hypot(dx, dy) > 10) this.cancelarLongPress();
      }
      this.filaEntrada.enfileirar({ tipo: 'mouse', acao: 'mover', x, y });
    });

    this.canvas.addEventListener('pointerup', (e) => {
      this.cancelarLongPress();
      if (this.modo !== 'assumir' || !this.abaRemotaId) return;
      const { x, y } = mapPt(e);
      this.ultimoPonto = { x, y };
      if (this.longPressDisparou) {
        this.longPressDisparou = false;
        return;
      }
      if (e.pointerType === 'touch') {
        this.filaEntrada.enfileirar({ tipo: 'toque', acao: 'fim', x, y });
      } else {
        this.filaEntrada.enfileirar({ tipo: 'mouse', acao: 'soltar', botao: nomeBotao(e.button), x, y });
      }
    });

    this.canvas.addEventListener('pointercancel', () => {
      this.cancelarLongPress();
      this.longPressDisparou = false;
    });

    this.canvas.addEventListener('contextmenu', (e) => {
      if (this.modo !== 'assumir' || !this.abaRemotaId) return;
      e.preventDefault();
      e.stopPropagation();
    });

    this.canvas.addEventListener('wheel', (e) => {
      if (this.modo !== 'assumir' || !this.abaRemotaId) return;
      e.preventDefault();
      const { x, y } = mapPt(e);
      this.filaEntrada.enfileirar({
        tipo: 'roda',
        x,
        y,
        delta_x: Math.round(e.deltaX || 0),
        delta_y: Math.round(e.deltaY || 0),
      });
    }, { passive: false });

    const traduzirTecla = (e, acao) => {
      const mac = ehMac();
      return {
        tipo: 'tecla',
        acao,
        tecla: e.key,
        codigo: e.code || '',
        ctrl: mac ? !!(e.metaKey || e.ctrlKey) : !!e.ctrlKey,
        alt: !!e.altKey,
        shift: !!e.shiftKey,
        meta: mac ? false : !!e.metaKey,
      };
    };

    this.canvas.addEventListener('keydown', (e) => {
      if (this.modo !== 'assumir' || !this.abaRemotaId) return;
      if (e.key === 'Escape') {
        const agora = Date.now();
        if (agora - this.ultimoEscMs <= JANELA_ESC_DUPLO_MS) {
          this.ultimoEscMs = 0;
          e.preventDefault();
          e.stopPropagation();
          this.canvas.blur();
          avisar('Foco de teclado devolvido à casca.');
          return;
        }
        this.ultimoEscMs = agora;
      }
      e.preventDefault();
      e.stopPropagation();
      this.filaEntrada.enfileirar(traduzirTecla(e, 'pressionar'));
    });

    this.canvas.addEventListener('keyup', (e) => {
      if (this.modo !== 'assumir' || !this.abaRemotaId) return;
      e.preventDefault();
      e.stopPropagation();
      this.filaEntrada.enfileirar(traduzirTecla(e, 'soltar'));
    });

    this.canvas.addEventListener('paste', (e) => {
      if (this.modo !== 'assumir' || !this.abaRemotaId) return;
      const texto = e.clipboardData ? e.clipboardData.getData('text/plain') : '';
      if (!texto) return;
      e.preventDefault();
      this.enviarTextoColar(texto);
    });
  }

  async carregarEstadoInicial() {
    if (!logado()) return;
    try {
      const { dados } = await chamar(navUrl(this.area, 'estado'), { sinal: this.sinal() });
      if (!this.valida()) return;
      if (Array.isArray(dados.perfis) && dados.perfis.length) {
        this.perfis = dados.perfis.map((p) => ({
          id: txt(p.id, 'padrao'),
          tipo: txt(p.tipo, 'persistente_pessoa'),
          rotulo: txt(p.rotulo, txt(p.id)),
          ligado: !!p.ligado,
          abas_qtd: Number(p.abas_qtd) || 0,
        }));
      }
      if (!this.perfis.some((p) => p.id === this.perfilId) && this.perfis.length) {
        this.perfilId = this.perfis[0].id;
      }
      this.renderPerfis();
      if (dados.disponivel === false) {
        this.definirEstado('erro', new ErroApi(503, { codigo: 'navegador.indisponivel', mensagem: 'Serviço de navegador interno indisponível neste nó.' }));
        return;
      }
      // UX §3.4: aba restaurada após reload SEMPRE permanece desligada até clique explícito.
      if (this.aba && this.aba.restaurada) {
        this.definirEstado('desligado');
        return;
      }
      // Se já houver perfil ligado e aba aberta, lista sem criar novo Chrome; caso contrário fica pronto em desligado
      const perf = this.perfis.find((p) => p.id === this.perfilId);
      if (perf && perf.ligado && perf.abas_qtd > 0 && !(this.aba && this.aba.novaInstancia)) {
        await this.conectarAbasExistentes();
      } else {
        this.definirEstado('desligado');
      }
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!this.valida()) return;
      if (e instanceof ErroApi && e.status === 401) return;
      this.definirEstado('erro', e);
    }
  }

  renderPerfis() {
    const opcoes = this.perfis.map((p) => {
      const sufixo = p.ligado ? ` (${p.abas_qtd || 0} aba${p.abas_qtd === 1 ? '' : 's'})` : '';
      return h('option', { value: p.id, selected: p.id === this.perfilId }, `${p.rotulo}${sufixo}`);
    });
    limpar(this.selPerfil, opcoes);
    this.selPerfil.value = this.perfilId;
  }

  definirEstado(novo, err = null) {
    this.estadoNav = validarEstadoNav(novo);
    this.erroAtual = err || null;
    this.el.setAttribute('data-nav-estado', this.estadoNav);
    const vivo = this.estadoNav === 'ao_vivo' || this.estadoNav === 'aguardando_ajuda';
    this.btVoltar.disabled = !vivo || !this.podeVoltar;
    this.btAvancar.disabled = !vivo || !this.podeAvancar;
    this.btRecarregar.disabled = !vivo;
    this.btColar.disabled = !vivo;
    this.btCopiar.disabled = !vivo;
    this.btPrint.disabled = !vivo;
    this.btLigar.textContent = this.estadoNav === 'desligado' || this.estadoNav === 'erro'
      ? 'Ligar'
      : this.estadoNav === 'pausado_em_segundo_plano'
        ? 'Retomar'
        : 'Desligar';
    this.atualizarFaixas();
    this.renderEstadoOverlay();
    if (this.o.aoMudarEstado) this.o.aoMudarEstado(this.estadoNav, this.ajudaInfo);
  }

  atualizarFaixas() {
    this.el.setAttribute('data-nav-modo', this.modo);
    this.btAssistir.setAttribute('aria-pressed', this.modo === 'observar' ? 'true' : 'false');
    this.btAssumir.setAttribute('aria-pressed', this.modo === 'assumir' ? 'true' : 'false');
    this.btMobDevolver.textContent = this.modo === 'assumir' ? 'Devolver' : 'Assumir';

    const vivo = this.estadoNav === 'ao_vivo' || this.estadoNav === 'aguardando_ajuda';
    this.faixaControle.hidden = !(vivo && this.modo === 'assumir');

    if (this.estadoNav === 'aguardando_ajuda' && this.ajudaInfo) {
      const ag = txt(this.ajudaInfo.agente, 'agente');
      const mot = h('span');
      revelarEm(mot, txt(this.ajudaInfo.motivo, 'O agente pediu sua ajuda nesta página (login, verificação ou ação manual).'));
      limpar(this.faixaAjuda,
        h('div.nav-ajuda-info',
          criarAvatar(ag, 'esperando_permissao', 'p'),
          h('strong', `@${ag}`),
          mot,
        ),
        h('div.nav-grp',
          botao('Assumir agora', { classe: 'primario pequeno', 'data-nav-acao': 'assumir-ajuda' }, () => this.definirModo('assumir')),
          botao('Já resolvi / Devolver', { classe: 'pequeno', 'data-nav-acao': 'resolver-ajuda' }, () => {
            this.ajudaInfo = null;
            this.definirModo('observar');
            this.definirEstado('ao_vivo');
          }),
        ),
      );
      this.faixaAjuda.hidden = false;
    } else {
      this.faixaAjuda.hidden = true;
    }

    let urlDec = this.urlAtual;
    try { urlDec = decodeURIComponent(this.urlAtual); } catch { /* mantém original */ }
    const ocUrl = contarOcultos(urlDec);
    const ocTit = contarOcultos(this.tituloAtual);
    if (ocUrl + ocTit > 0) {
      const det = h('span');
      revelarEm(det, ocUrl > 0 ? urlDec : this.tituloAtual);
      limpar(this.faixaM73,
        h('strong', `Alerta M-73: ${ocUrl + ocTit} caractere(s) oculto(s) detectado(s) na página: `),
        det,
        botaoPedirIa(
          () => pedidoInvestigarM73({
            origem: 'no navegador interno',
            quantidade: ocUrl + ocTit,
            detalhe: ocUrl > 0 ? urlDec : this.tituloAtual,
          }),
          { classe: 'pequeno', origem: 'navegador-m73', rotuloAria: 'Pedir pra IA investigar alerta M-73 no navegador' },
        ),
      );
      this.faixaM73.hidden = false;
    } else {
      this.faixaM73.hidden = true;
    }
  }

  renderEstadoOverlay() {
    const vivo = this.estadoNav === 'ao_vivo' || this.estadoNav === 'aguardando_ajuda';
    this.overlayEstado.hidden = vivo;
    if (vivo) return;

    const perf = this.perfis.find((p) => p.id === this.perfilId) || PERFIS_PADRAO[0];
    const area = areaAtual();

    if (this.estadoNav === 'desligado') {
      const rest = this.aba && this.aba.restaurada;
      limpar(this.overlayEstado, h('div.cartao.nav-estado-card',
        h('h2', rest ? 'Navegador pausado após recarregar' : 'Navegador desligado'),
        h('p.apoio', `Perfil: ${perf.rotulo} · Área: ${area.nome || this.area}. O navegador só liga quando você clicar abaixo (cookies e sessão isolados no servidor).`),
        this.urlAtual ? h('p.apoio.mono', `Última origem: ${extrairOrigemSegura(this.urlAtual) || this.urlAtual}`) : null,
        h('div.acoes',
          botao(rest ? 'Reconectar' : 'Ligar navegador', { classe: 'primario', 'data-nav-acao': 'ligar-card' }, () => this.ligarNavegador()),
        ),
      ));
      return;
    }

    if (this.estadoNav === 'ligando') {
      limpar(this.overlayEstado, h('div.cartao.nav-estado-card',
        h('h2', 'Ligando navegador…'),
        h('p.apoio', `Iniciando perfil "${perf.rotulo}" e abrindo tela ao vivo.`),
        h('progress', { 'aria-label': 'Ligando navegador' }),
        h('div.acoes', botao('Cancelar', { classe: 'pequeno' }, () => this.desligarNavegador())),
      ));
      return;
    }

    if (this.estadoNav === 'pausado_em_segundo_plano') {
      limpar(this.overlayEstado, h('div.cartao.nav-estado-card',
        h('h2', 'Transmissão pausada em segundo plano'),
        h('p.apoio', 'O stream de quadros foi pausado automaticamente para economizar CPU/RAM enquanto a aba esteve oculta (PLT-TELA-26).'),
        h('div.acoes',
          botao('Retomar', { classe: 'primario', 'data-nav-acao': 'retomar' }, () => this.retomarFluxo()),
          botao('Desligar perfil', { classe: 'pequeno' }, () => this.desligarNavegador()),
        ),
      ));
      return;
    }

    const msg = this.erroAtual ? mensagemAmigavel(this.erroAtual) : 'Não foi possível conectar ao navegador interno.';
    limpar(this.overlayEstado, h('div.cartao.nav-estado-card',
      h('h2', 'Erro no navegador interno'),
      h('p', msg),
      this.erroAtual && this.erroAtual.codigo ? h('p.apoio.mono', `código: ${this.erroAtual.codigo}`) : null,
      h('div.acoes',
        botao('Tentar novamente', { classe: 'primario', 'data-nav-acao': 'tentar-novamente' }, () => this.ligarNavegador()),
        botaoPedirIa(
          () => pedidoCorrigirErro({
            onde: 'Navegador interno',
            mensagem: msg,
            codigo: this.erroAtual && this.erroAtual.codigo,
            status: this.erroAtual && this.erroAtual.status,
          }),
          { origem: 'navegador-erro', rotuloAria: 'Pedir pra IA corrigir erro do navegador interno' },
        ),
      ),
    ));
  }

  renderSubAbas() {
    if (!this.subAbas.length) {
      this.barraSubAbas.hidden = true;
      limpar(this.barraSubAbas);
      return;
    }
    this.barraSubAbas.hidden = false;
    const itens = this.subAbas.map((sa) => {
      const id = txt(sa.aba_id);
      const ativa = id === this.abaRemotaId || sa.ativa === true;
      const btTit = h('button.nav-subaba-bt', {
        type: 'button',
        role: 'tab',
        'aria-selected': ativa ? 'true' : 'false',
        title: txt(sa.titulo || sa.url || 'Guia'),
        on: { click: () => this.ativarSubAba(id) },
      });
      revelarEm(btTit, txt(sa.titulo) || extrairOrigemSegura(sa.url) || 'Nova guia');
      const btFechar = botao('', {
        classe: 'fantasma pequeno icone',
        icone: 'fechar',
        rotuloAria: `Fechar guia ${txt(sa.titulo || id)}`,
        'data-nav-fechar-sub': id,
      }, () => this.fecharSubAba(id));
      return h(`div.nav-subaba${ativa ? '.ativa' : ''}`, { 'data-subaba-id': id }, btTit, btFechar);
    });
    const btMais = botao('', {
      classe: 'fantasma pequeno icone',
      icone: 'novo',
      rotuloAria: 'Abrir nova guia remota',
      'data-nav-acao': 'nova-subaba',
    }, () => this.criarSubAba());
    limpar(this.barraSubAbas, ...itens, btMais);
  }

  async conectarAbasExistentes() {
    this.definirEstado('ligando');
    try {
      const { dados } = await chamar(navUrl(this.area, `abas?perfil=${enc(this.perfilId)}`), { sinal: this.sinal() });
      if (!this.valida()) return;
      this.subAbas = Array.isArray(dados.abas) ? dados.abas : [];
      const alvo = this.subAbas.find((a) => a.ativa) || this.subAbas[0];
      if (!alvo) {
        await this.ligarNavegador();
        return;
      }
      this.aplicarInfoAba(alvo);
      this.renderSubAbas();
      this.abrirFluxo();
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!this.valida()) return;
      this.definirEstado('erro', e);
    }
  }

  async ligarNavegador() {
    if (!logado()) return;
    if (this.aba) this.aba.restaurada = false;
    this.pararFluxo();
    this.definirEstado('ligando');
    const perf = this.perfis.find((p) => p.id === this.perfilId) || PERFIS_PADRAO[0];
    const vp = this.calcularDimensoesAtuais();
    const urlInicial = normalizarUrlNavegacao(this.campoUrl.value);
    try {
      const { dados } = await chamar(navUrl(this.area, 'abas'), {
        metodo: 'POST',
        corpo: {
          perfil: perf.id,
          tipo_perfil: perf.tipo,
          url: urlInicial || undefined,
          largura: vp.largura,
          altura: vp.altura,
        },
        chave: novaChave(),
        sinal: this.sinal(),
      });
      if (!this.valida()) return;
      const a = dados.aba || dados;
      this.aplicarInfoAba(a);
      await this.atualizarListaSubAbas();
      this.abrirFluxo();
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!this.valida()) return;
      if (e instanceof ErroApi && e.status === 401) return;
      this.definirEstado('erro', e);
    }
  }

  async criarSubAba() {
    const perf = this.perfis.find((p) => p.id === this.perfilId) || PERFIS_PADRAO[0];
    const vp = this.calcularDimensoesAtuais();
    try {
      const { dados } = await chamar(navUrl(this.area, 'abas'), {
        metodo: 'POST',
        corpo: { perfil: perf.id, tipo_perfil: perf.tipo, largura: vp.largura, altura: vp.altura },
        chave: novaChave(),
        sinal: this.sinal(),
      });
      if (!this.valida()) return;
      const a = dados.aba || dados;
      this.aplicarInfoAba(a);
      await this.atualizarListaSubAbas();
      this.abrirFluxo();
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(mensagemAmigavel(e), true);
    }
  }

  async ativarSubAba(id) {
    if (!id || id === this.abaRemotaId) return;
    try {
      await chamar(navUrl(this.area, `abas/${enc(id)}/ativar`), { metodo: 'POST', corpo: {}, sinal: this.sinal() });
      if (!this.valida()) return;
      this.abaRemotaId = id;
      const ach = this.subAbas.find((a) => a.aba_id === id);
      if (ach) this.aplicarInfoAba(ach);
      this.renderSubAbas();
      this.abrirFluxo();
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(mensagemAmigavel(e), true);
    }
  }

  async fecharSubAba(id) {
    if (!id) return;
    try {
      await chamar(navUrl(this.area, `abas/${enc(id)}`), { metodo: 'DELETE', sinal: this.sinal() });
      if (!this.valida()) return;
      this.subAbas = this.subAbas.filter((a) => a.aba_id !== id);
      if (this.abaRemotaId === id) {
        this.pararFluxo();
        const prox = this.subAbas[0];
        if (prox) {
          this.abaRemotaId = prox.aba_id;
          this.aplicarInfoAba(prox);
          this.abrirFluxo();
        } else {
          this.abaRemotaId = null;
          this.definirEstado('desligado');
        }
      }
      this.renderSubAbas();
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(mensagemAmigavel(e), true);
    }
  }

  async atualizarListaSubAbas() {
    try {
      const { dados } = await chamar(navUrl(this.area, `abas?perfil=${enc(this.perfilId)}`), { sinal: this.sinal() });
      if (!this.valida()) return;
      this.subAbas = Array.isArray(dados.abas) ? dados.abas : this.subAbas;
      this.renderSubAbas();
    } catch {
      // mantém lista anterior
    }
  }

  aplicarInfoAba(a) {
    if (!a || typeof a !== 'object') return;
    if (a.aba_id) this.abaRemotaId = txt(a.aba_id);
    if (typeof a.url === 'string') {
      this.urlAtual = a.url;
      if (typeof document === 'undefined' || document.activeElement !== this.campoUrl) {
        this.campoUrl.value = a.url;
      }
      const orig = extrairOrigemSegura(a.url);
      if (this.aba && orig) this.aba.origemNav = orig; // PS-C2: só origem
    }
    if (typeof a.titulo === 'string') {
      this.tituloAtual = a.titulo;
      if (this.o.aoMudarTitulo && a.titulo.trim()) this.o.aoMudarTitulo(a.titulo.trim());
    }
    if (typeof a.pode_voltar === 'boolean') this.podeVoltar = a.pode_voltar;
    if (typeof a.pode_avancar === 'boolean') this.podeAvancar = a.pode_avancar;
    if (typeof a.carregando === 'boolean') this.carregando = a.carregando;
    if (Number.isFinite(Number(a.largura)) && Number(a.largura) > 0) this.viewW = Number(a.largura);
    if (Number.isFinite(Number(a.altura)) && Number(a.altura) > 0) this.viewH = Number(a.altura);
    if (a.modo_controle === 'assumir' || a.modo_controle === 'observar') this.modo = a.modo_controle;
    if (a.aguardando_ajuda) {
      this.ajudaInfo = typeof a.aguardando_ajuda === 'object' ? a.aguardando_ajuda : { agente: 'agente', motivo: 'Aguardando ajuda humana.' };
      if (this.estadoNav === 'ao_vivo') this.definirEstado('aguardando_ajuda');
    } else if (a.aguardando_ajuda === false || a.aguardando_ajuda === null) {
      this.ajudaInfo = null;
      if (this.estadoNav === 'aguardando_ajuda') this.definirEstado('ao_vivo');
    }
    this.btVoltar.disabled = !(this.estadoNav === 'ao_vivo' || this.estadoNav === 'aguardando_ajuda') || !this.podeVoltar;
    this.btAvancar.disabled = !(this.estadoNav === 'ao_vivo' || this.estadoNav === 'aguardando_ajuda') || !this.podeAvancar;
    this.atualizarFaixas();
  }

  abrirFluxo() {
    this.pararFluxo();
    if (!this.abaRemotaId || !this.valida()) return;
    const url = navUrl(this.area, `abas/${enc(this.abaRemotaId)}/fluxo`);
    this.fluxo = new Fluxo({
      url,
      ultimoId: () => (this.ultimoSeq > 0 ? String(this.ultimoSeq) : ''),
      aoEstado: (st) => {
        if (!this.valida()) return;
        if (st === 'aberto') {
          this.definirEstado(this.ajudaInfo ? 'aguardando_ajuda' : 'ao_vivo');
        }
      },
      aoEvento: (evento, dados) => {
        if (!this.valida()) return;
        if (evento === 'quadro') this.pintarQuadro(dados);
        else if (evento === 'estado') this.aplicarInfoAba(dados);
        else if (evento === 'abas' && Array.isArray(dados.abas)) {
          this.subAbas = dados.abas;
          this.renderSubAbas();
        } else if (evento === 'upload_pedido') {
          this.abrirModalUpload(dados);
        }
      },
      ao401: () => {
        this.pararFluxo();
        if (this.o.ao401) this.o.ao401();
      },
      aoErroFatal: (status) => {
        this.pararFluxo();
        this.definirEstado('erro', new ErroApi(status, { codigo: `http_${status}`, mensagem: status === 403 ? 'Sem permissão para acessar esta sessão do navegador (S-22/S-23).' : 'Sessão do navegador encerrada ou não encontrada.' }));
      },
    }).iniciar();
  }

  pararFluxo() {
    this.cancelarLongPress();
    this.definirCliqueDireitoArmado(false);
    clearTimeout(this.timerPausa);
    this.timerPausa = null;
    this.filaEntrada.parar();
    if (this.fluxo) {
      this.fluxo.parar();
      this.fluxo = null;
    }
  }

  async pintarQuadro(q) {
    if (!q || typeof q.dados_b64 !== 'string' || !q.dados_b64) return;
    if (Number.isFinite(Number(q.seq))) this.ultimoSeq = Math.max(this.ultimoSeq, Number(q.seq));
    if (this.quadroEmVoo) return; // 1 quadro em voo (PS-N5)
    this.quadroEmVoo = true;
    try {
      const w = Number(q.largura) || this.viewW;
      const hgt = Number(q.altura) || this.viewH;
      if (w > 0 && hgt > 0) {
        this.viewW = w;
        this.viewH = hgt;
        if (this.canvas.width !== w) this.canvas.width = w;
        if (this.canvas.height !== hgt) this.canvas.height = hgt;
      }
      const ctx = this.canvas.getContext && this.canvas.getContext('2d');
      if (!ctx) return;
      const bytesImg = base64ParaBytes(q.dados_b64);
      const mime = q.formato === 'png' ? 'image/png' : 'image/jpeg';
      if (typeof createImageBitmap === 'function' && typeof Blob === 'function') {
        const blob = new Blob([bytesImg], { type: mime });
        const bmp = await createImageBitmap(blob);
        try {
          if (!this.destruida) ctx.drawImage(bmp, 0, 0, this.canvas.width, this.canvas.height);
        } finally {
          if (typeof bmp.close === 'function') bmp.close();
        }
      }
    } catch {
      // descarta quadro malformado sem travar o stream
    } finally {
      this.quadroEmVoo = false;
    }
  }

  async desligarNavegador() {
    clearTimeout(this.timerResize);
    this.timerResize = null;
    this.pararFluxo();
    const perfId = this.perfilId;
    this.abaRemotaId = null;
    this.subAbas = [];
    this.ajudaInfo = null;
    this.modo = 'observar';
    this.renderSubAbas();
    this.definirEstado('desligado');
    try {
      await chamar(navUrl(this.area, 'encerrar'), { metodo: 'POST', corpo: { perfil: perfId }, sinal: this.sinal() });
    } catch {
      // já desligado no cliente
    }
  }

  async navegarPara(valorBruto) {
    const url = normalizarUrlNavegacao(valorBruto);
    if (!url) {
      avisar('Endereço inválido. Use apenas http ou https.', true);
      return;
    }
    this.campoUrl.value = url;
    if (!this.abaRemotaId) {
      await this.ligarNavegador();
      return;
    }
    try {
      const { dados } = await chamar(navUrl(this.area, `abas/${enc(this.abaRemotaId)}/navegar`), {
        metodo: 'POST',
        corpo: { url },
        sinal: this.sinal(),
      });
      if (!this.valida()) return;
      if (dados && dados.url) this.aplicarInfoAba({ url: dados.url });
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(mensagemAmigavel(e), true);
    }
  }

  async acaoNavegacao(acao) {
    if (!this.abaRemotaId) return;
    try {
      await chamar(navUrl(this.area, `abas/${enc(this.abaRemotaId)}/${acao}`), {
        metodo: 'POST',
        corpo: acao === 'recarregar' ? { ignorar_cache: false } : {},
        sinal: this.sinal(),
      });
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(mensagemAmigavel(e), true);
    }
  }

  async definirModo(novoModo) {
    const m = novoModo === 'assumir' ? 'assumir' : 'observar';
    if (!this.abaRemotaId) {
      this.modo = m;
      this.atualizarFaixas();
      return;
    }
    try {
      const { dados } = await chamar(navUrl(this.area, `abas/${enc(this.abaRemotaId)}/modo`), {
        metodo: 'POST',
        corpo: { modo: m },
        sinal: this.sinal(),
      });
      if (!this.valida()) return;
      this.modo = (dados && dados.modo) || m;
      this.atualizarFaixas();
      if (this.modo === 'assumir') this.canvas.focus();
      else this.filaEntrada.parar();
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(mensagemAmigavel(e), true);
    }
  }

  async enviarLoteEntrada(eventos) {
    if (!this.abaRemotaId || this.modo !== 'assumir' || !eventos.length) return;
    try {
      await chamar(navUrl(this.area, `abas/${enc(this.abaRemotaId)}/entrada`), {
        metodo: 'POST',
        corpo: { eventos: eventos.slice(0, MAX_EVENTOS_LOTE) },
        sinal: this.sinal(),
      });
    } catch (e) {
      if (e instanceof ErroApi && e.status === 403) {
        this.modo = 'observar';
        this.filaEntrada.parar();
        this.atualizarFaixas();
        avisar(mensagemAmigavel(e), true);
      }
    }
  }

  async enviarTextoColar(texto) {
    if (!this.abaRemotaId) return false;
    if (this.modo !== 'assumir') {
      avisar('Ative o modo Assumir antes de colar texto na página.', true);
      return false;
    }
    if (bytesUtf8(texto) > MAX_COLAR_BYTES) {
      avisar('Texto passa do limite de 64 KiB para colar.', true);
      return false;
    }
    try {
      await chamar(navUrl(this.area, `abas/${enc(this.abaRemotaId)}/entrada`), {
        metodo: 'POST',
        corpo: { eventos: [{ tipo: 'colar', texto }] },
        sinal: this.sinal(),
      });
      avisar('Texto enviado ao navegador.');
      return true;
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(mensagemAmigavel(e), true);
      return false;
    }
  }

  abrirModalColar() {
    if (!this.abaRemotaId) return;
    const ta = h('textarea.campo', {
      rows: '4',
      placeholder: 'Cole aqui o texto para enviar à página (até 64 KiB)',
      'aria-label': 'Texto para colar no navegador',
      autocomplete: 'off',
    });
    const pass = h('input.campo', {
      type: 'password',
      placeholder: 'Digite ou cole o texto sensível (mascarado)',
      'aria-label': 'Texto sensível para colar no navegador',
      autocomplete: 'off',
      hidden: true,
    });
    const chk = h('input', { type: 'checkbox', 'data-nav-colar-sensivel': '' });
    const alerta = h('div.alerta', { role: 'alert', hidden: true });
    chk.addEventListener('change', () => {
      const sens = chk.checked;
      if (sens) {
        pass.value = ta.value;
        ta.value = '';
        ta.hidden = true;
        pass.hidden = false;
        pass.focus();
      } else {
        ta.value = pass.value;
        pass.value = '';
        pass.hidden = true;
        ta.hidden = false;
        ta.focus();
      }
    });

    const dlg = abrirDialogo({
      titulo: 'Colar no navegador',
      corpo: [
        h('p.apoio', 'O texto vai direto para o campo focado na página. Nada é salvo nem registrado.'),
        h('label.nav-dlg-check', chk, 'Texto sensível / mascarado'),
        ta,
        pass,
        alerta,
      ],
      rodape: [
        botao('Cancelar', {}, () => { ta.value = ''; pass.value = ''; dlg.close(); }),
        botao('Enviar texto', { classe: 'primario', 'data-confirmar': '' }, async () => {
          const val = chk.checked ? pass.value : ta.value;
          ta.value = '';
          pass.value = '';
          if (!val) {
            alerta.textContent = 'Digite ou cole algum texto antes de enviar.';
            alerta.hidden = false;
            return;
          }
          if (bytesUtf8(val) > MAX_COLAR_BYTES) {
            alerta.textContent = 'O texto passa do limite de 64 KiB.';
            alerta.hidden = false;
            return;
          }
          const ok = await this.enviarTextoColar(val);
          if (ok) dlg.close();
        }),
      ],
      aoFechar: () => { ta.value = ''; pass.value = ''; },
    });
    ta.focus();
  }

  async copiarDoRemoto() {
    if (!this.abaRemotaId) return;
    try {
      const { dados } = await chamar(navUrl(this.area, `abas/${enc(this.abaRemotaId)}/copiar`), {
        metodo: 'POST',
        corpo: {},
        sinal: this.sinal(),
      });
      if (!this.valida()) return;
      const texto = typeof dados.texto === 'string' ? dados.texto : '';
      if (!texto) {
        avisar('Nenhuma seleção encontrada na página.');
        return;
      }
      if (bytesUtf8(texto) > MAX_COPIAR_BYTES) {
        avisar('Texto selecionado passa do limite de 256 KiB.', true);
        return;
      }
      try {
        if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          await navigator.clipboard.writeText(texto);
          avisar('Seleção copiada para sua área de transferência.');
          return;
        }
      } catch {
        // fallback modal somente leitura
      }
      const campo = h('textarea.campo', { rows: '5', readonly: true, 'aria-label': 'Texto copiado do navegador' });
      campo.value = texto;
      const dlg = abrirDialogo({ titulo: 'Texto copiado', corpo: [campo], rodape: [botao('Fechar', { classe: 'primario' }, () => dlg.close())] });
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(mensagemAmigavel(e), true);
    }
  }

  async capturarPrint() {
    if (!this.abaRemotaId) return;
    try {
      const { dados } = await chamar(navUrl(this.area, `abas/${enc(this.abaRemotaId)}/captura`), {
        metodo: 'POST',
        corpo: { formato: 'png', pagina_inteira: false },
        sinal: this.sinal(),
      });
      if (!this.valida()) return;
      if (dados.caminho_salvo) {
        avisar(`Print salvo em ${dados.caminho_salvo}.`);
        if (this.o.aoAbrirArquivo) this.o.aoAbrirArquivo(dados.caminho_salvo);
        return;
      }
      const mime = dados.mime || 'image/png';
      const b64 = typeof dados.dados_b64 === 'string' ? dados.dados_b64 : '';
      const img = b64 ? h('img.nav-print-previa', { src: `data:${mime};base64,${b64}`, alt: 'Captura da tela do navegador' }) : null;
      const campoCam = h('input.campo.mono', {
        type: 'text',
        value: `prints/captura-${Date.now()}.png`,
        'aria-label': 'Caminho para salvar na área',
      });
      const dlg = abrirDialogo({
        titulo: 'Captura de tela',
        corpo: [
          img || h('p.apoio', 'Captura concluída.'),
          h('label.rotulo', 'Salvar na área (caminho relativo)', campoCam),
        ],
        rodape: [
          botao('Fechar', {}, () => dlg.close()),
          botao('Salvar na área', { classe: 'primario', 'data-confirmar': '' }, async () => {
            const cam = campoCam.value.trim();
            if (!cam) return;
            try {
              const r2 = await chamar(navUrl(this.area, `abas/${enc(this.abaRemotaId)}/captura`), {
                metodo: 'POST',
                corpo: { formato: 'png', salvar_na_area: { caminho: cam } },
                sinal: this.sinal(),
              });
              const salvo = (r2.dados && r2.dados.caminho_salvo) || cam;
              dlg.close();
              avisar(`Captura salva em ${salvo}.`);
              if (this.o.aoAbrirArquivo) this.o.aoAbrirArquivo(salvo);
            } catch (err) {
              avisar(mensagemAmigavel(err), true);
            }
          }),
        ],
      });
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(mensagemAmigavel(e), true);
    }
  }

  async abrirModalUpload(pedido) {
    if (!pedido || !pedido.pedido_id || !this.abaRemotaId) return;
    if (this.modalUploadAberto) {
      try { this.modalUploadAberto.close(); } catch { /* ignora */ }
    }
    const pid = txt(pedido.pedido_id);
    const alerta = h('div.alerta', { role: 'alert', hidden: true });
    const arqInput = h('input.campo', {
      type: 'file',
      accept: txt(pedido.aceita) || undefined,
      multiple: !!pedido.multiplo,
      'aria-label': 'Escolher arquivo do meu aparelho',
      'data-nav-upload-input': '',
    });
    const listaArea = h('ul.nav-dlg-lista', { 'aria-label': 'Arquivos permitidos da área' }, h('li.apoio', 'Carregando arquivos da área…'));

    const dlg = abrirDialogo({
      titulo: 'Enviar arquivo para a página',
      corpo: [
        h('p.apoio', 'A página solicitou um arquivo. Escolha do seu aparelho (até 50 MiB) ou da área ativa (arquivos trancados não são oferecidos).'),
        alerta,
        h('h3', 'Do meu aparelho'),
        arqInput,
        h('h3', 'Da área ativa'),
        listaArea,
      ],
      rodape: [
        botao('Cancelar', {}, () => dlg.close()),
        botao('Enviar do aparelho', { classe: 'primario', 'data-nav-upload-aparelho': '' }, async () => {
          const f = arqInput.files && arqInput.files[0];
          if (!f) {
            alerta.textContent = 'Selecione um arquivo do seu aparelho.';
            alerta.hidden = false;
            return;
          }
          if (f.size > MAX_UPLOAD_BYTES) {
            alerta.textContent = `Arquivo passa do limite de ${bytes(MAX_UPLOAD_BYTES)}.`;
            alerta.hidden = false;
            return;
          }
          try {
            const dados_b64 = await arquivoParaBase64(f);
            await chamar(navUrl(this.area, `abas/${enc(this.abaRemotaId)}/upload`), {
              metodo: 'POST',
              corpo: { pedido_id: pid, origem: 'aparelho', nome: f.name, mime: f.type || 'application/octet-stream', dados_b64 },
              sinal: this.sinal(),
            });
            dlg.close();
            avisar(`Arquivo "${f.name}" enviado para a página.`);
          } catch (e) {
            alerta.textContent = mensagemAmigavel(e);
            alerta.hidden = false;
          }
        }),
      ],
      aoFechar: () => { this.modalUploadAberto = null; },
    });
    this.modalUploadAberto = dlg;

    // Carrega arquivos da área filtrando trancados e .git (PS-N4), incluindo subpastas elegíveis se a raiz só tiver pastas
    try {
      const buscarPasta = async (cam) => {
        const { dados } = await chamar(`/api/v1/areas/${enc(this.area)}/arquivos/arvore?caminho=${enc(cam)}`, { sinal: this.sinal() });
        return Array.isArray(dados.itens) ? dados.itens : [];
      };
      const raizItens = await buscarPasta('');
      if (!this.valida() || !listaArea.isConnected) return;
      const ehElegivel = (it) => it && it.trancado !== true && !String(it.caminho || '').split('/').includes('.git');
      let itens = raizItens.filter((it) => ehElegivel(it) && it.tipo === 'arquivo');
      if (!itens.length) {
        const pastas = raizItens.filter((it) => ehElegivel(it) && it.tipo === 'pasta').slice(0, 3);
        for (const p of pastas) {
          const filhos = await buscarPasta(p.caminho);
          if (!this.valida() || !listaArea.isConnected) return;
          itens.push(...filhos.filter((it) => ehElegivel(it) && it.tipo === 'arquivo'));
        }
      }
      if (!itens.length) {
        limpar(listaArea, h('li.apoio', 'Nenhum arquivo elegível disponível na área.'));
        return;
      }
      limpar(listaArea, itens.map((it) => {
        const b = h('button.nav-dlg-item', {
          type: 'button',
          'data-nav-upload-area': it.caminho,
          on: {
            click: async () => {
              try {
                await chamar(navUrl(this.area, `abas/${enc(this.abaRemotaId)}/upload`), {
                  metodo: 'POST',
                  corpo: { pedido_id: pid, origem: 'area', caminho: it.caminho },
                  sinal: this.sinal(),
                });
                dlg.close();
                avisar(`Arquivo "${it.caminho}" enviado para a página.`);
              } catch (e) {
                alerta.textContent = mensagemAmigavel(e);
                alerta.hidden = false;
              }
            },
          },
        });
        const sp = h('span.mono');
        revelarEm(sp, txt(it.caminho));
        b.append(sp, h('span.apoio', it.tamanho ? bytes(it.tamanho) : ''));
        return h('li', b);
      }));
    } catch {
      if (listaArea.isConnected) limpar(listaArea, h('li.apoio', 'Não foi possível listar arquivos da área.'));
    }
  }

  calcularDimensoesAtuais() {
    const r = this.palco && typeof this.palco.getBoundingClientRect === 'function' ? this.palco.getBoundingClientRect() : null;
    const dpr = typeof window !== 'undefined' ? window.devicePixelRatio || 1 : 1;
    return limitarViewport(r && r.width > 100 ? r.width : 1280, r && r.height > 100 ? r.height : 800, dpr);
  }

  agendarRedimensionamento() {
    if (!this.abaRemotaId || (this.estadoNav !== 'ao_vivo' && this.estadoNav !== 'aguardando_ajuda')) return;
    clearTimeout(this.timerResize);
    this.timerResize = setTimeout(async () => {
      if (!this.valida() || !this.abaRemotaId || (this.estadoNav !== 'ao_vivo' && this.estadoNav !== 'aguardando_ajuda')) return;
      const vp = this.calcularDimensoesAtuais();
      try {
        await chamar(navUrl(this.area, `abas/${enc(this.abaRemotaId)}/redimensionar`), {
          metodo: 'POST',
          corpo: vp,
          sinal: this.sinal(),
        });
      } catch {
        // ignora erro de resize transitório
      }
    }, 220);
  }

  definirVisibilidadePalco(visivel) {
    this.visivelNoPalco = !!visivel;
    this.avaliarVisibilidade();
  }

  prazoPausaOcultaMs() {
    if (Number.isFinite(Number(this.o.pausaOcultaMs)) && Number(this.o.pausaOcultaMs) > 0) {
      return Number(this.o.pausaOcultaMs);
    }
    return ehMobileAtual() ? PAUSA_OCULTA_MOBILE_MS : PAUSA_OCULTA_DESKTOP_MS;
  }

  avaliarVisibilidade() {
    if (this.destruida) return;
    const oculta = (typeof document !== 'undefined' && document.hidden) || !this.visivelNoPalco;
    if (oculta) {
      if ((this.estadoNav === 'ao_vivo' || this.estadoNav === 'aguardando_ajuda') && !this.timerPausa) {
        this.timerPausa = setTimeout(() => {
          this.timerPausa = null;
          if (this.destruida) return;
          if (this.estadoNav === 'ao_vivo' || this.estadoNav === 'aguardando_ajuda') {
            this.pararFluxo();
            this.definirEstado('pausado_em_segundo_plano');
          }
        }, this.prazoPausaOcultaMs());
      }
    } else {
      clearTimeout(this.timerPausa);
      this.timerPausa = null;
      if (this.estadoNav === 'pausado_em_segundo_plano' && this.abaRemotaId) {
        this.retomarFluxo();
      }
    }
  }

  retomarFluxo() {
    if (!this.abaRemotaId) {
      this.ligarNavegador();
      return;
    }
    this.definirEstado('ligando');
    this.abrirFluxo();
  }

  tratarEventoGlobal(nome, dados) {
    if (!dados || typeof dados !== 'object') return;
    if (nome === 'navegador.ajuda') {
      if (!dados.aba_id || !this.abaRemotaId || dados.aba_id === this.abaRemotaId) {
        this.ajudaInfo = { agente: txt(dados.agente, 'agente'), motivo: txt(dados.motivo, 'O agente pediu ajuda humana.') };
        if (this.estadoNav === 'ao_vivo') this.definirEstado('aguardando_ajuda');
      }
    } else if (nome === 'navegador.estado' && dados.aba_id === this.abaRemotaId) {
      this.aplicarInfoAba(dados);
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
    if (typeof document !== 'undefined') document.removeEventListener('visibilitychange', this.onVisChange);
    if (this.ctl) {
      try { this.ctl.abort(); } catch { /* ignora */ }
      this.ctl = null;
    }
    if (this.modalUploadAberto) {
      try { this.modalUploadAberto.close(); } catch { /* ignora */ }
      this.modalUploadAberto = null;
    }
    if (this.canvas && this.canvas.getContext) {
      try {
        const ctx = this.canvas.getContext('2d');
        if (ctx) ctx.clearRect(0, 0, this.canvas.width, this.canvas.height);
      } catch { /* ignora */ }
    }
    if (this.raiz) limpar(this.raiz);
  }
}

export function montarAbaNavegador(aba, box, area, opcoes = {}) {
  garantirCssNavegador();
  desmontarAbaNavegador(aba.id);
  const inst = new AbaNavegador(aba, box, area, opcoes);
  instancias.set(aba.id, inst);
  return inst;
}

export function desmontarAbaNavegador(abaId) {
  const inst = instancias.get(abaId);
  if (inst) {
    inst.destruir();
    instancias.delete(abaId);
  }
}

export function limparAbasNavegador() {
  for (const inst of instancias.values()) inst.destruir();
  instancias.clear();
}

export function atualizarVisibilidadeAbasNavegador(idsVisiveis) {
  const vis = new Set(idsVisiveis || []);
  for (const [id, inst] of instancias) inst.definirVisibilidadePalco(vis.has(id));
}

export function notificarEventoNavegador(nome, dados) {
  for (const inst of instancias.values()) inst.tratarEventoGlobal(nome, dados);
}
