// Árvore lazy de Arquivos da VPS (Onda 2: PS-A6, PS-A7, PS-C2, PS-C4, M-73).
// 100% CSP C-8 / Trusted Types: data-nivel="0..12+" em CSS estático, zero element.style, zero HTML cru no DOM.

import { h, botao, limpar, icone } from '../dom.js';
import {
  estado, ouvir, areaAtual, podeEscrever, souAdmin, logado, aindaValido, sinalAreaAtual,
} from '../estado.js';
import { api, ErroApi, ehIndisponivel, mensagemAmigavel } from '../api.js';
import { revelarEm, contarOcultos } from '../revelar.js';
import { abrirDialogo, confirmar, avisar } from '../dialogos.js';
import { txt } from '../util.js';
import { botaoPedirIa, pedidoLigarRecurso, pedidoCorrigirErro } from './pedir-ia.js';
import {
  seloNuvem, abrirDialogoEnviarNuvem, executarTrazerDisco, executarDesvincularNuvem,
} from './nuvem-arquivos.js';

export const NIVEIS_ARVORE = Object.freeze(['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12', '12+']);
export const TETO_ITENS_PASTA = 3000;
export const DEBOUNCE_BUSCA_MS = 180;
export const MIME_DRAG_ARQUIVO = 'application/x-nucleo-arquivo';

/** Carrega o CSS estático lazy da Onda 2 (100% CSP style-src 'self', zero inline style). */
export function garantirCssArquivos() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-lazy-arquivos')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-arquivos';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/arquivos.css', import.meta.url).href;
  document.head.append(link);
}
garantirCssArquivos();

const COLLATOR = new Intl.Collator('pt-BR', { numeric: true, sensitivity: 'base' });

const EXTS_VIDEO = new Set(['mp4', 'webm', 'mov', 'm4v', 'ogv', 'mkv']);
const EXTS_IMG = new Set(['png', 'jpg', 'jpeg', 'webp', 'gif', 'avif', 'bmp', 'ico', 'svg']);
const EXTS_AUDIO = new Set(['mp3', 'wav', 'ogg', 'm4a', 'opus', 'flac', 'aac', 'weba']);
const EXTS_MD = new Set(['md', 'mdx']);
const EXTS_HTML = new Set(['html', 'htm']);
const EXTS_TABELA = new Set(['csv', 'tsv']);
const EXTS_COD = new Set([
  'rs', 'js', 'mjs', 'cjs', 'ts', 'mts', 'cts', 'tsx', 'jsx', 'py', 'go', 'css', 'scss', 'sass', 'less',
  'json', 'jsonc', 'json5', 'jsonl', 'webmanifest', 'toml', 'yml', 'yaml', 'sh', 'bash', 'zsh', 'fish',
  'ps1', 'bat', 'cmd', 'sql', 'txt', 'log', 'xml', 'xhtml', 'xsl', 'vue', 'svelte', 'astro',
  'ini', 'cfg', 'conf', 'env', 'gitignore', 'dockerignore', 'gitattributes', 'editorconfig',
  'dockerfile', 'makefile', 'justfile', 'caddyfile', 'c', 'h', 'cpp', 'cc', 'cxx', 'hpp', 'java',
  'kt', 'swift', 'cs', 'dart', 'scala', 'zig', 'lua', 'ex', 'exs', 'rb', 'php', 'graphql', 'gql',
  'prisma', 'proto', 'tf', 'hcl', 'nix', 'diff', 'patch', 'http', 'lock',
]);

/** Valida e mapeia nível de profundidade para a lista fechada data-nivel="0..12+" (PS-C4). */
export function nivelArvore(n) {
  const num = Number(n);
  if (!Number.isFinite(num) || num <= 0) return '0';
  if (num > 12) return '12+';
  const k = String(Math.floor(num));
  return NIVEIS_ARVORE.includes(k) ? k : '0';
}

/** Pastas primeiro, depois ordem natural numérica pt-BR. */
export function ordenarItensArvore(itens) {
  return [...(Array.isArray(itens) ? itens : [])].sort((a, b) => {
    const pa = a && a.tipo === 'pasta' ? 0 : 1;
    const pb = b && b.tipo === 'pasta' ? 0 : 1;
    if (pa !== pb) return pa - pb;
    return COLLATOR.compare(txt(a && a.nome), txt(b && b.nome));
  });
}

export function extensaoDe(caminho) {
  const base = String(caminho || '').split('/').pop() || '';
  const idx = base.lastIndexOf('.');
  return idx > 0 ? base.slice(idx + 1).toLowerCase() : '';
}

export function iconeDoItem(item, aberta = false) {
  if (!item) return 'arquivo';
  if (item.trancado === true) return 'cadeado';
  if (item.tipo === 'pasta') return aberta ? 'pastaAberta' : 'pasta';
  if (item.tipo === 'link') return 'link';
  const ext = extensaoDe(item.nome || item.caminho);
  if (EXTS_VIDEO.has(ext)) return 'video';
  if (EXTS_IMG.has(ext)) return 'imagem';
  if (EXTS_AUDIO.has(ext)) return 'audio';
  if (ext === 'pdf' || EXTS_MD.has(ext)) return 'livro';
  if (EXTS_HTML.has(ext)) return 'globo';
  if (EXTS_TABELA.has(ext)) return 'tabela';
  if (EXTS_COD.has(ext)) return 'codigo';
  return 'arquivo';
}

export function pastaPai(caminho) {
  const segs = String(caminho || '').split('/').filter(Boolean);
  segs.pop();
  return segs.join('/');
}

function juntarCaminho(base, nome) {
  const limpo = String(nome || '').trim().replace(/^\/+|\/+$/g, '');
  return base ? `${base}/${limpo}` : limpo;
}

function pareceExecucaoAutomatica(caminho) {
  const c = String(caminho || '').toLowerCase();
  return c === '.mcp.json'
    || c === '.envrc'
    || c.startsWith('.claude/hooks/')
    || /^\.claude\/settings[^/]*\.json$/.test(c)
    || c.startsWith('.codex/')
    || c.startsWith('.husky/')
    || c.startsWith('.githooks/')
    || c.startsWith('.github/workflows/');
}

function dispararDownload(url, nome) {
  const a = document.createElement('a');
  a.href = url;
  a.download = nome || 'arquivo';
  a.rel = 'noopener noreferrer';
  document.body.append(a);
  a.click();
  a.remove();
}

export class ArvoreVps {
  constructor(raiz, opcoes = {}) {
    this.raiz = raiz;
    this.aoAbrirArquivo = opcoes.aoAbrirArquivo || (() => {});
    this.aoCitar = opcoes.aoCitar || (() => {});
    this.aoIndisponivel = opcoes.aoIndisponivel || null;

    this.cachePastas = new Map(); // caminho -> { itens, truncado, total }
    this.expandidas = new Set(['']);
    this.carregandoPastas = new Set();
    this.estadoRaiz = 'ocioso'; // 'ocioso' | 'carregando' | 'ok' | 'indisponivel' | 'erro'
    this.erroRaiz = null;
    this.selecionado = '';

    this.termoBusca = '';
    this.buscando = false;
    this.resultadosBusca = null; // null quando não busca, ou { itens, truncado }
    this.erroBusca = null;
    this.timerBusca = null;
    this.ctlBusca = null;

    this.ctxAberto = null; // { caminho, el }
    this.timerRevalidar = null;
    this.revalidacaoPendente = false;
    this.desligarOuvintes = [];

    this.montarEstrutura();
    this.ligarEventos();
  }

  montarEstrutura() {
    this.elArea = h('span.mono.apoio.arvore-area-caminho');
    this.btNovoArq = botao('', {
      classe: 'fantasma pequeno icone',
      icone: 'novoArquivo',
      rotuloAria: 'Novo arquivo',
      title: 'Novo arquivo',
      'data-acao': 'arvore-novo-arquivo',
    }, () => this.dialogoCriar('arquivo', ''));
    this.btNovaPasta = botao('', {
      classe: 'fantasma pequeno icone',
      icone: 'novaPasta',
      rotuloAria: 'Nova pasta',
      title: 'Nova pasta',
      'data-acao': 'arvore-nova-pasta',
    }, () => this.dialogoCriar('pasta', ''));
    this.btAtualizar = botao('', {
      classe: 'fantasma pequeno icone',
      icone: 'recarregar',
      rotuloAria: 'Atualizar árvore',
      title: 'Atualizar árvore',
      'data-acao': 'arvore-atualizar',
    }, () => this.revalidarExpandidas(true));

    this.campoBusca = h('input.campo.arvore-busca', {
      type: 'search',
      placeholder: 'Buscar arquivo (≥ 2 letras)…',
      'aria-label': 'Buscar arquivos na área',
      autocomplete: 'off',
      spellcheck: 'false',
      on: {
        input: () => this.agendarBusca(this.campoBusca.value),
        keydown: (e) => {
          if (e.key === 'Escape' && this.campoBusca.value) {
            e.preventDefault();
            e.stopPropagation();
            this.campoBusca.value = '';
            this.agendarBusca('');
          }
        },
      },
    });

    this.cab = h('div.lat-arq-cab',
      this.elArea,
      h('div.arvore-barra-acoes', this.btNovoArq, this.btNovaPasta, this.btAtualizar),
    );
    this.corpoLista = h('div.arvore-lista-wrap');
    limpar(this.raiz, this.cab, this.campoBusca, this.corpoLista);
  }

  ligarEventos() {
    const aoDocPointer = (e) => {
      if (this.ctxAberto && !e.target.closest('.arvore-ctx-menu') && !e.target.closest('.arvore-mais-bt')) {
        this.fecharMenu();
      }
    };
    const aoDocKey = (e) => {
      if (e.key === 'Escape' && this.ctxAberto) {
        e.preventDefault();
        this.fecharMenu(true);
      }
    };
    document.addEventListener('pointerdown', aoDocPointer);
    document.addEventListener('keydown', aoDocKey);
    this.desligarOuvintes.push(() => {
      if (typeof document.removeEventListener === 'function') {
        document.removeEventListener('pointerdown', aoDocPointer);
        document.removeEventListener('keydown', aoDocKey);
      }
    });

    this.desligarOuvintes.push(ouvir('area-trocada', () => {
      this.limparParaTroca();
      if (this.estaVisivel()) this.carregarPasta('', true);
    }));
    this.desligarOuvintes.push(ouvir('estado-limpo', () => {
      this.limparParaTroca();
      limpar(this.corpoLista);
    }));
    this.desligarOuvintes.push(ouvir('arquivo-alterado', (d) => {
      if (!d || !logado()) return;
      if (d.area && d.area !== estado.areaAtiva) return;
      this.agendarRevalidacao();
    }));
    this.desligarOuvintes.push(ouvir('tela-visivel', () => {
      if (logado() && this.estaVisivel() && this.estadoRaiz === 'ok') this.agendarRevalidacao();
    }));
  }

  estaVisivel() {
    if (!this.raiz || !this.raiz.isConnected) return false;
    return !(typeof this.raiz.closest === 'function' && this.raiz.closest('[hidden]'));
  }

  destruir() {
    this.limparParaTroca();
    for (const fn of this.desligarOuvintes) fn();
    this.desligarOuvintes = [];
  }

  /** PS-C2 / W-95: limpa todos os caches em memória, timers e busca em voo. */
  limparParaTroca() {
    clearTimeout(this.timerBusca);
    this.timerBusca = null;
    clearTimeout(this.timerRevalidar);
    this.timerRevalidar = null;
    this.revalidacaoPendente = false;
    if (this.ctlBusca) {
      try { this.ctlBusca.abort(); } catch { /* ignora */ }
      this.ctlBusca = null;
    }
    this.fecharMenu();
    this.cachePastas.clear();
    this.expandidas = new Set(['']);
    this.carregandoPastas.clear();
    this.estadoRaiz = 'ocioso';
    this.erroRaiz = null;
    this.selecionado = '';
    this.termoBusca = '';
    this.buscando = false;
    this.resultadosBusca = null;
    this.erroBusca = null;
    if (this.campoBusca) this.campoBusca.value = '';
  }

  focarBusca() {
    if (this.campoBusca && typeof this.campoBusca.focus === 'function') this.campoBusca.focus();
  }

  pastaAlvoSelecionada() {
    if (!this.selecionado) return '';
    for (const dados of this.cachePastas.values()) {
      const it = dados.itens.find((x) => x.caminho === this.selecionado);
      if (it) return it.tipo === 'pasta' ? it.caminho : pastaPai(it.caminho);
    }
    return pastaPai(this.selecionado);
  }

  agendarRevalidacao() {
    if (this.ctxAberto) {
      this.revalidacaoPendente = true;
      return;
    }
    clearTimeout(this.timerRevalidar);
    this.timerRevalidar = setTimeout(() => {
      this.timerRevalidar = null;
      if (this.ctxAberto) {
        this.revalidacaoPendente = true;
        return;
      }
      this.revalidarExpandidas(false);
    }, 250);
  }

  async revalidarExpandidas(mostrarAviso = false) {
    if (!logado()) return;
    clearTimeout(this.timerRevalidar);
    this.timerRevalidar = null;
    this.revalidacaoPendente = false;
    const pastas = [...this.expandidas];
    if (!pastas.length) pastas.push('');
    await Promise.all(pastas.map((p) => this.carregarPasta(p, true, { silencioso: true })));
    if (mostrarAviso && this.estadoRaiz === 'ok') avisar('Árvore atualizada.');
  }

  async carregarPasta(caminho = '', forcar = false, { silencioso = false } = {}) {
    if (!logado()) return;
    if (estado.eu && estado.eu.capacidades && estado.eu.capacidades.arquivos_vps === false) {
      this.estadoRaiz = 'indisponivel';
      this.render();
      if (this.aoIndisponivel) this.aoIndisponivel();
      return;
    }
    if (!forcar && this.cachePastas.has(caminho)) {
      this.render();
      return;
    }
    const area = estado.areaAtiva;
    const ger = estado.geracaoArea;
    this.carregandoPastas.add(caminho);
    if (caminho === '' && !silencioso) {
      this.estadoRaiz = 'carregando';
      this.erroRaiz = null;
      this.render();
    }
    try {
      const { dados } = await api.arquivosArvore(area, caminho, { profundidade: 1, limite: TETO_ITENS_PASTA }, sinalAreaAtual());
      if (!aindaValido(ger, area)) return;
      const brutos = Array.isArray(dados.itens) ? dados.itens : Array.isArray(dados.entradas) ? dados.entradas : [];
      const itens = ordenarItensArvore(brutos);
      const total = Number.isFinite(Number(dados.total)) ? Number(dados.total) : itens.length;
      const truncado = dados.truncado === true || total > TETO_ITENS_PASTA || (itens.length >= TETO_ITENS_PASTA && !!dados.proximo_cursor);
      this.cachePastas.set(caminho, { itens: itens.slice(0, TETO_ITENS_PASTA), truncado, total });
      if (caminho === '') {
        this.estadoRaiz = 'ok';
        this.erroRaiz = null;
      }
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!aindaValido(ger, area)) return;
      if (ehIndisponivel(e)) {
        if (caminho === '') {
          this.estadoRaiz = 'indisponivel';
          if (this.aoIndisponivel) this.aoIndisponivel();
        }
      } else if (caminho === '') {
        this.estadoRaiz = 'erro';
        this.erroRaiz = e;
      } else {
        avisar(mensagemAmigavel(e), true);
      }
    } finally {
      this.carregandoPastas.delete(caminho);
    }
    if (aindaValido(ger, area)) {
      if (silencioso && this.ctxAberto) {
        this.revalidacaoPendente = true;
      } else {
        this.render();
      }
    }
  }

  agendarBusca(valor) {
    const q = String(valor || '').trim();
    this.termoBusca = q;
    clearTimeout(this.timerBusca);
    this.timerBusca = null;
    if (this.ctlBusca) {
      try { this.ctlBusca.abort(); } catch { /* ignora */ }
      this.ctlBusca = null;
    }
    if (q.length < 2) {
      this.buscando = false;
      this.resultadosBusca = null;
      this.erroBusca = null;
      this.render();
      return;
    }
    this.buscando = true;
    this.erroBusca = null;
    this.render();
    this.timerBusca = setTimeout(() => {
      this.timerBusca = null;
      this.executarBusca(q);
    }, DEBOUNCE_BUSCA_MS);
  }

  async executarBusca(q) {
    if (!logado() || q.length < 2) return;
    const area = estado.areaAtiva;
    const ger = estado.geracaoArea;
    const ctl = typeof AbortController === 'function' ? new AbortController() : null;
    this.ctlBusca = ctl;
    try {
      const { dados } = await api.arquivosBuscar(area, q, 200, ctl ? ctl.signal : sinalAreaAtual());
      if (!aindaValido(ger, area) || this.termoBusca !== q) return;
      const itens = ordenarItensArvore(Array.isArray(dados.itens) ? dados.itens : []);
      this.resultadosBusca = { itens, truncado: dados.truncado === true };
      this.erroBusca = null;
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!aindaValido(ger, area) || this.termoBusca !== q) return;
      this.erroBusca = e;
      this.resultadosBusca = null;
    } finally {
      if (this.ctlBusca === ctl) this.ctlBusca = null;
      if (aindaValido(ger, area) && this.termoBusca === q) {
        this.buscando = false;
        this.render();
      }
    }
  }

  async alternarPasta(caminho) {
    if (this.expandidas.has(caminho)) {
      this.expandidas.delete(caminho);
      this.render();
      return;
    }
    this.expandidas.add(caminho);
    if (!this.cachePastas.has(caminho)) {
      this.render();
      await this.carregarPasta(caminho, false);
    } else {
      this.render();
    }
  }

  async abrirItem(item, { dividir = false, abrirVersoes = false } = {}) {
    if (!item) return;
    this.selecionado = item.caminho || '';
    if (item.trancado === true) {
      avisar('Este item é protegido pela política de segurança (PS-A6) e não pode ser aberto.', true);
      return;
    }
    if (item.tipo === 'pasta') {
      await this.alternarPasta(item.caminho);
      return;
    }
    if (item.tipo === 'link') {
      if (typeof item.destino_interno === 'string' && item.destino_interno.trim()) {
        this.aoAbrirArquivo({ caminho: item.destino_interno.trim(), nome: item.destino_interno.trim().split('/').pop() }, { dividir, abrirVersoes });
      } else {
        avisar('Link simbólico sem destino interno na área (PS-A3): não é seguido.', true);
      }
      return;
    }
    this.aoAbrirArquivo(item, { dividir, abrirVersoes });
    this.render();
  }

  fecharMenu(devolverFoco = false) {
    if (!this.ctxAberto) return;
    const orig = this.ctxAberto.origem;
    this.ctxAberto.el.remove();
    this.ctxAberto = null;
    if (devolverFoco && orig && orig.isConnected && typeof orig.focus === 'function') orig.focus();
    if (this.revalidacaoPendente) {
      this.revalidacaoPendente = false;
      this.agendarRevalidacao();
    }
  }

  abrirMenuContexto(item, liEl, origem) {
    this.fecharMenu();
    const trancado = item.trancado === true;
    const ehPasta = item.tipo === 'pasta';
    const ehLink = item.tipo === 'link';
    const soNuvem = item.somente_nuvem === true;
    const nuvem = item.nuvem && typeof item.nuvem === 'object' ? item.nuvem : null;
    const destinoInterno = ehLink && typeof item.destino_interno === 'string' && item.destino_interno.trim() ? item.destino_interno.trim() : '';
    const escrever = podeEscrever();
    const pastaBase = ehPasta ? item.caminho : pastaPai(item.caminho);
    const area = estado.areaAtiva;

    const acoes = [];
    if (!trancado) {
      if (ehLink) {
        if (destinoInterno) {
          acoes.push(['Ir ao destino', 'link', () => this.aoAbrirArquivo({ caminho: destinoInterno, nome: destinoInterno.split('/').pop() })]);
        }
      } else {
        acoes.push([ehPasta ? (this.expandidas.has(item.caminho) ? 'Recolher' : 'Abrir pasta') : 'Abrir', ehPasta ? 'pasta' : 'arquivo', () => this.abrirItem(item)]);
        if (!ehPasta) {
          acoes.push(['Abrir ao lado', 'dividir', () => this.abrirItem(item, { dividir: true })]);
          acoes.push(['Baixar', 'baixar', () => dispararDownload(api.urlArquivoConteudo(area, item.caminho), item.nome)]);
        }
      }
    }
    acoes.push(['Copiar caminho', 'copiar', async () => {
      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          await navigator.clipboard.writeText(item.caminho);
          avisar(`Caminho copiado: ${item.caminho}`);
        }
      } catch {
        avisar('Não foi possível copiar o caminho.', true);
      }
    }]);
    acoes.push(['Citar na conversa ativa', 'conversas', () => this.aoCitar(item.caminho)]);

    if (!trancado && escrever && !soNuvem) {
      acoes.push(['Novo arquivo aqui', 'novoArquivo', () => this.dialogoCriar('arquivo', pastaBase)]);
      acoes.push(['Nova pasta aqui', 'novaPasta', () => this.dialogoCriar('pasta', pastaBase)]);
      acoes.push(['Renomear', 'editar', () => this.dialogoRenomear(item)]);
    }
    if (!trancado && !ehPasta && !ehLink && escrever) {
      if (soNuvem) {
        acoes.push(['Trazer pro disco local', 'baixar', () => executarTrazerDisco({
          area,
          vinculoId: nuvem && nuvem.vinculo_id ? nuvem.vinculo_id : '',
          origem: 'area',
          caminho: item.caminho,
          aoConcluir: () => this.recarregarPasta(pastaBase),
        })]);
      } else {
        acoes.push(['Enviar pra nuvem', 'enviar', () => abrirDialogoEnviarNuvem({
          area,
          origem: 'area',
          caminho: item.caminho,
          nome: item.nome,
          liberarLocal: false,
          aoConcluir: () => this.recarregarPasta(pastaBase),
        })]);
        acoes.push(['Arquivar na nuvem (liberar espaço)', 'enviar', () => abrirDialogoEnviarNuvem({
          area,
          origem: 'area',
          caminho: item.caminho,
          nome: item.nome,
          liberarLocal: true,
          aoConcluir: () => this.recarregarPasta(pastaBase),
        })]);
      }
      if (nuvem && nuvem.vinculo_id) {
        acoes.push(['Desvincular da nuvem', 'lixeira', () => executarDesvincularNuvem({
          area,
          vinculoId: nuvem.vinculo_id,
          caminho: item.caminho,
          nome: item.nome,
          aoConcluir: () => this.recarregarPasta(pastaBase),
        }), true]);
      }
    }
    if (!trancado && !ehPasta && !ehLink && !soNuvem) {
      acoes.push(['Versões', 'historico', () => this.abrirItem(item, { abrirVersoes: true })]);
    }
    if (!trancado && escrever && !soNuvem) {
      acoes.push(['Apagar', 'lixeira', () => this.dialogoApagar(item), true]);
    }

    const menu = h('div.menu.arvore-ctx-menu', {
      role: 'menu',
      'aria-label': `Ações para ${item.nome}`,
      'data-ctx-caminho': item.caminho,
      on: {
        keydown: (e) => {
          const itens = [...menu.querySelectorAll('button')];
          if (!itens.length) return;
          const idx = itens.indexOf(document.activeElement);
          if (e.key === 'ArrowDown') {
            e.preventDefault();
            e.stopPropagation();
            const prox = itens[(idx + 1 + itens.length) % itens.length];
            if (prox && typeof prox.focus === 'function') prox.focus();
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            e.stopPropagation();
            const ant = itens[(idx - 1 + itens.length) % itens.length];
            if (ant && typeof ant.focus === 'function') ant.focus();
          } else if (e.key === 'Home') {
            e.preventDefault();
            e.stopPropagation();
            if (itens[0] && typeof itens[0].focus === 'function') itens[0].focus();
          } else if (e.key === 'End') {
            e.preventDefault();
            e.stopPropagation();
            const ult = itens[itens.length - 1];
            if (ult && typeof ult.focus === 'function') ult.focus();
          } else if (e.key === 'Escape') {
            e.preventDefault();
            e.stopPropagation();
            this.fecharMenu();
            if (origem && typeof origem.focus === 'function') origem.focus();
          }
        },
      },
    }, acoes.map(([rotulo, ic, fn, perigo]) => {
      const b = botao(rotulo, {
        classe: `fantasma pequeno${perigo ? ' perigo' : ''}`,
        icone: ic,
        role: 'menuitem',
        'data-ctx-acao': rotulo.toLowerCase().normalize('NFD').replace(/[\u0300-\u036f]/g, '').replace(/[^a-z0-9]+/g, '-'),
      }, () => {
        this.fecharMenu();
        fn();
      });
      return b;
    }));

    liEl.append(menu);
    this.ctxAberto = { caminho: item.caminho, el: menu, origem };
    const primeiro = menu.querySelector('button');
    if (primeiro) primeiro.focus();
  }

  focarVizinhoArvore(btAtual, delta) {
    const arvore = this.corpoLista ? this.corpoLista.querySelector('.arvore') : null;
    if (!arvore) return;
    const todos = [...arvore.querySelectorAll('.arvore-item')];
    const idx = todos.indexOf(btAtual);
    if (idx < 0) return;
    const prox = todos[Math.max(0, Math.min(todos.length - 1, idx + delta))];
    if (prox && typeof prox.focus === 'function') prox.focus();
  }

  focarExtremoArvore(fim) {
    const arvore = this.corpoLista ? this.corpoLista.querySelector('.arvore') : null;
    if (!arvore) return;
    const todos = [...arvore.querySelectorAll('.arvore-item')];
    const alvo = fim ? todos[todos.length - 1] : todos[0];
    if (alvo && typeof alvo.focus === 'function') alvo.focus();
  }

  focarPaiArvore(liEl) {
    const paiGrupo = liEl && liEl.parentNode ? liEl.parentNode : null;
    const paiLi = paiGrupo && paiGrupo.parentNode ? paiGrupo.parentNode : null;
    if (!paiLi || typeof paiLi.querySelector !== 'function') return;
    if (paiLi.getAttribute && paiLi.getAttribute('role') !== 'treeitem') return;
    const btPai = paiLi.querySelector('.arvore-item');
    if (btPai && typeof btPai.focus === 'function') btPai.focus();
  }

  dialogoCriar(tipo, pastaBase) {
    if (!podeEscrever()) {
      avisar('Esta área está em modo somente leitura.', true);
      return;
    }
    const rotTipo = tipo === 'pasta' ? 'Nova pasta' : 'Novo arquivo';
    const campo = h('input.campo.mono', {
      type: 'text',
      placeholder: tipo === 'pasta' ? 'nome-da-pasta' : 'notas.md',
      'aria-label': `Nome de ${rotTipo.toLowerCase()}`,
      autocomplete: 'off',
    });
    const alerta = h('div.alerta', { role: 'alert', hidden: true });
    const btOk = botao('Criar', { classe: 'primario', tipo: 'button', 'data-confirmar': '' });
    const form = h('form.form-grade',
      pastaBase ? h('p.apoio.mono', `Em: ${pastaBase}/`) : h('p.apoio', 'Na raiz da área ativa.'),
      h('label.rotulo', 'Nome', campo),
      alerta,
    );
    const dlg = abrirDialogo({
      titulo: rotTipo,
      corpo: [form],
      rodape: [botao('Cancelar', {}, () => dlg.close()), btOk],
    });
    let emVoo = false;
    const executar = async (e) => {
      if (e) e.preventDefault();
      if (emVoo) return;
      const nome = campo.value.trim();
      if (!nome || nome.includes('\\') || nome.includes('..') || nome.startsWith('/')) {
        alerta.hidden = false;
        alerta.textContent = 'Informe um nome relativo válido (sem .., \\ ou / no início).';
        return;
      }
      const destino = juntarCaminho(pastaBase, nome);
      let confExec = false;
      if (pareceExecucaoAutomatica(destino)) {
        if (!souAdmin()) {
          alerta.hidden = false;
          alerta.textContent = 'Somente administradores podem criar arquivos de execução automática (PS-A7).';
          return;
        }
        confExec = await confirmar({
          titulo: 'Arquivo de execução automática (PS-A7)',
          texto: `Criar "${destino}" pode disparar hooks ou servidores automaticamente na próxima sessão. Confirmar criação?`,
          rotuloOk: 'Confirmar criação',
          perigo: true,
        });
        if (!confExec) return;
      }
      emVoo = true;
      btOk.disabled = true;
      alerta.hidden = true;
      try {
        await api.arquivosCriar(estado.areaAtiva, {
          caminho: destino,
          tipo,
          ...(tipo === 'arquivo' ? { conteudo: '' } : {}),
          ...(confExec ? { confirmacao_execucao: true } : {}),
        }, sinalAreaAtual());
        dlg.close();
        avisar(`${rotTipo} criado: ${destino}`);
        const dirAlvo = pastaPai(destino);
        if (dirAlvo) this.expandidas.add(dirAlvo);
        await this.carregarPasta(dirAlvo, true);
        if (tipo === 'arquivo') this.aoAbrirArquivo({ caminho: destino, nome: destino.split('/').pop(), tipo: 'arquivo' });
      } catch (err) {
        alerta.hidden = false;
        alerta.textContent = mensagemAmigavel(err);
      } finally {
        emVoo = false;
        btOk.disabled = false;
      }
    };
    form.addEventListener('submit', executar);
    btOk.addEventListener('click', executar);
    campo.focus();
  }

  dialogoRenomear(item) {
    if (!podeEscrever()) {
      avisar('Esta área está em modo somente leitura.', true);
      return;
    }
    const campo = h('input.campo.mono', {
      type: 'text',
      value: item.caminho,
      'aria-label': 'Novo caminho',
      autocomplete: 'off',
    });
    const alerta = h('div.alerta', { role: 'alert', hidden: true });
    const btOk = botao('Renomear', { classe: 'primario', tipo: 'button', 'data-confirmar': '' });
    const form = h('form.form-grade',
      h('label.rotulo', 'Novo caminho na área', campo),
      alerta,
    );
    const dlg = abrirDialogo({
      titulo: `Renomear ${item.nome}`,
      corpo: [form],
      rodape: [botao('Cancelar', {}, () => dlg.close()), btOk],
    });
    let emVoo = false;
    const executar = async (e) => {
      if (e) e.preventDefault();
      if (emVoo) return;
      const destino = campo.value.trim().replace(/^\/+|\/+$/g, '');
      if (!destino || destino === item.caminho || destino.includes('..') || destino.includes('\\')) {
        alerta.hidden = false;
        alerta.textContent = 'Informe um destino relativo diferente e válido.';
        return;
      }
      let confExec = false;
      if (pareceExecucaoAutomatica(item.caminho) || pareceExecucaoAutomatica(destino)) {
        if (!souAdmin()) {
          alerta.hidden = false;
          alerta.textContent = 'Somente administradores podem alterar arquivos de execução automática (PS-A7).';
          return;
        }
        confExec = await confirmar({
          titulo: 'Confirmar alteração de execução automática (PS-A7)',
          texto: `Mover "${item.caminho}" para "${destino}" afeta configuração de execução automática. Continuar?`,
          rotuloOk: 'Confirmar',
          perigo: true,
        });
        if (!confExec) return;
      }
      emVoo = true;
      btOk.disabled = true;
      alerta.hidden = true;
      try {
        await api.arquivosRenomear(estado.areaAtiva, {
          origem: item.caminho,
          destino,
          ...(confExec ? { confirmacao_execucao: true } : {}),
        }, sinalAreaAtual());
        dlg.close();
        avisar(`Renomeado para ${destino}`);
        await this.revalidarExpandidas(false);
      } catch (err) {
        alerta.hidden = false;
        alerta.textContent = mensagemAmigavel(err);
      } finally {
        emVoo = false;
        btOk.disabled = false;
      }
    };
    form.addEventListener('submit', executar);
    btOk.addEventListener('click', executar);
    campo.focus();
  }

  async dialogoApagar(item) {
    if (!podeEscrever()) {
      avisar('Esta área está em modo somente leitura.', true);
      return;
    }
    const ehPasta = item.tipo === 'pasta';
    const execAuto = item.execucao_automatica === true || pareceExecucaoAutomatica(item.caminho);
    const ok = await confirmar({
      titulo: `Apagar ${ehPasta ? 'pasta' : 'arquivo'}`,
      texto: `Tem certeza que deseja apagar "${item.caminho}"?${ehPasta ? ' Se contiver itens, a exclusão será recursiva.' : ''}${execAuto ? ' Este item envolve execução automática (PS-A7).' : ''}`,
      rotuloOk: 'Apagar',
      perigo: true,
    });
    if (!ok) return;
    try {
      await api.arquivosApagar(estado.areaAtiva, item.caminho, {
        recursivo: ehPasta,
        confirmacao: true,
        confirmacao_execucao: execAuto,
      }, sinalAreaAtual());
      avisar(`Apagado: ${item.caminho}`);
      this.expandidas.delete(item.caminho);
      this.cachePastas.delete(item.caminho);
      await this.carregarPasta(pastaPai(item.caminho), true);
    } catch (err) {
      avisar(err instanceof ErroApi ? mensagemAmigavel(err) : 'Não foi possível apagar o item.', true);
    }
  }

  montarLinhaItem(item, nivel, { mostrarCaminho = false } = {}) {
    const ehPasta = item.tipo === 'pasta';
    const ehLink = item.tipo === 'link';
    const trancado = item.trancado === true;
    const aberta = ehPasta && this.expandidas.has(item.caminho);
    const ativa = this.selecionado === item.caminho;
    const destinoInterno = ehLink && typeof item.destino_interno === 'string' && item.destino_interno.trim() ? item.destino_interno.trim() : '';

    const nomeEl = h('span.arvore-nome');
    const nOcultos = revelarEm(nomeEl, mostrarCaminho ? txt(item.caminho) : txt(item.nome));
    const temAnomalia = item.anomalia_unicode === true || nOcultos > 0;

    const sinais = [];
    const soNuvem = item.somente_nuvem === true;
    const pastaVirtual = item.pasta_virtual === true;
    if (trancado) sinais.push(h('span.selo.arvore-selo', { title: 'Protegido pela política de segurança (PS-A6)' }, 'Trancado'));
    if (ehLink) {
      sinais.push(h('span.selo.arvore-selo', { title: destinoInterno ? `Destino: ${destinoInterno}` : 'Link simbólico (não seguido)' }, 'link'));
    }
    if (pastaVirtual) {
      sinais.push(h('span.selo.nuvem-selo.nuvem-selo-virtual.arvore-selo', { title: 'Pasta virtual mantida pelos vínculos na nuvem' }, 'nuvem'));
    } else if (item.nuvem) {
      const sNuvem = seloNuvem(item.nuvem);
      if (sNuvem) {
        sNuvem.classList.add('arvore-selo');
        sinais.push(sNuvem);
      }
    }
    if (temAnomalia) {
      sinais.push(h('span.selo.erro.arvore-selo', { title: 'Caractere oculto ou bidi revelado (M-73)' }, 'M-73'));
    }

    const li = h('li.arvore-no', {
      role: 'treeitem',
      'data-nivel': nivelArvore(nivel),
      'data-caminho': item.caminho,
      'data-tipo': item.tipo || 'arquivo',
      'aria-expanded': ehPasta ? (aberta ? 'true' : 'false') : undefined,
      'aria-selected': ativa ? 'true' : 'false',
    });

    const btPrincipal = h('button.arvore-item', {
      type: 'button',
      classe: `${ativa ? 'ativa' : ''} ${trancado ? 'arvore-trancado' : ''} ${soNuvem ? 'arvore-somente-nuvem' : ''} ${pastaVirtual ? 'arvore-pasta-virtual' : ''}`.trim(),
      draggable: !trancado && !ehPasta ? 'true' : 'false',
      title: trancado
        ? `${item.caminho} (trancado — PS-A6)`
        : ehLink && destinoInterno
          ? `${item.caminho} → ${destinoInterno}`
          : item.caminho,
      on: {
        click: (e) => this.abrirItem(item, { dividir: e.altKey }),
        contextmenu: (e) => {
          e.preventDefault();
          this.abrirMenuContexto(item, li, btPrincipal);
        },
        keydown: (e) => {
          if ((e.shiftKey && e.key === 'F10') || e.key === 'ContextMenu') {
            e.preventDefault();
            this.abrirMenuContexto(item, li, btPrincipal);
          } else if (e.key === 'ArrowDown') {
            e.preventDefault();
            this.focarVizinhoArvore(btPrincipal, 1);
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            this.focarVizinhoArvore(btPrincipal, -1);
          } else if (e.key === 'Home') {
            e.preventDefault();
            this.focarExtremoArvore(false);
          } else if (e.key === 'End') {
            e.preventDefault();
            this.focarExtremoArvore(true);
          } else if (e.key === 'ArrowRight' && ehPasta && !aberta) {
            e.preventDefault();
            this.alternarPasta(item.caminho);
          } else if (e.key === 'ArrowRight' && ehPasta && aberta) {
            e.preventDefault();
            this.focarVizinhoArvore(btPrincipal, 1);
          } else if (e.key === 'ArrowLeft' && ehPasta && aberta) {
            e.preventDefault();
            this.alternarPasta(item.caminho);
          } else if (e.key === 'ArrowLeft') {
            e.preventDefault();
            this.focarPaiArvore(li);
          }
        },
        dragstart: (e) => {
          if (trancado || ehPasta || !e.dataTransfer) return;
          const payload = JSON.stringify({ area: estado.areaAtiva, caminho: item.caminho, nome: item.nome });
          e.dataTransfer.setData(MIME_DRAG_ARQUIVO, payload);
          e.dataTransfer.setData('text/plain', `arq:${item.caminho}`);
          e.dataTransfer.effectAllowed = 'copy';
        },
      },
    },
      ehPasta ? h('span.arvore-seta', { classe: aberta ? 'aberta' : '', 'aria-hidden': 'true' }, icone('chevron')) : null,
      icone(iconeDoItem(item, aberta)),
      nomeEl,
      ...sinais,
    );

    const btDestino = !trancado && ehLink && destinoInterno
      ? botao('Ir ao destino', {
        classe: 'fantasma pequeno arvore-destino-bt',
        'data-acao': 'ir-destino',
      }, (e) => {
        e.stopPropagation();
        this.abrirItem(item);
      })
      : null;

    const btMais = botao('', {
      classe: 'fantasma pequeno icone arvore-mais-bt',
      icone: 'mais',
      rotuloAria: `Mais ações para ${item.nome}`,
      title: 'Mais ações (Shift+F10)',
    }, (e) => {
      e.stopPropagation();
      this.abrirMenuContexto(item, li, btMais);
    });

    li.append(h('div.arvore-linha', btPrincipal, btDestino, btMais));

    if (ehPasta && aberta) {
      const sub = this.cachePastas.get(item.caminho);
      const ulFilhos = h('ul.arvore-grupo', { role: 'group' });
      if (this.carregandoPastas.has(item.caminho) && !sub) {
        ulFilhos.append(h('li.apoio.arvore-estado-sub', { 'data-nivel': nivelArvore(nivel + 1) }, 'Carregando…'));
      } else if (sub) {
        if (sub.truncado) {
          ulFilhos.append(h('li.faixa.vez.arvore-teto', `Mostrando ${TETO_ITENS_PASTA.toLocaleString('pt-BR')} itens — use a busca.`));
        }
        if (!sub.itens.length) {
          ulFilhos.append(h('li.apoio.arvore-estado-sub', { 'data-nivel': nivelArvore(nivel + 1) }, 'Pasta vazia.'));
        } else {
          for (const filho of sub.itens) ulFilhos.append(this.montarLinhaItem(filho, nivel + 1));
        }
      }
      li.append(ulFilhos);
    }

    return li;
  }

  render() {
    if (!this.raiz || !logado()) return;
    const area = areaAtual();
    const escrever = podeEscrever();
    if (this.elArea) {
      this.elArea.replaceChildren();
      revelarEm(this.elArea, `/areas/${area.id}`);
    }
    if (this.btNovoArq) this.btNovoArq.hidden = !escrever;
    if (this.btNovaPasta) this.btNovaPasta.hidden = !escrever;

    // Modo busca ativa (>= 2 caracteres)
    if (this.termoBusca.length >= 2) {
      if (this.buscando) {
        limpar(this.corpoLista, h('p.apoio.lat-vazio', `Buscando "${this.termoBusca}"…`));
        return;
      }
      if (this.erroBusca) {
        limpar(this.corpoLista, h('div.nota',
          h('p', mensagemAmigavel(this.erroBusca)),
          botao('Tentar novamente', { classe: 'pequeno' }, () => this.executarBusca(this.termoBusca)),
        ));
        return;
      }
      const res = this.resultadosBusca;
      if (!res || !res.itens.length) {
        limpar(this.corpoLista, h('p.apoio.lat-vazio', `Nenhum arquivo encontrado para "${this.termoBusca}".`));
        return;
      }
      const ul = h('ul.arvore', { role: 'tree', 'aria-label': `Resultados da busca por ${this.termoBusca}` });
      for (const it of res.itens) ul.append(this.montarLinhaItem(it, 0, { mostrarCaminho: true }));
      limpar(this.corpoLista,
        res.truncado ? h('div.faixa.vez.arvore-teto', 'Resultados resumidos — refine o termo de busca.') : null,
        ul,
      );
      return;
    }

    if (this.estadoRaiz === 'carregando') {
      limpar(this.corpoLista, h('p.apoio.lat-vazio', `Lendo arquivos de ${area.nome}…`));
      return;
    }
    if (this.estadoRaiz === 'indisponivel') {
      const msgDesl = 'Os arquivos da área estão desligados neste servidor. Quem administra liga na configuração do serviço.';
      const btIa = botaoPedirIa(
        () => pedidoLigarRecurso({ titulo: 'Arquivos da área', detalhe: msgDesl, secaoConfig: 'servico.toml, domínio do núcleo' }),
        { classe: 'primario pequeno', origem: 'arquivos-desligado', rotuloAria: 'Pedir pra IA ligar os arquivos da área' },
      );
      limpar(this.corpoLista,
        h('div.cartao.lat-molde',
          h('h3', 'Arquivos'),
          h('p.apoio', msgDesl),
          btIa ? h('div.acoes', btIa) : null,
        ),
      );
      return;
    }
    if (this.estadoRaiz === 'erro') {
      const msgErro = mensagemAmigavel(this.erroRaiz);
      limpar(this.corpoLista,
        h('div.nota',
          h('p', msgErro),
          h('div.acoes',
            botao('Tentar novamente', { classe: 'pequeno' }, () => this.carregarPasta('', true)),
            botaoPedirIa(
              () => pedidoCorrigirErro({
                onde: 'Arquivos da área',
                mensagem: msgErro,
                codigo: this.erroRaiz && this.erroRaiz.codigo,
                status: this.erroRaiz && this.erroRaiz.status,
              }),
              { classe: 'pequeno', origem: 'arquivos-erro', rotuloAria: 'Pedir pra IA investigar erro nos arquivos' },
            ),
          ),
        ),
      );
      return;
    }

    const raizDados = this.cachePastas.get('');
    if (!raizDados) {
      limpar(this.corpoLista, h('p.apoio.lat-vazio', 'Clique em Atualizar para listar os arquivos.'));
      return;
    }
    if (!raizDados.itens.length) {
      limpar(this.corpoLista, h('p.apoio.lat-vazio', 'Nenhum arquivo nesta área ainda.'));
      return;
    }

    const ul = h('ul.arvore', { role: 'tree', 'aria-label': `Arquivos de ${area.nome}` });
    for (const it of raizDados.itens) ul.append(this.montarLinhaItem(it, 0));
    limpar(this.corpoLista,
      raizDados.truncado ? h('div.faixa.vez.arvore-teto', `Mostrando ${TETO_ITENS_PASTA.toLocaleString('pt-BR')} itens — use a busca.`) : null,
      ul,
    );
  }

  async expandirPasta(caminho) {
    const segs = String(caminho || '').split('/').filter(Boolean);
    let acum = '';
    for (const s of segs) {
      acum = acum ? `${acum}/${s}` : s;
      this.expandidas.add(acum);
      await this.carregarPasta(acum, false);
    }
    this.render();
  }
}

export function montarVistaArquivos(raiz, opcoes = {}) {
  const host = h('div.vista-arvore-host');
  limpar(raiz, h('div.vista-cab', h('h1', 'Arquivos da VPS')), host);
  const inst = new ArvoreVps(host, opcoes);
  inst.carregarPasta('', false);
  return inst;
}
