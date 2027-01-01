// Visualizadores diretos de Arquivos da VPS (Onda 2: 8 tipos + cabeçalho + editor 409 + Versões).
// 100% CSP C-8 / Trusted Types: zero element.style, zero HTML cru no DOM, zero srcdoc, zero blob em mídia.
// Limpeza completa em troca de área e sair/401 (PS-C2 / W-95).

import { h, botao, limpar, icone } from '../dom.js';
import {
  estado, ouvir, emitir, podeEscrever, souAdmin, logado, aindaValido, sinalAreaAtual,
} from '../estado.js';
import { api, chamar, enc, ErroApi, mensagemAmigavel } from '../api.js';
import { revelarEm, contarOcultos } from '../revelar.js';
import { abrirDialogo, confirmar, avisar } from '../dialogos.js';
import { blocoMudanca } from './ferramenta.js';
import { txt, bytes, dataHora } from '../util.js';
import { renderizarMarkdown, urlComVersao } from './markdown-doc.js';
import { resolverIdSessao } from './sessao-id.js';
import { extensaoDe, pastaPai, garantirCssArquivos } from './arvore-vps.js';
import {
  botaoPedirIa, pedidoInvestigarM73, pedirPraIa, pedirNaSessao, pedidoCorrigirCommit,
} from './pedir-ia.js';
import {
  garantirCssCodigo, detectarLinguagem, tokenizarLinhas, emitirTokens, montarDiffUnificado, realcarBlocosNaConversa, MAX_CHARS_LINHA,
  LIMIAR_VIRTUAL_LINHAS, JANELA_VIRTUAL_LINHAS, calcularJanelaVirtual,
} from './realce-codigo.js';

function comportamentoRolagem() {
  return (typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches) ? 'auto' : 'smooth';
}
import { seloNuvem, faixaSomenteNuvem, executarTrazerDisco } from './nuvem-arquivos.js';
garantirCssArquivos();

export const ZOOMS_VALIDOS = Object.freeze(['ajustar', '50', '75', '100', '125', '150', '200', '250']);
export const FUNDOS_IMG = Object.freeze(['xadrez', 'claro', 'escuro']);
export const VELOCIDADES_MIDIA = Object.freeze([0.75, 1, 1.25, 1.5, 1.75, 2]);
export const LINHAS_CSV_PAGINA = 200;

const EXTS_VIDEO = new Set(['mp4', 'webm', 'mov', 'm4v', 'ogv', 'mkv']);
const EXTS_IMG = new Set(['png', 'jpg', 'jpeg', 'webp', 'gif', 'avif', 'bmp', 'ico']);
const EXTS_AUDIO = new Set(['mp3', 'wav', 'ogg', 'm4a', 'opus', 'flac', 'aac', 'weba']);
const EXTS_MD = new Set(['md', 'mdx']);
const EXTS_HTML = new Set(['html', 'htm']);
const EXTS_CSV = new Set(['csv', 'tsv']);
const EXTS_TEXTO = new Set([
  'rs', 'js', 'mjs', 'cjs', 'ts', 'mts', 'cts', 'tsx', 'jsx', 'py', 'go', 'css', 'scss', 'sass', 'less',
  'json', 'jsonc', 'json5', 'jsonl', 'webmanifest', 'toml', 'yml', 'yaml', 'sh', 'bash', 'zsh', 'fish',
  'ps1', 'bat', 'cmd', 'sql', 'txt', 'log', 'xml', 'xhtml', 'xsl', 'rss', 'plist', 'vue', 'svelte', 'astro',
  'ini', 'cfg', 'conf', 'c', 'h', 'cpp', 'cc', 'cxx', 'hpp', 'hh', 'java', 'rb', 'php', 'kt', 'swift',
  'cs', 'dart', 'scala', 'zig', 'lua', 'ex', 'exs', 'pl', 'r', 'm', 'mm', 'graphql', 'gql', 'prisma',
  'proto', 'tf', 'hcl', 'nix', 'diff', 'patch', 'http', 'lock', 'cmake', 'gradle', 'groovy', 'mk',
  'gitignore', 'dockerignore', 'gitattributes', 'editorconfig', 'npmrc', 'nvmrc', 'prettierrc', 'eslintrc',
  'env', 'example', 'sample', 'template', 'dist',
]);
const NOMES_TEXTO = new Set([
  'makefile', 'gnumakefile', 'dockerfile', 'containerfile', 'justfile', 'caddyfile', 'procfile',
  'gemfile', 'rakefile', 'brewfile', 'vagrantfile', 'jenkinsfile', 'codeowners',
  'license', 'readme', 'changelog', 'cargo.lock', '.gitignore', '.dockerignore', '.gitattributes',
  '.editorconfig', '.npmrc', '.eslintrc', '.prettierrc',
]);

const ROTULOS_AGENTE = {
  claude: 'Claude',
  antigravity: 'Antigravity',
  codex: 'Codex',
  grok: 'Grok',
  gemini: 'Gemini',
  deepseek: 'DeepSeek',
  opencode: 'OpenCode',
  falso: 'Agente teste',
};

const ROTULOS_ORIGEM = {
  turno: 'Turno da IA',
  tela: 'Editado na tela',
  restauracao: 'Restauração',
  entrega: 'Entrega',
  manual: 'Manual',
};

function inferirAgenteDeTexto(texto) {
  const s = String(texto || '').toLowerCase();
  if (!s) return '';
  if (/\bclaude\b|anthropic/.test(s)) return 'claude';
  if (/\bantigravity\b/.test(s)) return 'antigravity';
  if (/\bcodex\b|\bopenai\b|\bgpt-/.test(s)) return 'codex';
  if (/\bgrok\b|\bxai\b/.test(s)) return 'grok';
  if (/\bgemini\b/.test(s)) return 'gemini';
  if (/\bdeepseek\b/.test(s)) return 'deepseek';
  if (/\bopencode\b/.test(s)) return 'opencode';
  return '';
}

function extrairTrailersCommit(texto) {
  const out = {};
  const linhas = String(texto || '').replace(/\r\n?/g, '\n').split('\n');
  for (const l of linhas) {
    const m = /^\s*([A-Za-z][A-Za-z0-9-]{1,40})\s*:\s*(.+?)\s*$/.exec(l);
    if (!m) continue;
    const k = m[1].toLowerCase();
    const v = m[2].trim();
    if (!v) continue;
    if (k === 'nucleo-origem') out.origem = v.toLowerCase();
    else if (k === 'nucleo-sessao') out.sessao_id = v;
    else if (k === 'nucleo-agente') out.agente = v.toLowerCase();
    else if (k === 'nucleo-modelo') out.modelo = v;
    else if (k === 'nucleo-funcionario') out.funcionario = v.replace(/^@/, '');
    else if (k === 'nucleo-conversa') out.conversa_id = v;
    else if (k === 'co-authored-by' && !out.agente) {
      const ag = inferirAgenteDeTexto(v);
      if (ag) out.agente = ag;
      const mm = /(claude-[a-z0-9.-]+|gpt-[a-z0-9.-]+|gemini-[a-z0-9.-]+|grok-[a-z0-9.-]+|o[134]-[a-z0-9.-]+)/i.exec(v);
      if (mm && !out.modelo) out.modelo = mm[1];
    }
  }
  return out;
}

/**
 * Normaliza a proveniência (IA, modelo, funcionário, chat/sessão, entrega e contexto usado)
 * combinando o objeto estruturado do servidor com trailers git (`Nucleo-*` / `Co-Authored-By`)
 * sem nunca inventar dados ausentes.
 */
export function normalizarProveniencia(item, extra = null) {
  const pBase = item && typeof item.proveniencia === 'object' && item.proveniencia ? item.proveniencia : {};
  const pExtra = extra && typeof extra === 'object' ? extra : {};
  const textoBruto = [item && item.mensagem, item && item.corpo, pBase.corpo, pExtra.corpo].filter(Boolean).join('\n');
  const tr = extrairTrailersCommit(textoBruto);

  const pegarCampo = (k) => {
    const a = pExtra[k];
    if (a !== undefined && a !== null && String(a).trim() !== '') return String(a).trim();
    const b = pBase[k];
    if (b !== undefined && b !== null && String(b).trim() !== '') return String(b).trim();
    const c = tr[k];
    if (c !== undefined && c !== null && String(c).trim() !== '') return String(c).trim();
    return '';
  };

  let entregaId = pegarCampo('entrega_id');
  let itemId = pegarCampo('item_id');
  const assunto = txt(item && item.mensagem);
  if (!entregaId) {
    const me = /\bentrega\s*#(\d{1,9})\b/i.exec(assunto);
    if (me) entregaId = me[1];
  }
  if (!itemId) {
    const mi = /\(#(\d{1,9})\)/.exec(assunto);
    if (mi && mi[1] !== entregaId) itemId = mi[1];
  }

  const origem = pegarCampo('origem').toLowerCase();
  const agente = pegarCampo('agente').toLowerCase();
  const modelo = pegarCampo('modelo');
  const funcionario = pegarCampo('funcionario').replace(/^@/, '');
  const funcionarioNome = pegarCampo('funcionario_nome');
  const sessaoId = pegarCampo('sessao_id');
  const conversaId = pegarCampo('conversa_id');
  const conversaTitulo = pegarCampo('conversa_titulo');
  const conversaEstado = pegarCampo('conversa_estado').toLowerCase();
  const branch = pegarCampo('branch');
  const resumo = pegarCampo('resumo');
  const contexto = pegarCampo('contexto');
  const fonte = pegarCampo('fonte');
  const precisao = pegarCampo('precisao').toLowerCase();

  const rotuloAgente = ROTULOS_AGENTE[agente] || (agente ? agente : '');
  const rotuloOrigem = ROTULOS_ORIGEM[origem] || (origem ? origem : '');
  const chatId = resolverIdSessao(sessaoId || conversaId);
  const chatRotulo = conversaId
    ? (/^\d+$/.test(conversaId) ? `conversa #${conversaId}` : conversaId)
    : sessaoId;
  const chatEncerrado = conversaEstado === 'encerrada' || conversaEstado === 'fechada';
  const conhecida = Boolean(
    rotuloAgente || modelo || funcionario || chatId || entregaId || contexto || resumo
    || (origem && origem !== 'manual'),
  );

  return {
    conhecida,
    origem,
    rotuloOrigem,
    agente,
    rotuloAgente,
    modelo,
    funcionario,
    funcionarioNome,
    sessaoId,
    conversaId,
    conversaTitulo,
    conversaEstado,
    chatId,
    chatRotulo,
    chatEncerrado,
    entregaId,
    itemId,
    branch,
    resumo,
    contexto,
    fonte,
    precisao,
  };
}

function extrairTrechoDiffDeMudanca(mudanca) {
  if (!mudanca || !Array.isArray(mudanca.trechos)) return '';
  const linhas = [];
  for (const t of mudanca.trechos) {
    linhas.push(`@@ -${t.antigo_inicio || 1},${t.antigo_linhas || 0} +${t.novo_inicio || 1},${t.novo_linhas || 0} @@`);
    for (const l of Array.isArray(t.linhas) ? t.linhas : []) {
      const pref = l.op === 'posta' ? '+' : l.op === 'tirada' ? '-' : ' ';
      linhas.push(`${pref}${l.texto || ''}`);
      if (linhas.length >= 20) return linhas.join('\n');
    }
  }
  return linhas.join('\n');
}

export function validarZoom(z) {
  const s = String(z || '').trim();
  return ZOOMS_VALIDOS.includes(s) ? s : 'ajustar';
}

export function validarFundoImg(f) {
  const s = String(f || '').trim();
  return FUNDOS_IMG.includes(s) ? s : 'xadrez';
}

export function escalaPdfParaZoom(z) {
  const v = validarZoom(z);
  if (v === '50' || v === '75' || v === '100') return '1';
  if (v === '200' || v === '250') return '2';
  return '1.5';
}

/** Classifica o arquivo em um dos 8 visualizadores (PS-A8). */
export function classificarArquivo(caminho, mimeHint = '') {
  const nome = (String(caminho || '').split('/').pop() || '').toLowerCase();
  const ext = extensaoDe(caminho);
  if (EXTS_VIDEO.has(ext)) return 'video';
  if (ext === 'svg') return 'svg';
  if (EXTS_IMG.has(ext)) return 'imagem';
  if (EXTS_AUDIO.has(ext)) return 'audio';
  if (EXTS_MD.has(ext)) return 'markdown';
  if (EXTS_HTML.has(ext)) return 'html';
  if (ext === 'pdf') return 'pdf';
  if (EXTS_CSV.has(ext)) return 'csv';
  if (EXTS_TEXTO.has(ext) || NOMES_TEXTO.has(nome) || /^text\//.test(String(mimeHint || ''))) return 'texto';
  return 'binario';
}

/** PS-C4 / D2: cria <iframe> de prévia HTML gravando sandbox="" e referrerpolicy ANTES do src. */
export function criarIframePreviaHtml(area, caminho, titulo = '') {
  const ifr = document.createElement('iframe');
  ifr.className = 'vis-html-frame';
  ifr.setAttribute('sandbox', '');
  ifr.setAttribute('referrerpolicy', 'no-referrer');
  ifr.setAttribute('title', `Prévia isolada de ${txt(titulo || caminho)}`);
  // Sem atributo allow, sem srcdoc; origem opaca null garantida pelo sandbox="" + CSP_PREVIA
  ifr.src = api.urlArquivoPrevia(area, caminho);
  return ifr;
}

/** Analisa CSV/TSV com suporte a aspas RFC 4180 (saída pura em strings, imune a fórmulas). */
export function analisarCsv(texto, separador = ',') {
  const s = String(texto ?? '').replace(/\r\n?/g, '\n');
  const linhas = [];
  let atual = [];
  let campo = '';
  let emAspas = false;
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (emAspas) {
      if (c === '"' && s[i + 1] === '"') {
        campo += '"';
        i++;
      } else if (c === '"') {
        emAspas = false;
      } else {
        campo += c;
      }
      continue;
    }
    if (c === '"') {
      emAspas = true;
    } else if (c === separador) {
      atual.push(campo);
      campo = '';
    } else if (c === '\n') {
      atual.push(campo);
      linhas.push(atual);
      atual = [];
      campo = '';
    } else {
      campo += c;
    }
  }
  if (campo.length > 0 || atual.length > 0) {
    atual.push(campo);
    linhas.push(atual);
  }
  // Remove última linha totalmente vazia vinda de newline final
  if (linhas.length > 1 && linhas[linhas.length - 1].length === 1 && linhas[linhas.length - 1][0] === '') {
    linhas.pop();
  }
  return linhas;
}

/** Diff simples por linhas para o diálogo de conflito 409 ou diff textual de versões. */
export function calcularDiffLinhas(antigo, novo) {
  const a = String(antigo ?? '').replace(/\r\n?/g, '\n').split('\n');
  const b = String(novo ?? '').replace(/\r\n?/g, '\n').split('\n');
  const out = [];
  const max = Math.max(a.length, b.length);
  for (let i = 0; i < max; i++) {
    const la = i < a.length ? a[i] : undefined;
    const lb = i < b.length ? b[i] : undefined;
    if (la === lb) {
      out.push({ op: 'contexto', antiga: i + 1, nova: i + 1, texto: la });
    } else {
      if (la !== undefined) out.push({ op: 'tirada', antiga: i + 1, nova: null, texto: la });
      if (lb !== undefined) out.push({ op: 'posta', antiga: null, nova: i + 1, texto: lb });
    }
  }
  return out;
}

function formatarDuracao(seg) {
  if (!Number.isFinite(seg) || seg < 0) return '—';
  const tot = Math.floor(seg);
  const hh = Math.floor(tot / 3600);
  const mm = Math.floor((tot % 3600) / 60);
  const ss = String(tot % 60).padStart(2, '0');
  return hh > 0 ? `${hh}:${String(mm).padStart(2, '0')}:${ss}` : `${mm}:${ss}`;
}

function parseFaixaLinha(linha) {
  if (!linha) return null;
  if (typeof linha === 'number' && Number.isInteger(linha) && linha > 0) return { inicio: linha, fim: linha };
  if (typeof linha === 'object' && Number.isInteger(linha.inicio) && linha.inicio > 0) {
    const fim = Number.isInteger(linha.fim) && linha.fim >= linha.inicio ? linha.fim : linha.inicio;
    return { inicio: linha.inicio, fim };
  }
  const m = /^#?L?(\d{1,7})(?:-L?(\d{1,7}))?$/i.exec(String(linha));
  if (!m) return null;
  const ini = Number(m[1]);
  const fim = m[2] ? Math.max(ini, Number(m[2])) : ini;
  return ini > 0 ? { inicio: ini, fim } : null;
}

function limparMidiaEFrames(raiz) {
  if (!raiz) return;
  for (const m of raiz.querySelectorAll('video, audio')) {
    try { m.pause(); } catch { /* ignora */ }
    m.removeAttribute('src');
    try { m.load(); } catch { /* ignora */ }
  }
  for (const ifr of raiz.querySelectorAll('iframe')) {
    ifr.removeAttribute('src');
    ifr.remove();
  }
}

function sugerirNomeCopia(caminho) {
  const dir = pastaPai(caminho);
  const base = String(caminho || '').split('/').pop() || 'arquivo';
  const idx = base.lastIndexOf('.');
  const novo = idx > 0 ? `${base.slice(0, idx)}.copia${base.slice(idx)}` : `${base}.copia`;
  return dir ? `${dir}/${novo}` : novo;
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

export class VisualizadorArquivo {
  constructor(raiz, opcoes = {}) {
    this.raiz = raiz;
    this.area = opcoes.area || estado.areaAtiva;
    this.caminho = String(opcoes.caminho || '');
    this.no = typeof opcoes.no === 'string' && opcoes.no.trim() ? opcoes.no.trim() : '';
    this.nome = this.caminho.split('/').pop() || this.caminho;
    this.metaInicial = opcoes.meta || {};
    this.nuvem = this.metaInicial && this.metaInicial.nuvem && typeof this.metaInicial.nuvem === 'object' ? this.metaInicial.nuvem : null;
    this.somenteNuvem = this.metaInicial.somente_nuvem === true || (this.nuvem && this.nuvem.estado === 'somente_nuvem');
    this.trazendoNuvem = false;
    this.faixaLinha = parseFaixaLinha(opcoes.linha);
    this.aoMudarSuja = opcoes.aoMudarSuja || (() => {});
    this.aoAbrirArquivo = opcoes.aoAbrirArquivo || (() => {});
    this.aoAbrirPasta = opcoes.aoAbrirPasta || (() => {});
    this.aoCitar = opcoes.aoCitar || (() => {});
    this.aoFecharAba = opcoes.aoFecharAba || (() => {});
    this.aoRenomear = opcoes.aoRenomear || (() => {});

    this.tipo = classificarArquivo(this.caminho, this.metaInicial.mime);
    this.modo = this.modoInicialValido(opcoes.modo) || this.modoPadraoPara(this.tipo); // 'previa' | 'tabela' | 'codigo' | 'editar'
    this.zoom = 'ajustar';
    this.fundoImg = 'xadrez';
    this.velocidade = 1;
    this.paginaCsv = 1;
    this.paginaPdf = 1;
    this.tocAberto = true;
    this.quebraCodigo = false;
    this.buscaCodigo = '';
    this.buscaIdx = 0;
    this.buscaTotal = 0;

    this.carregando = false;
    this.erro = null;
    this.metaTexto = null;
    this.conteudoDisco = '';
    this.rascunho = '';
    this.suja = false;
    this.salvando = false;
    this.conflito409 = null; // { etagAtual, conteudoRemoto, mostrarDiff }

    this.metaPdf = null;
    this.ioPdf = null;

    this.versoesAberto = !!opcoes.abrirVersoes;
    this.versoesEstado = 'ocioso'; // 'ocioso' | 'carregando' | 'ok' | 'indisponivel' | 'erro'
    this.versoesErroMsg = '';
    this.versoesLista = [];
    this.versaoSel = null;
    this.versaoDiff = null;
    this.versaoDiffExpandido = false;
    this.versaoDiffSeq = 0;
    this.ctlDiff = null;

    this.menuAberto = false;
    this.janelaIni = 0;
    this.mostrarTodasLinhas = false;
    this._chaveCorpo = null;
    this._chaveVersoes = null;
    this._ocultosConteudo = 0;
    this._ocultosVersoes = 0;
    this._cascaMontada = false;
    this._codCtx = null;
    this._imgCtx = null;
    this._mdCtx = null;
    this._menuWrap = null;
    this._btMenu = null;
    this.geracaoLocal = 1;
    this.revisaoMidia = 0;
    this.ctlLocal = null;
    this.destruido = false;
    this.desligar = [];

    this.ligarOuvintes();
    this.carregar();
  }

  modoInicialValido(modo) {
    const m = String(modo || '').trim();
    if (!m) return null;
    if (['markdown', 'html', 'svg', 'texto'].includes(this.tipo) && (m === 'previa' || m === 'codigo')) return m;
    if (this.tipo === 'csv' && (m === 'tabela' || m === 'codigo')) return m;
    return null;
  }

  modoPadraoPara(tipo) {
    if (tipo === 'markdown' || tipo === 'html' || tipo === 'svg' || tipo === 'imagem' || tipo === 'video' || tipo === 'audio' || tipo === 'pdf' || tipo === 'binario') return 'previa';
    if (tipo === 'csv') return 'tabela';
    return 'codigo';
  }

  ligarOuvintes() {
    const aoTecla = (e) => {
      if (this.destruido || !this.raiz || !this.raiz.isConnected) return;
      if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.key === 's' || e.key === 'S')) {
        if (this.modo === 'editar' && this.raiz.contains(document.activeElement)) {
          e.preventDefault();
          this.salvar();
        }
      }
      if ((e.ctrlKey || e.metaKey) && !e.altKey && (e.key === 'f' || e.key === 'F')) {
        if (this.modo === 'codigo' && this.raiz.contains(document.activeElement)) {
          const inp = this.raiz.querySelector('.cod-busca-inp');
          if (inp) {
            e.preventDefault();
            inp.focus();
            if (typeof inp.select === 'function') inp.select();
          }
        }
      }
      if (e.key === 'Escape' && this.menuAberto) {
        this.fecharMenu(true);
      }
    };
    const aoPointer = (e) => {
      if (this.menuAberto && !e.target.closest('.arq-menu-wrap')) {
        this.fecharMenu(false);
      }
    };
    document.addEventListener('keydown', aoTecla);
    document.addEventListener('pointerdown', aoPointer);
    this.desligar.push(() => {
      if (typeof document.removeEventListener === 'function') {
        document.removeEventListener('keydown', aoTecla);
        document.removeEventListener('pointerdown', aoPointer);
      }
    });
    this.desligar.push(ouvir('estado-limpo', () => this.destruir()));
    this.desligar.push(ouvir('area-trocada', () => {
      if (estado.areaAtiva !== this.area) this.destruir();
    }));
  }

  novoSinal() {
    if (this.ctlLocal) {
      try { this.ctlLocal.abort(); } catch { /* ignora */ }
    }
    this.ctlLocal = typeof AbortController === 'function' ? new AbortController() : null;
    return this.ctlLocal ? this.ctlLocal.signal : sinalAreaAtual();
  }

  /** PS-C2 / W-95: limpa mídia, iframes, observer, requisições e estado em memória. */
  destruir() {
    if (this.destruido) return;
    this.destruido = true;
    this.geracaoLocal += 1;
    if (this.ctlLocal) {
      try { this.ctlLocal.abort(); } catch { /* ignora */ }
      this.ctlLocal = null;
    }
    if (this.ctlDiff) {
      try { this.ctlDiff.abort(); } catch { /* ignora */ }
      this.ctlDiff = null;
    }
    if (this.ioPdf) {
      try { this.ioPdf.disconnect(); } catch { /* ignora */ }
      this.ioPdf = null;
    }
    limparMidiaEFrames(this.raiz);
    this.metaTexto = null;
    this.conteudoDisco = '';
    this.rascunho = '';
    this.conflito409 = null;
    this.metaPdf = null;
    this.versoesLista = [];
    this.versoesErroMsg = '';
    this.versaoSel = null;
    this.versaoDiff = null;
    this.versaoDiffExpandido = false;
    if (this.raiz) this.raiz.replaceChildren();
    for (const fn of this.desligar) fn();
    this.desligar = [];
  }

  definirSuja(v) {
    const nv = !!v;
    if (this.suja === nv) return;
    this.suja = nv;
    this.aoMudarSuja(nv);
  }

  irParaLinha(linha) {
    this.faixaLinha = parseFaixaLinha(linha);
    if (this.faixaLinha && this.faixaLinha.inicio > 0) {
      const targetIdx = this.faixaLinha.inicio - 1;
      if (this._codCtx && this._codCtx.virtual) {
        if (targetIdx < this._codCtx.ini || targetIdx >= this._codCtx.fim) {
          this.janelaIni = Math.max(0, targetIdx - Math.floor(JANELA_VIRTUAL_LINHAS / 2));
          this._codCtx.repintarJanela(false);
        }
      } else {
        this.janelaIni = Math.max(0, targetIdx - Math.floor(JANELA_VIRTUAL_LINHAS / 2));
      }
    }
    if (this.tipo === 'markdown' || this.tipo === 'html' || this.tipo === 'csv') this.modo = 'codigo';
    if (this._codCtx && this.modo === 'codigo') {
      this._codCtx.atualizarFaixa();
      this.rolarLinhaDestaque();
      return;
    }
    this.render();
    this.rolarLinhaDestaque();
  }

  rolarLinhaDestaque() {
    if (!this.faixaLinha || !this.raiz) return;
    const alvo = this.raiz.querySelector(`.vis-cod-linha[data-linha="${this.faixaLinha.inicio}"]`);
    if (alvo && typeof alvo.scrollIntoView === 'function') {
      try { alvo.scrollIntoView({ block: 'center' }); } catch { /* ignora */ }
    }
  }

  async carregar() {
    if (this.destruido || !logado()) return;
    const gerArea = estado.geracaoArea;
    const gerLoc = ++this.geracaoLocal;
    this.revisaoMidia += 1;
    const sinal = this.novoSinal();
    this.erro = null;
    this.conflito409 = null;
    this._chaveCorpo = null;

    if (this.tipo === 'video' || this.tipo === 'audio' || this.tipo === 'imagem' || this.tipo === 'binario') {
      this.carregando = false;
      this.render();
      if (this.versoesAberto) this.carregarVersoes();
      return;
    }
    if (this.tipo === 'svg' && this.modo === 'previa') {
      this.carregando = false;
      this.render();
      if (this.versoesAberto) this.carregarVersoes();
      return;
    }
    if (this.tipo === 'html' && this.modo === 'previa') {
      this.carregando = false;
      this.render();
      if (this.versoesAberto) this.carregarVersoes();
      return;
    }
    if (this.tipo === 'pdf') {
      this.carregando = true;
      this.render();
      try {
        const { dados } = await api.arquivosPdfMeta(this.area, this.caminho, sinal);
        if (this.destruido || gerLoc !== this.geracaoLocal || !aindaValido(gerArea, this.area)) return;
        this.metaPdf = dados;
        this.paginaPdf = Math.min(Math.max(1, this.paginaPdf), Math.max(1, Number(dados.paginas) || 1));
      } catch (e) {
        if (e && e.name === 'AbortError') return;
        if (this.destruido || gerLoc !== this.geracaoLocal || !aindaValido(gerArea, this.area)) return;
        this.erro = e;
      } finally {
        if (!this.destruido && gerLoc === this.geracaoLocal && aindaValido(gerArea, this.area)) {
          this.carregando = false;
          this.render();
          if (this.versoesAberto) this.carregarVersoes();
        }
      }
      return;
    }

    // Texto / Código / Markdown / CSV / SVG (modo Código) / HTML (modo Código ou Editar)
    this.carregando = true;
    this.render();
    try {
      const { dados } = await api.arquivosTexto(this.area, this.caminho, sinal, this.no);
      if (this.destruido || gerLoc !== this.geracaoLocal || !aindaValido(gerArea, this.area)) return;
      this.metaTexto = dados;
      this.conteudoDisco = txt(dados.conteudo);
      if (!this.suja) this.rascunho = this.conteudoDisco;
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (this.destruido || gerLoc !== this.geracaoLocal || !aindaValido(gerArea, this.area)) return;
      if (e instanceof ErroApi && e.status === 415) {
        this.tipo = 'binario';
        this.modo = 'previa';
        this.erro = null;
      } else {
        this.erro = e;
      }
    } finally {
      if (!this.destruido && gerLoc === this.geracaoLocal && aindaValido(gerArea, this.area)) {
        this.carregando = false;
        this.render();
        this.rolarLinhaDestaque();
        if (this.versoesAberto) this.carregarVersoes();
      }
    }
  }

  podeEditarArquivo() {
    if (!podeEscrever()) return false;
    if (this.metaTexto && this.metaTexto.somente_leitura === true) return false;
    return ['texto', 'markdown', 'html', 'csv', 'svg'].includes(this.tipo);
  }

  async definirModo(novo) {
    if (novo === this.modo && !this.versaoDiffExpandido) return;
    this.versaoDiffExpandido = false;
    if (this.modo === 'previa' && this.tipo === 'html') limparMidiaEFrames(this.raiz);
    this.modo = novo;
    if ((novo === 'codigo' || novo === 'editar') && !this.metaTexto && ['svg', 'html'].includes(this.tipo)) {
      await this.carregar();
      return;
    }
    this.render();
    if (novo === 'codigo') this.rolarLinhaDestaque();
  }

  async salvar({ sobrescreverEtag = null, confirmacaoExecucao = false } = {}) {
    if (this.salvando || this.destruido || !logado()) return;
    if (!this.podeEditarArquivo()) {
      avisar('Este arquivo está em modo somente leitura.', true);
      return;
    }
    const execAuto = !!(this.metaTexto && this.metaTexto.execucao_automatica === true);
    let confExec = confirmacaoExecucao;
    if (execAuto && !confExec) {
      if (!souAdmin()) {
        avisar('Somente administradores podem salvar arquivos de execução automática (PS-A7).', true);
        return;
      }
      confExec = await confirmar({
        titulo: 'Confirmar escrita em arquivo de execução automática (PS-A7)',
        texto: `"${this.caminho}" pode disparar hooks ou servidores automaticamente na próxima sessão. Confirmar gravação?`,
        rotuloOk: 'Confirmar e salvar',
        perigo: true,
      });
      if (!confExec) return;
    }

    const etagBase = sobrescreverEtag || (this.metaTexto && this.metaTexto.etag) || '';
    const gerArea = estado.geracaoArea;
    this.salvando = true;
    this.render();
    try {
      const { dados } = await api.arquivosSalvar(this.area, {
        caminho: this.caminho,
        conteudo: this.rascunho,
        etag_base: etagBase,
        ...(confExec ? { confirmacao_execucao: true } : {}),
      }, sinalAreaAtual());
      if (this.destruido || !aindaValido(gerArea, this.area)) return;
      this.conteudoDisco = this.rascunho;
      this.revisaoMidia += 1;
      this.metaTexto = {
        ...(this.metaTexto || {}),
        etag: dados.etag || etagBase,
        tamanho: dados.tamanho ?? this.metaTexto?.tamanho,
        modificado_em: dados.modificado_em ?? this.metaTexto?.modificado_em,
      };
      this.conflito409 = null;
      this.definirSuja(false);
      avisar('Arquivo salvo.');
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (this.destruido || !aindaValido(gerArea, this.area)) return;
      if (e instanceof ErroApi && e.status === 409 && e.codigo === 'nuvem.somente_nuvem') {
        this.somenteNuvem = true;
        avisar('Este arquivo está somente na nuvem. Use "Trazer pro disco local" antes de editar.', true);
      } else if (e instanceof ErroApi && e.status === 409) {
        // Preserva 100% do rascunho local e oferece os 4 caminhos de resolução
        const etagAtual = (e.detalhes && e.detalhes.etag_atual) || '';
        this.conflito409 = { etagAtual, conteudoRemoto: null, mostrarDiff: false };
        avisar('Conflito (409): o arquivo mudou no disco. Seu rascunho foi mantido.', true);
      } else if (e instanceof ErroApi && e.status === 403 && e.codigo === 'area.somente_leitura') {
        if (this.metaTexto) this.metaTexto.somente_leitura = true;
        avisar('Área somente leitura: gravação recusada pelo servidor (403).', true);
      } else {
        avisar(mensagemAmigavel(e), true);
      }
    } finally {
      if (!this.destruido && aindaValido(gerArea, this.area)) {
        this.salvando = false;
        this.render();
      }
    }
  }

  async verDiferencaConflito() {
    if (!this.conflito409) return;
    try {
      const { dados } = await api.arquivosTexto(this.area, this.caminho, sinalAreaAtual());
      if (this.destruido) return;
      this.conflito409.conteudoRemoto = txt(dados.conteudo);
      if (dados.etag) this.conflito409.etagAtual = dados.etag;
      this.conflito409.mostrarDiff = true;
      this.render();
    } catch (e) {
      avisar(mensagemAmigavel(e), true);
    }
  }

  async recarregarDoDiscoConflito() {
    const ok = await confirmar({
      titulo: 'Recarregar do disco',
      texto: 'Substituir seu rascunho pela versão atual gravada no disco?',
      rotuloOk: 'Recarregar',
      perigo: true,
    });
    if (!ok) return;
    this.conflito409 = null;
    this.definirSuja(false);
    await this.carregar();
  }

  async salvarComoCopiaConflito() {
    const sugerido = sugerirNomeCopia(this.caminho);
    const campo = h('input.campo.mono', { type: 'text', value: sugerido, 'aria-label': 'Caminho da cópia' });
    const alerta = h('div.alerta', { role: 'alert', hidden: true });
    const btOk = botao('Salvar cópia', { classe: 'primario', tipo: 'submit' });
    const form = h('form.form-grade', h('label.rotulo', 'Caminho do novo arquivo', campo), alerta);
    const dlg = abrirDialogo({
      titulo: 'Salvar rascunho como cópia',
      corpo: [form],
      rodape: [botao('Cancelar', {}, () => dlg.close()), btOk],
    });
    const executar = async (e) => {
      if (e) e.preventDefault();
      const destino = campo.value.trim().replace(/^\/+|\/+$/g, '');
      if (!destino || destino.includes('..') || destino.includes('\\')) {
        alerta.hidden = false;
        alerta.textContent = 'Informe um caminho relativo válido.';
        return;
      }
      btOk.disabled = true;
      try {
        await api.arquivosCriar(this.area, { caminho: destino, tipo: 'arquivo', conteudo: this.rascunho }, sinalAreaAtual());
        dlg.close();
        avisar(`Cópia salva em ${destino}`);
        this.aoAbrirArquivo({ caminho: destino, nome: destino.split('/').pop() });
      } catch (err) {
        alerta.hidden = false;
        alerta.textContent = mensagemAmigavel(err);
      } finally {
        btOk.disabled = false;
      }
    };
    form.addEventListener('submit', executar);
    btOk.addEventListener('click', executar);
    campo.focus();
  }

  async sobrescreverConflito() {
    let etag = this.conflito409 && this.conflito409.etagAtual;
    if (!etag) {
      try {
        const { dados } = await api.arquivosTexto(this.area, this.caminho, sinalAreaAtual());
        etag = dados.etag || '';
      } catch (e) {
        avisar(mensagemAmigavel(e), true);
        return;
      }
    }
    await this.salvar({ sobrescreverEtag: etag });
  }

  async carregarVersoes() {
    if (this.destruido || !logado()) return;
    const gerArea = estado.geracaoArea;
    this.versoesEstado = 'carregando';
    this.versoesErroMsg = '';
    this.render();
    try {
      const { dados } = await api.arquivosVersoes(this.area, this.caminho, { limite: 20 }, sinalAreaAtual());
      if (this.destruido || !aindaValido(gerArea, this.area)) return;
      if (dados.disponivel === false) {
        this.versoesEstado = 'indisponivel';
        this.versoesLista = [];
        this.versaoSel = null;
        this.versaoDiff = null;
        this.versaoDiffExpandido = false;
      } else {
        this.versoesEstado = 'ok';
        this.versoesLista = Array.isArray(dados.versoes) ? dados.versoes : [];
      }
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (this.destruido || !aindaValido(gerArea, this.area)) return;
      this.versoesEstado = 'erro';
      this.versoesErroMsg = mensagemAmigavel(e);
      this.versoesLista = [];
    }
    this.render();
  }

  fecharDiffVersao() {
    if (this.ctlDiff) {
      try { this.ctlDiff.abort(); } catch { /* ignora */ }
      this.ctlDiff = null;
    }
    this.versaoDiffSeq += 1;
    this.versaoSel = null;
    this.versaoDiff = null;
    this.versaoDiffExpandido = false;
    this.render();
  }

  rolarVersoesAoTopo() {
    if (!this.raiz) return;
    const aside = this.raiz.querySelector('.arq-versoes');
    if (aside) {
      aside.scrollTop = 0;
      if (typeof aside.scrollIntoView === 'function') {
        try { aside.scrollIntoView({ block: 'nearest' }); } catch { /* ignora */ }
      }
    }
  }

  async carregarDiffVersao(sha) {
    if (this.destruido || !logado() || !sha) return;
    const gerArea = estado.geracaoArea;
    const shaLimpo = String(sha).trim();
    if (!shaLimpo) return;
    const shaLower = shaLimpo.toLowerCase();
    const seq = ++this.versaoDiffSeq;

    if (this.ctlDiff) {
      try { this.ctlDiff.abort(); } catch { /* ignora */ }
    }
    this.ctlDiff = typeof AbortController === 'function' ? new AbortController() : null;
    const sinal = this.ctlDiff ? this.ctlDiff.signal : sinalAreaAtual();

    this.versaoSel = shaLimpo;
    this.versaoDiff = { carregando: true, sha: shaLimpo };
    this.render();
    this.rolarVersoesAoTopo();

    try {
      let dados = null;
      let semAlteracao = '';
      if (/^[0-9a-f]{7,40}$/.test(shaLower)) {
        try {
          const urlDiff = `/api/v1/areas/${enc(this.area)}/arquivos/versoes/${enc(shaLower)}/diff?caminho=${enc(this.caminho)}`;
          ({ dados } = await chamar(urlDiff, { sinal }));
        } catch (errDiff) {
          if (errDiff && errDiff.name === 'AbortError') return;
          if (errDiff instanceof ErroApi && errDiff.status === 404 && errDiff.codigo === 'versoes.sem_alteracao') {
            semAlteracao = errDiff.message || 'Esta versão não altera o arquivo neste caminho.';
          } else if (errDiff instanceof ErroApi && (errDiff.status === 501 || (errDiff.status === 404 && errDiff.codigo !== 'arquivo.nao_encontrado'))) {
            // Fallback para servidor/simulador sem a rota dedicada C5-20.6
            ({ dados } = await api.arquivosVersoes(this.area, this.caminho, { limite: 20, sha: shaLimpo }, sinal));
          } else {
            throw errDiff;
          }
        }
      } else {
        ({ dados } = await api.arquivosVersoes(this.area, this.caminho, { limite: 20, sha: shaLimpo }, sinal));
      }
      if (this.destruido || seq !== this.versaoDiffSeq || !aindaValido(gerArea, this.area)) return;
      if (semAlteracao) {
        this.versaoDiff = { carregando: false, sha: shaLimpo, semAlteracao };
      } else {
        const d = dados || {};
        this.versaoDiff = {
          carregando: false,
          sha: txt(d.sha) || shaLimpo,
          estado: txt(d.estado),
          truncado: d.truncado === true,
          sinais: Array.isArray(d.sinais_texto) ? d.sinais_texto : [],
          proveniencia: d.proveniencia && typeof d.proveniencia === 'object' ? d.proveniencia : null,
          mensagem: txt(d.mensagem),
          autor: txt(d.autor),
          data: txt(d.data),
          mudanca: d.mudanca || null,
          diff: txt(d.diff),
        };
      }
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (this.destruido || seq !== this.versaoDiffSeq || !aindaValido(gerArea, this.area)) return;
      this.versaoDiff = { carregando: false, sha: shaLimpo, erro: mensagemAmigavel(e) };
    }
    this.render();
    this.rolarVersoesAoTopo();
  }

  montarCabecalho(ocultosDetectados) {
    const segs = this.caminho.split('/').filter(Boolean);
    const migalhas = h('nav.arq-migalhas', { 'aria-label': 'Caminho do arquivo' });
    segs.forEach((seg, idx) => {
      if (idx > 0) migalhas.append(h('span.arq-sep', { 'aria-hidden': 'true' }, '/'));
      const acum = segs.slice(0, idx + 1).join('/');
      if (idx < segs.length - 1) {
        const b = h('button.arq-migalha-bt', {
          type: 'button',
          on: { click: () => this.aoAbrirPasta(acum) },
        });
        revelarEm(b, seg);
        migalhas.append(b);
      } else {
        const sp = h('strong.arq-migalha-atual');
        revelarEm(sp, seg);
        migalhas.append(sp);
      }
    });

    const podeEdit = this.podeEditarArquivo();
    const modos = [];
    if (this.tipo === 'markdown') {
      modos.push(['previa', 'Formatado'], ['codigo', 'Código']);
      if (podeEdit) modos.push(['editar', 'Editar']);
    } else if (this.tipo === 'html') {
      modos.push(['previa', 'Prévia'], ['codigo', 'Código']);
      if (podeEdit) modos.push(['editar', 'Editar']);
    } else if (this.tipo === 'svg') {
      modos.push(['previa', 'Prévia'], ['codigo', 'Código']);
    } else if (this.tipo === 'csv') {
      modos.push(['tabela', 'Tabela'], ['codigo', 'Código']);
      if (podeEdit) modos.push(['editar', 'Editar']);
    } else if (this.tipo === 'texto') {
      modos.push(['codigo', 'Código'], ['previa', 'Markdown']);
      if (podeEdit) modos.push(['editar', 'Editar']);
    }

    const segModos = modos.length > 1
      ? h('div.arq-seg', { role: 'group', 'aria-label': 'Modo de visualização' },
        modos.map(([id, rot]) => h('button.arq-seg-bt', {
          type: 'button',
          'aria-pressed': this.modo === id ? 'true' : 'false',
          'data-modo-vis': id,
          on: { click: () => this.definirModo(id) },
        }, rot)),
      )
      : null;

    const urlBaixar = api.urlArquivoConteudo(this.area, this.caminho, this.no);
    const btSalvar = this.modo === 'editar' && podeEdit
      ? botao(this.salvando ? 'Salvando…' : 'Salvar', {
        classe: 'primario pequeno',
        icone: 'salvar',
        disabled: this.salvando || !this.suja,
        'data-acao': 'arq-salvar',
        title: 'Salvar (Ctrl+S)',
      }, () => this.salvar())
      : null;

    this.menuWrap = this._montarMenuWrap();
    const menuWrap = this.menuWrap;

    return h('header.arq-cab',
      h('div.arq-cab-esq',
        migalhas,
        this.suja ? h('span.aba-suja', { title: 'Alterações não salvas', 'aria-label': 'Alteração não salva' }, '●') : null,
        ocultosDetectados > 0 ? h('span.selo.erro', { title: `${ocultosDetectados} caractere(s) invisível/bidi revelado(s)` }, 'M-73') : null,
        this.nuvem ? seloNuvem({ ...this.nuvem, estado: this.somenteNuvem ? 'somente_nuvem' : this.nuvem.estado }) : null,
        this.metaTexto && this.metaTexto.somente_leitura === true ? h('span.selo', 'Somente leitura') : null,
      ),
      h('div.arq-cab-dir',
        segModos,
        btSalvar,
        botao('Versões', {
          classe: `fantasma pequeno${this.versoesAberto ? ' ativa' : ''}`,
          icone: 'historico',
          'aria-pressed': this.versoesAberto ? 'true' : 'false',
          'data-acao': 'arq-versoes',
        }, () => {
          this.versoesAberto = !this.versoesAberto;
          if (!this.versoesAberto) this.versaoDiffExpandido = false;
          if (this.versoesAberto && this.versoesEstado === 'ocioso') this.carregarVersoes();
          else this.render();
        }),
        botao('', { classe: 'fantasma pequeno icone', icone: 'recarregar', rotuloAria: 'Recarregar arquivo', title: 'Recarregar', 'data-acao': 'arq-recarregar' }, () => this.carregar()),
        botao('Baixar', { classe: 'fantasma pequeno', icone: 'baixar', 'data-acao': 'arq-baixar' }, () => dispararDownload(urlBaixar, this.nome)),
        menuWrap,
      ),
    );
  }

  _montarMenuWrap() {
    this._btMenu = botao('', {
      classe: 'fantasma pequeno icone',
      icone: 'mais',
      rotuloAria: 'Mais ações do arquivo',
      'aria-expanded': this.menuAberto ? 'true' : 'false',
      'data-acao': 'arq-menu',
    }, () => this.alternarMenu());
    this._menuWrap = h('div.arq-menu-wrap', this._btMenu);
    if (this.menuAberto) this._menuWrap.append(this._criarPopupMenu());
    return this._menuWrap;
  }

  _criarPopupMenu() {
    const menu = h('div.menu.arq-menu', {
      role: 'menu',
      on: {
        keydown: (e) => {
          const bts = [...menu.querySelectorAll('button')];
          if (!bts.length) return;
          const idx = bts.indexOf(document.activeElement);
          if (e.key === 'ArrowDown') {
            e.preventDefault();
            e.stopPropagation();
            const p = bts[(idx + 1 + bts.length) % bts.length];
            if (p && typeof p.focus === 'function') p.focus();
          } else if (e.key === 'ArrowUp') {
            e.preventDefault();
            e.stopPropagation();
            const a = bts[(idx - 1 + bts.length) % bts.length];
            if (a && typeof a.focus === 'function') a.focus();
          } else if (e.key === 'Home') {
            e.preventDefault();
            if (bts[0] && typeof bts[0].focus === 'function') bts[0].focus();
          } else if (e.key === 'End') {
            e.preventDefault();
            const u = bts[bts.length - 1];
            if (u && typeof u.focus === 'function') u.focus();
          } else if (e.key === 'Escape') {
            e.preventDefault();
            e.stopPropagation();
            this.fecharMenu(true);
          }
        },
      },
    },
      botao('Abrir ao lado', { classe: 'fantasma pequeno', icone: 'dividir', role: 'menuitem' }, () => {
        this.fecharMenu(false);
        this.aoAbrirArquivo({ caminho: this.caminho, nome: this.nome }, { dividir: true, ...(this.no ? { no: this.no } : {}) });
      }),
      botao('Copiar caminho', { classe: 'fantasma pequeno', icone: 'copiar', role: 'menuitem' }, async () => {
        this.fecharMenu(false);
        try {
          if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
            await navigator.clipboard.writeText(this.caminho);
            avisar(`Caminho copiado: ${this.caminho}`);
          }
        } catch { /* ignora */ }
      }),
      botao('Citar na conversa', { classe: 'fantasma pequeno', icone: 'conversas', role: 'menuitem' }, () => {
        this.fecharMenu(false);
        this.aoCitar(this.caminho);
      }),
    );
    return menu;
  }

  alternarMenu() {
    this.menuAberto = !this.menuAberto;
    this._sincronizarMenu();
    if (this.menuAberto && this._menuWrap) {
      const first = this._menuWrap.querySelector('.arq-menu')?.querySelector('button');
      if (first && typeof first.focus === 'function') first.focus();
    }
  }

  fecharMenu(devolverFoco = false) {
    this.menuAberto = false;
    this._sincronizarMenu();
    if (devolverFoco && this._btMenu && typeof this._btMenu.focus === 'function') this._btMenu.focus();
  }

  _sincronizarMenu() {
    if (!this._menuWrap || !this._btMenu) return;
    this._btMenu.setAttribute('aria-expanded', this.menuAberto ? 'true' : 'false');
    const atual = this._menuWrap.querySelector('.arq-menu');
    if (this.menuAberto && !atual) {
      this._menuWrap.append(this._criarPopupMenu());
    } else if (!this.menuAberto && atual) {
      atual.remove();
    }
  }

  montarSeletorVelocidade(midiaEl) {
    const sel = h('select.campo.vis-vel', {
      'aria-label': 'Velocidade de reprodução',
      on: {
        change: () => {
          const v = Number(sel.value);
          if (VELOCIDADES_MIDIA.includes(v)) {
            this.velocidade = v;
            midiaEl.playbackRate = v;
          }
        },
      },
    }, VELOCIDADES_MIDIA.map((v) => h('option', { value: String(v), selected: v === this.velocidade }, `${String(v).replace('.', ',')}×`)));
    return sel;
  }

  // 1. Vídeo
  montarVideo() {
    const url = api.urlArquivoConteudo(this.area, this.caminho, this.no);
    const metaEl = h('span.apoio.num', this.metaInicial.tamanho ? bytes(this.metaInicial.tamanho) : 'Carregando metadados…');
    const fallback = h('div.cartao.vis-fallback', { hidden: true },
      h('h3', 'Codec ou formato de vídeo não suportado neste navegador.'),
      h('p.apoio', 'Você pode baixar o arquivo original para abrir no player do sistema.'),
      botao('Baixar vídeo', { classe: 'primario', icone: 'baixar' }, () => dispararDownload(url, this.nome)),
    );
    const video = h('video.vis-video', {
      controls: true,
      preload: 'metadata',
      playsinline: true,
      src: url,
      on: {
        loadedmetadata: () => {
          video.playbackRate = this.velocidade;
          const partes = [];
          if (video.videoWidth && video.videoHeight) partes.push(`${video.videoWidth}×${video.videoHeight}`);
          if (Number.isFinite(video.duration)) partes.push(formatarDuracao(video.duration));
          if (this.metaInicial.tamanho) partes.push(bytes(this.metaInicial.tamanho));
          metaEl.textContent = partes.join(' · ') || 'Vídeo pronto';
        },
        error: () => {
          video.hidden = true;
          fallback.hidden = false;
        },
      },
    });
    return h('div.vis-midia-wrap',
      h('div.vis-barra-sec',
        h('span.apoio', 'Velocidade'),
        this.montarSeletorVelocidade(video),
        metaEl,
      ),
      h('div.vis-video-palco', video, fallback),
    );
  }

  /** Token de versão (etag/mtime/revisão) para bust de cache em `<img>`. */
  tokenVersaoImagem() {
    const base = (this.metaTexto && (this.metaTexto.etag || this.metaTexto.modificado_em || this.metaTexto.mtime))
      || (this.metaInicial && (this.metaInicial.etag || this.metaInicial.modificado_em || this.metaInicial.mtime))
      || '';
    const rev = Math.max(1, Number(this.revisaoMidia) || 1);
    if (base) return rev > 1 ? `${String(base)}-r${rev}` : String(base);
    return `r${rev}`;
  }

  // 2. Foto / Imagem e SVG (SVG exclusivamente via <img>, nunca inline nem iframe — D3/PS-A8)
  montarImagem() {
    const tokenVersao = this.tokenVersaoImagem();
    const urlBaseOriginal = api.urlArquivoConteudo(this.area, this.caminho, this.no);
    const urlOriginal = urlComVersao(urlBaseOriginal, tokenVersao);
    // Prévia leve (1024 px, feita no servidor). O original só é buscado com zoom ou a pedido.
    const urlMini = urlComVersao(`${urlBaseOriginal.replace('/arquivos/conteudo?', '/arquivos/miniatura?')}&lado=1024`, tokenVersao);
    if (this.imgOriginalDe !== this.caminho) { this.imgOriginalDe = this.caminho; this.imgOriginal = false; }
    if (validarZoom(this.zoom) !== 'ajustar') this.imgOriginal = true;
    const url = this.imgOriginal ? urlOriginal : urlMini;
    const dimEl = h('span.apoio.num', this.metaInicial.tamanho ? bytes(this.metaInicial.tamanho) : '');
    const palco = h('div.vis-img-palco', {
      'data-zoom': validarZoom(this.zoom),
      'data-fundo-img': validarFundoImg(this.fundoImg),
    });
    const img = h('img.vis-img', {
      src: url,
      alt: this.nome,
      on: {
        load: () => {
          const partes = [];
          if (img.naturalWidth && img.naturalHeight) partes.push(`${img.naturalWidth}×${img.naturalHeight} px`);
          if (this.metaInicial.tamanho) partes.push(bytes(this.metaInicial.tamanho));
          dimEl.textContent = this.imgOriginal ? partes.join(' · ') : ['prévia leve', this.metaInicial.tamanho ? bytes(this.metaInicial.tamanho) : ''].filter(Boolean).join(' · ');
        },
        error: () => {
          // Formato sem miniatura (ou grande demais para ela): mostra o original.
          if (this.imgOriginal) return;
          this.imgOriginal = true;
          img.setAttribute('src', urlOriginal);
        },
        click: () => {
          this.zoom = this.zoom === 'ajustar' ? '100' : 'ajustar';
          this._sincronizarImgEstado();
        },
      },
    });
    palco.append(img);

    const ajustarDegrau = (delta) => {
      const idxAtual = ZOOMS_VALIDOS.indexOf(validarZoom(this.zoom));
      const base = idxAtual <= 0 ? 3 : idxAtual; // 'ajustar' parte de '100'
      const prox = Math.min(ZOOMS_VALIDOS.length - 1, Math.max(1, base + delta));
      this.zoom = ZOOMS_VALIDOS[prox];
      this._sincronizarImgEstado();
    };

    const valEl = h('span.apoio.num.vis-zoom-val', this.zoom === 'ajustar' ? 'Ajustar' : `${this.zoom}%`);
    const btAjustar = botao('Ajustar', { classe: `fantasma pequeno${this.zoom === 'ajustar' ? ' ativa' : ''}`, 'data-acao': 'zoom-ajustar' }, () => { this.zoom = 'ajustar'; this._sincronizarImgEstado(); });
    const bt100 = botao('1:1', { classe: `fantasma pequeno${this.zoom === '100' ? ' ativa' : ''}`, 'data-acao': 'zoom-100' }, () => { this.zoom = '100'; this._sincronizarImgEstado(); });
    const btsFundo = FUNDOS_IMG.map((f) => botao(f === 'xadrez' ? 'Xadrez' : f === 'claro' ? 'Claro' : 'Escuro', {
      classe: `fantasma pequeno${this.fundoImg === f ? ' ativa' : ''}`,
      'aria-pressed': this.fundoImg === f ? 'true' : 'false',
      'data-fundo-op': f,
    }, () => { this.fundoImg = validarFundoImg(f); this._sincronizarImgEstado(); }));

    this._imgCtx = { palco, img, urlOriginal, valEl, btAjustar, bt100, btsFundo };

    const barra = h('div.vis-barra-sec',
      h('div.vis-zoom-grupo', { role: 'group', 'aria-label': 'Zoom da imagem' },
        botao('−', { classe: 'fantasma pequeno', rotuloAria: 'Diminuir zoom', 'data-acao': 'zoom-menos' }, () => ajustarDegrau(-1)),
        valEl,
        botao('+', { classe: 'fantasma pequeno', rotuloAria: 'Aumentar zoom', 'data-acao': 'zoom-mais' }, () => ajustarDegrau(1)),
        btAjustar,
        bt100,
        this.imgOriginal ? null : botao('Ver original', { classe: 'fantasma pequeno', 'data-acao': 'img-original' }, () => { this.imgOriginal = true; this.render(); }),
      ),
      h('div.vis-fundo-grupo', { role: 'group', 'aria-label': 'Fundo da imagem' }, ...btsFundo),
      dimEl,
    );
    return h('div.vis-midia-wrap', barra, palco);
  }

  _sincronizarImgEstado() {
    if (!this._imgCtx) return;
    const z = validarZoom(this.zoom);
    const f = validarFundoImg(this.fundoImg);
    const { palco, img, urlOriginal, valEl, btAjustar, bt100, btsFundo } = this._imgCtx;
    if (z !== 'ajustar' && !this.imgOriginal) {
      this.imgOriginal = true;
      img.setAttribute('src', urlOriginal);
    }
    palco.setAttribute('data-zoom', z);
    palco.setAttribute('data-fundo-img', f);
    valEl.textContent = z === 'ajustar' ? 'Ajustar' : `${z}%`;
    btAjustar.classList.toggle('ativa', z === 'ajustar');
    bt100.classList.toggle('ativa', z === '100');
    btsFundo.forEach((b, i) => {
      const ativo = FUNDOS_IMG[i] === f;
      b.classList.toggle('ativa', ativo);
      b.setAttribute('aria-pressed', ativo ? 'true' : 'false');
    });
  }

  // 3. Áudio
  montarAudio() {
    const url = api.urlArquivoConteudo(this.area, this.caminho, this.no);
    const metaEl = h('span.apoio.num', this.metaInicial.tamanho ? bytes(this.metaInicial.tamanho) : '');
    const fallback = h('div.nota', { hidden: true },
      'Formato de áudio não suportado pelo navegador. ',
      botao('Baixar áudio', { classe: 'pequeno', icone: 'baixar' }, () => dispararDownload(url, this.nome)),
    );
    const audio = h('audio.vis-audio', {
      controls: true,
      preload: 'metadata',
      src: url,
      on: {
        loadedmetadata: () => {
          audio.playbackRate = this.velocidade;
          const partes = [];
          if (Number.isFinite(audio.duration)) partes.push(formatarDuracao(audio.duration));
          if (this.metaInicial.tamanho) partes.push(bytes(this.metaInicial.tamanho));
          metaEl.textContent = partes.join(' · ');
        },
        error: () => { fallback.hidden = false; },
      },
    });
    const tit = h('h2');
    revelarEm(tit, this.nome);
    return h('div.vis-audio-wrap',
      h('div.cartao.vis-audio-card',
        h('div.vis-audio-cab', icone('audio'), tit),
        audio,
        h('div.vis-barra-sec',
          h('span.apoio', 'Velocidade'),
          this.montarSeletorVelocidade(audio),
          metaEl,
        ),
        fallback,
      ),
    );
  }

  // 4. Markdown
  montarMarkdown() {
    const res = renderizarMarkdown(this.conteudoDisco, {
      area: this.area,
      caminho: this.caminho,
      versaoImagem: this.tokenVersaoImagem(),
      aoAbrirRelativo: (cam, linha) => this.aoAbrirArquivo({ caminho: cam, nome: cam.split('/').pop() }, { linha }),
    });
    const temToc = res.titulos.length >= 3;
    let tocEl = null;
    let ocultosToc = 0;
    if (temToc) {
      const lista = h('ul.vis-toc-lista', res.titulos.map((t) => {
        const link = h('a.vis-toc-link', {
          href: `#${t.id}`,
          title: t.texto,
          on: {
            click: (e) => {
              e.preventDefault();
              if (t.el && typeof t.el.scrollIntoView === 'function') t.el.scrollIntoView({ behavior: comportamentoRolagem() });
            },
          },
        });
        ocultosToc += revelarEm(link, t.texto);
        return h('li', { 'data-nivel-toc': String(Math.min(6, Math.max(1, t.nivel))) }, link);
      }));
      const btToc = botao(this.tocAberto ? 'Ocultar' : 'Mostrar', { classe: 'fantasma pequeno', 'data-acao': 'toc-alternar' }, () => {
        this.tocAberto = !this.tocAberto;
        if (this._mdCtx) this._mdCtx.sincronizar();
      });
      tocEl = h('aside.vis-toc', { 'aria-label': 'Sumário do documento', classe: this.tocAberto ? 'aberto' : 'fechado' },
        h('div.vis-toc-cab',
          h('span.vis-toc-tit', h('strong', 'Sumário'), h('span.apoio', ` (${res.titulos.length})`)),
          btToc,
        ),
        lista,
      );
      lista.hidden = !this.tocAberto;
      const gradeEl = h('div.vis-md-grade', { classe: this.tocAberto ? 'com-toc' : 'com-toc toc-fechado' },
        h('div.vis-md-corpo', res.el),
        tocEl,
      );
      this._mdCtx = {
        sincronizar: () => {
          lista.hidden = !this.tocAberto;
          btToc.textContent = this.tocAberto ? 'Ocultar' : 'Mostrar';
          tocEl.className = `vis-toc ${this.tocAberto ? 'aberto' : 'fechado'}`;
          gradeEl.className = `vis-md-grade ${this.tocAberto ? 'com-toc' : 'com-toc toc-fechado'}`;
        },
      };
      return { el: gradeEl, ocultos: res.ocultos + ocultosToc };
    }
    this._mdCtx = null;
    return {
      el: h('div.vis-md-grade',
        h('div.vis-md-corpo', res.el),
      ),
      ocultos: res.ocultos + ocultosToc,
    };
  }

  // 5. HTML isolado (D2 / PS-C3 / PS-C4)
  montarHtmlPrevia() {
    const ifr = criarIframePreviaHtml(this.area, this.caminho, this.nome);
    return h('div.vis-html-wrap',
      h('div.faixa.marca.vis-html-faixa',
        h('span.faixa-tit', 'Prévia isolada — scripts e acesso à sessão bloqueados'),
        h('span.apoio', 'Origem opaca (sandbox vazio) e sem requisições externas.'),
      ),
      ifr,
    );
  }

  // 6. PDF rasterizado paginado (D1 / PS-A10 / PS-A12)
  montarPdf() {
    const urlBaixar = api.urlArquivoConteudo(this.area, this.caminho, this.no);
    const urlOriginal = api.urlArquivoPdfOriginal(this.area, this.caminho);
    if (!this.metaPdf) {
      return h('div.cartao.vis-fallback',
        h('h3', 'Não deu pra mostrar. Baixar?'),
        h('div.acoes',
          botao('Baixar PDF', { classe: 'primario', icone: 'baixar' }, () => dispararDownload(urlBaixar, this.nome)),
        ),
      );
    }
    const total = Math.max(1, Number(this.metaPdf.paginas) || 1);
    const escala = escalaPdfParaZoom(this.zoom);
    const campoPag = h('input.campo.vis-pdf-pag-input', {
      type: 'number',
      min: '1',
      max: String(total),
      value: String(this.paginaPdf),
      'aria-label': 'Ir para página do PDF',
      on: {
        change: () => {
          const n = Math.min(total, Math.max(1, Number(campoPag.value) || 1));
          this.paginaPdf = n;
          this.render();
          const fig = this.raiz && this.raiz.querySelector(`.vis-pdf-pag[data-pagina="${n}"]`);
          if (fig && typeof fig.scrollIntoView === 'function') fig.scrollIntoView({ behavior: comportamentoRolagem() });
        },
      },
    });

    const barra = h('div.vis-barra-sec.vis-pdf-barra',
      botao('Anterior', { classe: 'pequeno', disabled: this.paginaPdf <= 1, 'data-acao': 'pdf-ant' }, () => {
        this.paginaPdf = Math.max(1, this.paginaPdf - 1);
        this.render();
      }),
      h('span.vis-pdf-cont', 'Página ', campoPag, ` de ${total}`),
      botao('Próxima', { classe: 'pequeno', disabled: this.paginaPdf >= total, 'data-acao': 'pdf-prox' }, () => {
        this.paginaPdf = Math.min(total, this.paginaPdf + 1);
        this.render();
      }),
      h('select.campo.vis-pdf-zoom', {
        'aria-label': 'Zoom do PDF',
        on: {
          change: (e) => {
            this.zoom = validarZoom(e.target.value);
            this.render();
          },
        },
      }, ZOOMS_VALIDOS.map((z) => h('option', { value: z, selected: z === validarZoom(this.zoom) }, z === 'ajustar' ? 'Ajustar' : `${z}%`))),
      botao('Baixar PDF', { classe: 'pequeno', icone: 'baixar' }, () => dispararDownload(urlBaixar, this.nome)),
      h('a.botao.pequeno', {
        href: urlOriginal,
        target: '_blank',
        rel: 'noopener noreferrer',
        'data-acao': 'pdf-original',
      }, 'Abrir original ↗'),
    );

    const paginasWrap = h('div.vis-pdf-paginas', { 'data-zoom': validarZoom(this.zoom) });
    if (this.ioPdf) {
      try { this.ioPdf.disconnect(); } catch { /* ignora */ }
      this.ioPdf = null;
    }

    const carregarImg = (img) => {
      if (!img || img.getAttribute('src')) return;
      const src = img.getAttribute('data-src');
      if (src) img.setAttribute('src', src);
    };

    const temIO = typeof IntersectionObserver === 'function';
    if (temIO) {
      this.ioPdf = new IntersectionObserver((entradas) => {
        for (const ent of entradas) {
          if (ent.isIntersecting) {
            carregarImg(ent.target);
            this.ioPdf.unobserve(ent.target);
          }
        }
      }, { rootMargin: '300px' });
    }

    // Exibe janela ao redor da página atual (até 50 figuras no DOM para PDFs longos)
    const ini = Math.max(1, this.paginaPdf - 10);
    const fim = Math.min(total, Math.max(ini + 24, this.paginaPdf + 14));
    for (let n = ini; n <= fim; n++) {
      const urlPag = api.urlArquivoPdfPagina(this.area, this.caminho, n, escala);
      const erroPag = h('div.nota', { hidden: true }, 'Não deu pra mostrar. Baixar?');
      const img = h('img.vis-pdf-img', {
        alt: `Página ${n} de ${total}`,
        loading: 'lazy',
        'data-src': urlPag,
        on: {
          error: () => {
            img.hidden = true;
            erroPag.hidden = false;
          },
        },
      });
      // Carrega imediatamente a página ativa e as 2 vizinhas; demais pelo IntersectionObserver
      if (!temIO || Math.abs(n - this.paginaPdf) <= 2) carregarImg(img);
      else this.ioPdf.observe(img);
      paginasWrap.append(
        h('figure.vis-pdf-pag', { 'data-pagina': String(n), classe: n === this.paginaPdf ? 'ativa' : '' },
          h('figcaption.apoio.num', `Página ${n}`),
          img,
          erroPag,
        ),
      );
    }

    return h('div.vis-pdf-wrap', barra, paginasWrap);
  }

  // 7a. CSV / TSV paginado em 200 linhas (imune a formula injection)
  montarCsvTabela() {
    const sep = extensaoDe(this.caminho) === 'tsv' ? '\t' : ',';
    const linhas = analisarCsv(this.conteudoDisco, sep);
    if (!linhas.length) return { el: h('p.apoio.lat-vazio', 'Arquivo CSV vazio.'), ocultos: 0 };

    const cab = linhas[0];
    const dados = linhas.slice(1);
    const totalPags = Math.max(1, Math.ceil(dados.length / LINHAS_CSV_PAGINA));
    const pag = Math.min(totalPags, Math.max(1, this.paginaCsv));
    this.paginaCsv = pag;
    const inicio = (pag - 1) * LINHAS_CSV_PAGINA;
    const fatia = dados.slice(inicio, inicio + LINHAS_CSV_PAGINA);
    let ocultos = 0;

    const thead = h('thead', h('tr',
      h('th.vis-csv-num', '#'),
      cab.map((c) => {
        const th = h('th');
        ocultos += revelarEm(th, c);
        return th;
      }),
    ));
    const tbody = h('tbody', fatia.map((row, idx) => h('tr',
      h('td.vis-csv-num.num', String(inicio + idx + 1)),
      cab.map((_, col) => {
        const td = h('td');
        ocultos += revelarEm(td, row[col] ?? '');
        return td;
      }),
    )));

    const barra = h('div.vis-barra-sec',
      h('span.apoio.num', `${dados.length} linhas · mostrando ${dados.length ? inicio + 1 : 0}–${Math.min(dados.length, inicio + fatia.length)}`),
      totalPags > 1 ? h('div.acoes',
        botao('Anterior', { classe: 'pequeno', disabled: pag <= 1, 'data-acao': 'csv-ant' }, () => { this.paginaCsv = pag - 1; this.render(); }),
        h('span.apoio.num', `${pag}/${totalPags}`),
        botao('Próxima', { classe: 'pequeno', disabled: pag >= totalPags, 'data-acao': 'csv-prox' }, () => { this.paginaCsv = pag + 1; this.render(); }),
      ) : null,
    );

    return {
      el: h('div.vis-csv-wrap', barra, h('div.md-tabela-wrap', h('table.md-tabela.vis-csv-tabela', thead, tbody))),
      ocultos,
    };
  }

  // 7b. Código / Texto: leitor de código com realce léxico, janela virtual > 600 linhas, busca inline e patch incremental de faixa
  montarCodigo() {
    garantirCssCodigo();
    const lang = detectarLinguagem(this.caminho, this.conteudoDisco);
    const linhasTok = tokenizarLinhas(this.conteudoDisco, lang.id);
    const totalLinhas = linhasTok.length;
    const ocultosTotais = contarOcultos(this.conteudoDisco);
    const digitos = String(Math.min(5, Math.max(2, String(totalLinhas).length)));
    const tam = Number.isFinite(this.metaTexto && this.metaTexto.tamanho)
      ? bytes(this.metaTexto.tamanho)
      : Number.isFinite(this.metaInicial.tamanho) ? bytes(this.metaInicial.tamanho) : '';

    const usaVirtual = totalLinhas > LIMIAR_VIRTUAL_LINHAS && !this.mostrarTodasLinhas && !this.quebraCodigo;
    const grade = h('div.vis-cod-grade', { role: 'region', 'aria-label': `Conteúdo de ${this.nome}` });
    const wrap = h('div.vis-cod-wrap', {
      'data-lang': lang.id,
      'data-digitos': digitos,
      'data-tab': String(lang.tabSize || 2),
      'data-total-linhas': String(totalLinhas),
      ...(usaVirtual ? { 'data-virtual': '1' } : {}),
      ...(this.quebraCodigo ? { 'data-quebra': '1' } : {}),
    }, grade);

    const barraJanela = h('div.vis-cod-janela-bar', { hidden: true, 'data-cod-janela': '1' });
    const infoJanela = h('span');
    const btJanAnt = botao('↑ Anteriores', { classe: 'fantasma pequeno', 'data-acao': 'cod-jan-ant' }, () => {
      this.janelaIni = Math.max(0, this.janelaIni - JANELA_VIRTUAL_LINHAS);
      pintarGrade(false);
    });
    const btJanProx = botao('↓ Próximas', { classe: 'fantasma pequeno', 'data-acao': 'cod-jan-prox' }, () => {
      this.janelaIni = Math.min(Math.max(0, totalLinhas - JANELA_VIRTUAL_LINHAS), this.janelaIni + JANELA_VIRTUAL_LINHAS);
      pintarGrade(false);
    });
    const btJanTudo = botao(`Mostrar todas (${totalLinhas})`, { classe: 'fantasma pequeno', 'data-acao': 'cod-jan-tudo' }, () => {
      this.mostrarTodasLinhas = true;
      this.render();
    });
    barraJanela.append(infoJanela, h('div.acoes', btJanAnt, btJanProx, btJanTudo));

    const faixaHost = h('span.cod-faixa-host');
    const atualizarFaixaDom = () => {
      if (!this.faixaLinha) {
        limpar(faixaHost);
      } else {
        const refTxt = this.faixaLinha.fim > this.faixaLinha.inicio
          ? `L${this.faixaLinha.inicio}–L${this.faixaLinha.fim}`
          : `L${this.faixaLinha.inicio}`;
        limpar(faixaHost, h('span.cod-faixa-ref',
          refTxt,
          botao('Copiar ref.', { classe: 'fantasma pequeno', 'data-acao': 'cod-copiar-ref' }, async () => {
            const sufixo = this.faixaLinha.fim > this.faixaLinha.inicio
              ? `#L${this.faixaLinha.inicio}-L${this.faixaLinha.fim}`
              : `#L${this.faixaLinha.inicio}`;
            try {
              if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                await navigator.clipboard.writeText(`${this.caminho}${sufixo}`);
                avisar(`Referência copiada: ${this.nome}${sufixo}`);
              }
            } catch { /* ignora */ }
          }),
        ));
      }
      for (const row of grade.querySelectorAll('.vis-cod-linha')) {
        const n = Number(row.getAttribute('data-linha'));
        const destaque = !!(this.faixaLinha && n >= this.faixaLinha.inicio && n <= this.faixaLinha.fim);
        row.classList.toggle('linha-destaque', destaque);
      }
    };

    const contBusca = h('span.cod-busca-cont.num', { 'aria-live': 'polite' });
    const btAnt = botao('↑', { classe: 'fantasma pequeno', rotuloAria: 'Ocorrência anterior', 'data-acao': 'cod-busca-ant', disabled: true }, () => navegarBusca(-1));
    const btProx = botao('↓', { classe: 'fantasma pequeno', rotuloAria: 'Próxima ocorrência', 'data-acao': 'cod-busca-prox', disabled: true }, () => navegarBusca(1));
    const inpBusca = h('input.campo.cod-busca-inp', {
      type: 'search',
      value: this.buscaCodigo,
      placeholder: 'Buscar no arquivo…',
      'aria-label': 'Buscar no arquivo',
      on: {
        input: () => {
          this.buscaCodigo = inpBusca.value;
          this.buscaIdx = 0;
          pintarGrade(true);
        },
        keydown: (e) => {
          if (e.key === 'Enter') {
            e.preventDefault();
            navegarBusca(e.shiftKey ? -1 : 1);
          } else if (e.key === 'Escape' && inpBusca.value) {
            e.preventDefault();
            inpBusca.value = '';
            this.buscaCodigo = '';
            this.buscaIdx = 0;
            pintarGrade(false);
          }
        },
      },
    });

    const linhasBrutas = usaVirtual ? this.conteudoDisco.replace(/\r\n?/g, '\n').split('\n') : null;
    const coletarOcorrencias = (termo) => {
      if (!termo || !linhasBrutas) return null;
      const agulha = termo.toLowerCase();
      const hits = [];
      for (let i = 0; i < totalLinhas; i++) {
        const l = (linhasBrutas[i] || '').toLowerCase();
        let pos = 0;
        while ((pos = l.indexOf(agulha, pos)) >= 0) {
          hits.push(i);
          pos += agulha.length || 1;
        }
      }
      return hits;
    };

    const pintarGrade = (rolarBusca = false) => {
      const termo = this.buscaCodigo.trim();
      const hits = usaVirtual ? coletarOcorrencias(termo) : null;
      if (hits && hits.length > 0 && this.buscaIdx >= hits.length) this.buscaIdx = 0;
      if (rolarBusca && hits && hits.length > 0) {
        const linhaAlvo = hits[this.buscaIdx];
        if (linhaAlvo < this.janelaIni || linhaAlvo >= this.janelaIni + JANELA_VIRTUAL_LINHAS) {
          this.janelaIni = Math.max(0, Math.min(totalLinhas - JANELA_VIRTUAL_LINHAS, linhaAlvo - Math.floor(JANELA_VIRTUAL_LINHAS / 2)));
        }
      }
      const jan = usaVirtual
        ? calcularJanelaVirtual(this.janelaIni, totalLinhas, JANELA_VIRTUAL_LINHAS)
        : { virtual: false, ini: 0, fim: totalLinhas, total: totalLinhas };
      this.janelaIni = jan.ini;
      let offsetAntes = 0;
      if (hits && jan.ini > 0) {
        for (const lIdx of hits) if (lIdx < jan.ini) offsetAntes++;
      }
      const buscaRef = termo ? { total: offsetAntes, ativoIdx: this.buscaIdx } : null;
      let ocultosLocal = 0;
      const frag = document.createDocumentFragment();

      for (let i = jan.ini; i < jan.fim; i++) {
        const num = i + 1;
        const destaque = !!(this.faixaLinha && num >= this.faixaLinha.inicio && num <= this.faixaLinha.fim);
        const elTxt = h('span.vis-cod-txt');
        const rTok = emitirTokens(elTxt, linhasTok[i], { termoBusca: termo, buscaRef });
        ocultosLocal += rTok.ocultos;
        const classesLinha = [];
        if (destaque) classesLinha.push('linha-destaque');
        if (rTok.ocorrencias > 0 && !destaque) classesLinha.push('linha-com-busca');
        frag.append(
          h('div.vis-cod-linha', {
            'data-linha': String(num),
            classe: classesLinha.join(' '),
          },
            h('button.vis-cod-num.num', {
              type: 'button',
              'aria-label': `Linha ${num}`,
              title: 'Clique para destacar; Shift+clique para selecionar faixa',
              on: {
                click: (e) => {
                  if (e && e.shiftKey && this.faixaLinha) {
                    const base = this.faixaLinha.inicio;
                    this.faixaLinha = { inicio: Math.min(base, num), fim: Math.max(base, num) };
                  } else {
                    this.faixaLinha = { inicio: num, fim: num };
                  }
                  atualizarFaixaDom();
                },
              },
            }, String(num)),
            elTxt,
          ),
        );
      }

      grade.replaceChildren(frag);
      if (this._codCtx) {
        this._codCtx.ini = jan.ini;
        this._codCtx.fim = jan.fim;
      }
      if (jan.virtual) {
        wrap.setAttribute('data-virtual', '1');
        wrap.setAttribute('data-janela-ini', String(jan.ini + 1));
        wrap.setAttribute('data-janela-fim', String(jan.fim));
        barraJanela.hidden = false;
        infoJanela.textContent = `Mostrando linhas ${jan.ini + 1}–${jan.fim} de ${totalLinhas}`;
        btJanAnt.disabled = jan.ini <= 0;
        btJanProx.disabled = jan.fim >= totalLinhas;
      } else {
        barraJanela.hidden = true;
      }
      this.buscaTotal = hits ? hits.length : (buscaRef ? buscaRef.total : 0);
      if (termo) {
        if (!hits && this.buscaTotal > 0 && this.buscaIdx >= this.buscaTotal) {
          this.buscaIdx = 0;
          return pintarGrade(rolarBusca);
        }
        contBusca.textContent = this.buscaTotal > 0 ? `${this.buscaIdx + 1}/${this.buscaTotal}` : '0';
        btAnt.disabled = this.buscaTotal < 2;
        btProx.disabled = this.buscaTotal < 2;
        if (rolarBusca && this.buscaTotal > 0) {
          const alvo = grade.querySelector('mark.cod-acha.atual');
          if (alvo && typeof alvo.scrollIntoView === 'function') {
            try { alvo.scrollIntoView({ block: 'center' }); } catch { /* ignora */ }
          }
        }
      } else {
        contBusca.textContent = '';
        btAnt.disabled = true;
        btProx.disabled = true;
      }
      return Math.max(ocultosLocal, ocultosTotais);
    };

    const navegarBusca = (delta) => {
      if (!this.buscaTotal) return;
      this.buscaIdx = (this.buscaIdx + delta + this.buscaTotal) % this.buscaTotal;
      pintarGrade(true);
    };

    this._codCtx = {
      virtual: usaVirtual,
      ini: 0,
      fim: totalLinhas,
      atualizarFaixa: atualizarFaixaDom,
      repintarJanela: pintarGrade,
    };

    const ocultos = pintarGrade(false);
    atualizarFaixaDom();

    const btQuebra = botao('Quebrar', {
      classe: 'fantasma pequeno',
      'aria-pressed': this.quebraCodigo ? 'true' : 'false',
      'data-acao': 'cod-quebra',
      title: 'Alternar quebra de linha',
    }, () => {
      this.quebraCodigo = !this.quebraCodigo;
      if (this.quebraCodigo) wrap.setAttribute('data-quebra', '1');
      else wrap.removeAttribute('data-quebra');
      btQuebra.setAttribute('aria-pressed', this.quebraCodigo ? 'true' : 'false');
    });

    const btCopiar = botao('Copiar', {
      classe: 'fantasma pequeno',
      icone: 'copiar',
      'data-acao': 'cod-copiar',
      rotuloAria: 'Copiar conteúdo do arquivo',
    }, async () => {
      try {
        if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
          await navigator.clipboard.writeText(this.conteudoDisco);
          btCopiar.textContent = 'Copiado';
          const t = setTimeout(() => { btCopiar.textContent = 'Copiar'; }, 1500);
          if (t && typeof t.unref === 'function') t.unref();
        }
      } catch { /* ignora */ }
    });

    const barra = h('div.cod-barra',
      h('div.cod-barra-esq',
        h('span.cod-lang', { 'data-lang-grupo': lang.grupo }, lang.rotulo),
        h('span.cod-meta-txt', [
          `${totalLinhas} ${totalLinhas === 1 ? 'linha' : 'linhas'}`,
          tam,
        ].filter(Boolean).join(' · ')),
        faixaHost,
      ),
      h('div.cod-barra-dir',
        h('div.cod-busca-grupo', inpBusca, contBusca, btAnt, btProx),
        btQuebra,
        btCopiar,
      ),
    );

    return { el: h('div.vis-cod-shell', barra, barraJanela, wrap), ocultos };
  }

  // 7c. Editor <textarea> + L:C + Tab + Ctrl+S + resolução 409 Conflict
  montarEditor() {
    const somLeit = !this.podeEditarArquivo();
    const langEdit = detectarLinguagem(this.caminho, this.rascunho);
    const indentStr = ' '.repeat(langEdit.tabSize || 2);
    const posEl = h('span.arq-editor-pos', { 'data-editor-pos': '1' }, 'L1:C1');
    const atualizarPos = () => {
      const val = String(ta.value || '');
      const sel = Number.isFinite(ta.selectionStart) ? ta.selectionStart : 0;
      const antes = val.slice(0, sel);
      const ultNl = antes.lastIndexOf('\n');
      const lin = antes.split('\n').length;
      const col = sel - ultNl;
      posEl.textContent = `L${lin}:C${col}`;
    };
    const ta = h('textarea.campo.arq-editor.mono', {
      value: this.rascunho,
      disabled: somLeit,
      spellcheck: 'false',
      'aria-label': `Editor de ${this.nome}`,
      on: {
        input: () => {
          this.rascunho = ta.value;
          this.definirSuja(this.rascunho !== this.conteudoDisco);
          const bt = this.raiz && this.raiz.querySelector('[data-acao="arq-salvar"]');
          if (bt) bt.disabled = this.salvando || !this.suja;
          atualizarPos();
        },
        keyup: atualizarPos,
        click: atualizarPos,
        keydown: (e) => {
          if (e.key === 'Tab' && !somLeit) {
            e.preventDefault();
            const start = Number.isFinite(ta.selectionStart) ? ta.selectionStart : 0;
            const end = Number.isFinite(ta.selectionEnd) ? ta.selectionEnd : start;
            const val = String(ta.value || '');
            if (e.shiftKey) {
              const iniLinha = val.lastIndexOf('\n', Math.max(0, start - 1)) + 1;
              const prefixo = val.slice(iniLinha, iniLinha + indentStr.length);
              if (prefixo === indentStr || prefixo.startsWith(' ')) {
                const cortar = prefixo === indentStr ? indentStr.length : 1;
                ta.value = val.slice(0, iniLinha) + val.slice(iniLinha + cortar);
                if (typeof ta.setSelectionRange === 'function') {
                  ta.setSelectionRange(Math.max(iniLinha, start - cortar), Math.max(iniLinha, end - cortar));
                }
              }
            } else {
              ta.value = val.slice(0, start) + indentStr + val.slice(end);
              if (typeof ta.setSelectionRange === 'function') {
                ta.setSelectionRange(start + indentStr.length, start + indentStr.length);
              }
            }
            this.rascunho = ta.value;
            this.definirSuja(this.rascunho !== this.conteudoDisco);
            const bt = this.raiz && this.raiz.querySelector('[data-acao="arq-salvar"]');
            if (bt) bt.disabled = this.salvando || !this.suja;
            atualizarPos();
          }
        },
      },
    });
    const barraEdit = h('div.arq-editor-barra',
      posEl,
      h('span.apoio', 'Tab indenta · Shift+Tab recua · Ctrl+S salva'));

    let blocoConflito = null;
    if (this.conflito409) {
      let diffEl = null;
      if (this.conflito409.mostrarDiff && this.conflito409.conteudoRemoto !== null) {
        const linhasDiff = calcularDiffLinhas(this.conflito409.conteudoRemoto, this.rascunho);
        const langDiff = detectarLinguagem(this.caminho, this.rascunho);
        garantirCssCodigo();
        const tab = h('div.dif-tabela', { role: 'table', 'aria-label': 'Diferença entre disco e rascunho' });
        for (const l of linhasDiff) {
          const sinal = l.op === 'posta' ? '+' : l.op === 'tirada' ? '−' : ' ';
          const sp = h('span');
          if (langDiff.id !== 'texto' && l.texto && l.texto.length <= MAX_CHARS_LINHA) {
            emitirTokens(sp, tokenizarLinhas(l.texto, langDiff.id)[0] || []);
          } else {
            revelarEm(sp, l.texto);
          }
          tab.append(h(`div.dif-l.${l.op}`, { role: 'row' },
            h('span.n', l.antiga ? String(l.antiga) : ''),
            h('span.n', l.nova ? String(l.nova) : ''),
            h('span.s', sinal),
            sp,
          ));
        }
        diffEl = h('div.dif.arq-conflito-diff', tab);
      }
      blocoConflito = h('div.arq-conflito', { role: 'alert', 'data-conflito': '409' },
        h('div.faixa.erro',
          h('span.faixa-tit', 'Conflito ao salvar (409): o arquivo foi alterado no disco.'),
          h('span', 'Seu rascunho local foi preservado.'),
        ),
        h('div.acoes',
          botao('Ver diferença', { classe: 'pequeno', 'data-acao': 'conflito-diff' }, () => this.verDiferencaConflito()),
          botao('Recarregar do disco', { classe: 'pequeno', 'data-acao': 'conflito-recarregar' }, () => this.recarregarDoDiscoConflito()),
          botao('Salvar como cópia', { classe: 'pequeno', 'data-acao': 'conflito-copia' }, () => this.salvarComoCopiaConflito()),
          botao('Sobrescrever', { classe: 'perigo pequeno', 'data-acao': 'conflito-sobrescrever' }, () => this.sobrescreverConflito()),
        ),
        diffEl,
      );
    }

    const avisoExec = this.metaTexto && this.metaTexto.execucao_automatica === true
      ? h('div.faixa.vez', h('span.faixa-tit', 'Arquivo de execução automática (PS-A7).'), h('span', 'Salvar exige conta administrador e confirmação explícita.'))
      : null;

    return h('div.vis-editor-wrap', avisoExec, blocoConflito, barraEdit, ta);
  }

  // 8. Binários / Escritório
  montarBinario() {
    const urlBaixar = api.urlArquivoConteudo(this.area, this.caminho, this.no);
    const tit = h('h2');
    revelarEm(tit, this.nome);
    const camEl = h('dd.mono');
    revelarEm(camEl, this.caminho);
    return h('div.vis-bin-wrap',
      h('div.cartao.vis-bin-card',
        h('div.vis-bin-cab', icone('arquivo'), tit),
        h('p.apoio', 'Visualização direta não disponível para este tipo de arquivo binário.'),
        h('dl.no-detalhe',
          h('div', h('dt', 'Caminho'), camEl),
          h('div', h('dt', 'Tipo MIME'), h('dd.mono', txt(this.metaInicial.mime, 'application/octet-stream'))),
          h('div', h('dt', 'Tamanho'), h('dd.num', Number.isFinite(this.metaInicial.tamanho) ? bytes(this.metaInicial.tamanho) : '—')),
          h('div', h('dt', 'Modificado em'), h('dd.num', this.metaInicial.modificado_em ? dataHora(this.metaInicial.modificado_em) : '—')),
        ),
        h('div.acoes',
          botao('Baixar', { classe: 'primario', icone: 'baixar', 'data-acao': 'bin-baixar' }, () => dispararDownload(urlBaixar, this.nome)),
          botao('Copiar caminho', { icone: 'copiar', 'data-acao': 'bin-copiar' }, async () => {
            try {
              if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
                await navigator.clipboard.writeText(this.caminho);
                avisar(`Caminho copiado: ${this.caminho}`);
              }
            } catch { /* ignora */ }
          }),
        ),
      ),
    );
  }

  versaoSelecionadaMeta() {
    if (!this.versaoSel) return null;
    return this.versoesLista.find((v) => txt(v.sha) === this.versaoSel) || null;
  }

  montarDetalheVersao({ expandido = false } = {}) {
    if (!this.versaoDiff) return { el: null, ocultos: 0 };
    const meta = this.versaoSelecionadaMeta();
    const shaCheio = txt(this.versaoDiff.sha) || txt(this.versaoSel);
    const shaCurto = (meta && txt(meta.sha_curto)) || shaCheio.slice(0, 7) || 'commit';
    const estadoDiff = txt(this.versaoDiff.estado).toLowerCase();
    let ocultos = Array.isArray(this.versaoDiff.sinais) && this.versaoDiff.sinais.includes('anomalia_unicode') ? 1 : 0;

    let corpoDiff = null;
    let adicionadas = 0;
    let removidas = 0;
    if (this.versaoDiff.carregando) {
      corpoDiff = h('p.apoio.arq-ver-estado', `Carregando alterações de ${shaCurto}…`);
    } else if (this.versaoDiff.erro) {
      corpoDiff = h('div.nota.arq-ver-erro',
        h('p.alerta', this.versaoDiff.erro),
        botao('Tentar novamente', { classe: 'pequeno', 'data-acao': 'ver-diff-tentar' }, () => this.carregarDiffVersao(shaCheio)),
      );
    } else if (this.versaoDiff.semAlteracao) {
      corpoDiff = h('p.apoio.arq-ver-estado', this.versaoDiff.semAlteracao);
    } else if (estadoDiff === 'binario') {
      corpoDiff = h('p.apoio.arq-ver-estado', 'Alteração em arquivo binário (sem diff textual).');
    } else if (this.versaoDiff.mudanca) {
      corpoDiff = blocoMudanca(this.versaoDiff.mudanca, { n: 0 });
      realcarBlocosNaConversa(corpoDiff);
      adicionadas = Number(this.versaoDiff.mudanca.linhas_postas) || 0;
      removidas = Number(this.versaoDiff.mudanca.linhas_tiradas) || 0;
    } else if (this.versaoDiff.diff) {
      const rDiff = montarDiffUnificado(this.versaoDiff.diff, { caminho: this.caminho });
      ocultos += rDiff.ocultos;
      adicionadas = rDiff.adicionadas;
      removidas = rDiff.removidas;
      corpoDiff = this.versaoDiff.truncado
        ? h('div.arq-ver-diff-caixa', h('p.apoio.arq-ver-aviso', 'Diff truncado no limite de 1 MiB.'), rDiff.el)
        : rDiff.el;
    } else {
      corpoDiff = h('p.apoio.arq-ver-estado', 'Sem diff textual para exibir neste commit (pode ser merge, renomeação anterior ou alteração de metadados).');
    }

    const seloEstado = estadoDiff
      ? h(`span.selo${estadoDiff === 'criado' ? '.ok' : estadoDiff === 'apagado' ? '.erro' : ''}`, estadoDiff === 'binario' ? 'binário' : estadoDiff)
      : null;

    const resumoDelta = (adicionadas > 0 || removidas > 0)
      ? h('span.arq-ver-delta',
        adicionadas > 0 ? h('span.conta-mais', `+${adicionadas}`) : null,
        removidas > 0 ? h('span.conta-menos', `−${removidas}`) : null,
      )
      : null;

    const msgTexto = txt(meta && meta.mensagem) || txt(this.versaoDiff.mensagem) || 'Sem mensagem';
    const autorTexto = txt(meta && meta.autor) || txt(this.versaoDiff.autor) || '—';
    const dataTexto = txt(meta && meta.data) || txt(this.versaoDiff.data);
    const prov = normalizarProveniencia(meta || { mensagem: msgTexto }, this.versaoDiff.proveniencia);

    const msgEl = h('p.arq-ver-det-msg');
    ocultos += revelarEm(msgEl, msgTexto);

    const textoDiffParaPrompt = this.versaoDiff.diff || extrairTrechoDiffDeMudanca(this.versaoDiff.mudanca);
    const dispararCorrecao = (origemEl) => {
      const prompt = pedidoCorrigirCommit({
        caminho: this.caminho,
        sha: shaCheio,
        shaCurto,
        mensagem: msgTexto,
        autor: autorTexto,
        proveniencia: {
          agente: prov.rotuloAgente || prov.agente,
          modelo: prov.modelo,
          funcionario: prov.funcionario,
          sessao_id: prov.sessaoId,
          conversa_id: prov.conversaId,
          conversa_titulo: prov.conversaTitulo,
          entrega_id: prov.entregaId,
          contexto: prov.contexto,
          resumo: prov.resumo,
        },
        diff: textoDiffParaPrompt,
      });
      if (prov.chatId && !prov.chatEncerrado) {
        pedirNaSessao(prov.chatId, prompt, { origem: origemEl, fallbackCaixa: true });
      } else {
        pedirPraIa(prompt);
      }
    };

    let blocoProv = null;
    if (!this.versaoDiff.carregando) {
      const chips = [];
      if (prov.rotuloAgente || prov.modelo) {
        const iaEl = h('span.selo.arq-ver-ia', { 'data-ia-agente': prov.agente || 'ia' });
        ocultos += revelarEm(iaEl, [prov.rotuloAgente, prov.modelo].filter(Boolean).join(' · '));
        chips.push(iaEl);
      } else if (prov.rotuloOrigem) {
        chips.push(h('span.selo', prov.rotuloOrigem));
      }
      if (prov.funcionario) {
        const funcEl = h('span.mono.selo.arq-ver-func', { title: prov.funcionarioNome || `@${prov.funcionario}` });
        ocultos += revelarEm(funcEl, `@${prov.funcionario}`);
        chips.push(funcEl);
      }
      if (prov.entregaId) chips.push(h('span.mono.selo', `entrega #${prov.entregaId}`));
      if (prov.branch) {
        const brEl = h('span.mono.selo.arq-ver-branch');
        ocultos += revelarEm(brEl, prov.branch);
        chips.push(brEl);
      }
      if (prov.precisao === 'estimada') {
        chips.push(h('span.selo.vez', { title: 'Associado por janela de edição do arquivo' }, 'estimada'));
      }

      const linhasCtx = [];
      if (prov.conversaTitulo) {
        const titCtx = h('p.arq-ver-prov-tit');
        ocultos += revelarEm(titCtx, `Chat: ${prov.conversaTitulo}${prov.chatEncerrado ? ' (encerrado)' : ''}`);
        linhasCtx.push(titCtx);
      } else if (prov.chatRotulo) {
        const titCtx = h('p.arq-ver-prov-tit');
        ocultos += revelarEm(titCtx, `Chat: ${prov.chatRotulo}${prov.chatEncerrado ? ' (encerrado)' : ''}`);
        linhasCtx.push(titCtx);
      }
      if (prov.contexto) {
        const pCtx = h('p.arq-ver-prov-txt');
        ocultos += revelarEm(pCtx, prov.contexto);
        linhasCtx.push(h('div.arq-ver-prov-bloco', h('span.arq-ver-prov-rot', 'Contexto usado'), pCtx));
      }
      if (prov.resumo && prov.resumo !== prov.contexto && prov.resumo !== msgTexto) {
        const pRes = h('p.arq-ver-prov-txt');
        ocultos += revelarEm(pRes, prov.resumo);
        if (prov.contexto) {
          linhasCtx.push(h('details.arq-ver-ctx-extra', h('summary', 'Ver resumo'), pRes));
        } else {
          linhasCtx.push(h('div.arq-ver-prov-bloco', h('span.arq-ver-prov-rot', 'Resumo'), pRes));
        }
      }

      const acoesProv = [];
      if (podeEscrever()) {
        const rotCorrigir = prov.chatId
          ? (prov.chatEncerrado ? 'Corrigir com mesma IA' : 'Mandar corrigir neste chat')
          : 'Mandar IA corrigir';
        const btCorrigir = botao(rotCorrigir, {
          classe: prov.chatId ? 'primario pequeno' : 'pequeno',
          icone: 'conversas',
          'data-acao': 'ver-diff-corrigir',
        }, (ev) => dispararCorrecao(ev && ev.currentTarget));
        acoesProv.push(btCorrigir);
      }
      if (prov.chatId) {
        const btChat = botao(prov.chatEncerrado ? 'Abrir chat original' : 'Abrir chat', {
          classe: 'fantasma pequeno',
          icone: 'externo',
          'data-acao': 'ver-diff-abrir-chat',
          'data-abrir-sessao': prov.chatId,
        }, (ev) => emitir('abrir-sessao', { sessao: prov.chatId, origem: ev && ev.currentTarget }));
        acoesProv.push(btChat);
      }

      blocoProv = h('div.arq-ver-prov', { 'data-prov-conhecida': prov.conhecida ? '1' : '0' },
        chips.length ? h('div.arq-ver-prov-topo', chips) : h('p.apoio.arq-ver-prov-ausente', 'IA e chat de origem não registrados neste commit.'),
        linhasCtx.length ? h('div.arq-ver-prov-ctx', linhasCtx) : null,
        acoesProv.length ? h('div.arq-ver-prov-acoes', acoesProv) : null,
      );
    }

    const btCopiar = shaCheio
      ? botao('SHA', {
        classe: 'fantasma pequeno',
        icone: 'copiar',
        'data-acao': 'ver-diff-copiar-sha',
        title: `Copiar SHA ${shaCheio}`,
        rotuloAria: 'Copiar SHA completo do commit',
      }, async () => {
        try {
          if (navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
            await navigator.clipboard.writeText(shaCheio);
            avisar(`SHA copiado: ${shaCurto}`);
          }
        } catch { /* ignora */ }
      })
      : null;

    const btExpandir = botao(expandido ? 'Voltar ao arquivo' : 'Expandir', {
      classe: `fantasma pequeno${expandido ? ' ativa' : ''}`,
      icone: expandido ? 'voltar' : 'foco',
      'data-acao': 'ver-diff-expandir',
      'aria-pressed': expandido ? 'true' : 'false',
    }, () => {
      this.versaoDiffExpandido = !this.versaoDiffExpandido;
      this.render();
    });

    const btFechar = botao('', {
      classe: 'fantasma pequeno icone',
      icone: 'fechar',
      rotuloAria: 'Fechar diff do commit',
      'data-acao': 'ver-diff-fechar',
    }, () => this.fecharDiffVersao());

    const el = h(`section.arq-ver-detalhe${expandido ? '.expandido' : ''}`, {
      'aria-label': `Alterações do commit ${shaCurto}`,
      'data-ver-detalhe-sha': shaCheio,
    },
      h('div.arq-ver-det-cab',
        h('div.arq-ver-det-esq',
          h('span.mono.selo', shaCurto),
          seloEstado,
          this.versaoDiff.truncado ? h('span.selo.vez', 'truncado') : null,
          resumoDelta,
        ),
        h('div.arq-ver-det-acoes', btCopiar, btExpandir, btFechar),
      ),
      h('div.arq-ver-det-meta',
        msgEl,
        h('span.apoio', `${autorTexto}${dataTexto ? ` · ${dataHora(dataTexto)}` : ''}`),
      ),
      blocoProv,
      corpoDiff,
    );
    return { el, ocultos };
  }

  montarColunaVersoes() {
    if (!this.versoesAberto) return { el: null, ocultos: 0 };
    let ocultos = 0;
    let corpo;
    if (this.versoesEstado === 'carregando') {
      corpo = h('p.apoio', 'Lendo histórico de versões…');
    } else if (this.versoesEstado === 'indisponivel') {
      corpo = h('p.apoio', 'Histórico git não disponível para este arquivo.');
    } else if (this.versoesEstado === 'erro') {
      corpo = h('div.nota',
        h('p', this.versoesErroMsg || 'Não foi possível ler as versões.'),
        botao('Tentar novamente', { classe: 'pequeno' }, () => this.carregarVersoes()),
      );
    } else if (!this.versoesLista.length) {
      corpo = h('div.arq-ver-vazio',
        h('p.apoio', 'Nenhum commit encontrado para este arquivo no repositório da área.'),
        h('p.apoio', 'Arquivos novos sem commit ou dentro de sub-repositórios próprios ainda não aparecem aqui.'),
      );
    } else {
      corpo = h('ul.arq-versoes-lista', this.versoesLista.map((v) => {
        const sha = txt(v.sha);
        const curto = txt(v.sha_curto) || sha.slice(0, 7);
        const ativa = this.versaoSel === sha;
        const prov = normalizarProveniencia(v);
        const msg = h('span.arq-ver-msg');
        ocultos += revelarEm(msg, txt(v.mensagem, 'Sem mensagem'));

        const seloIa = (prov.rotuloAgente || prov.modelo)
          ? (() => {
            const sp = h('span.selo.arq-ver-ia', { 'data-ia-agente': prov.agente || 'ia' });
            ocultos += revelarEm(sp, prov.rotuloAgente || prov.modelo);
            return sp;
          })()
          : (prov.rotuloOrigem && prov.origem !== 'manual' ? h('span.selo', prov.rotuloOrigem) : null);

        const seloFunc = prov.funcionario
          ? (() => {
            const sp = h('span.mono.arq-ver-func-mini');
            ocultos += revelarEm(sp, `@${prov.funcionario}`);
            return sp;
          })()
          : null;

        const seloChat = prov.conversaId && /^\d+$/.test(prov.conversaId)
          ? h('span.mono.arq-ver-chat-mini', `#${prov.conversaId}`)
          : null;

        return h('li',
          h('button.arq-ver-item', {
            type: 'button',
            classe: ativa ? 'ativa' : '',
            'aria-pressed': ativa ? 'true' : 'false',
            'data-ver-sha': sha,
            on: { click: () => this.carregarDiffVersao(sha) },
          },
            h('span.arq-ver-item-topo',
              h('span.mono.selo', curto),
              seloIa,
              seloFunc,
              seloChat,
            ),
            msg,
            h('span.apoio', `${txt(v.autor, '—')}${v.data ? ` · ${dataHora(v.data)}` : ''}`),
          ),
        );
      }));
    }

    let detalhe = null;
    if (this.versaoDiff && !this.versaoDiffExpandido) {
      const rDet = this.montarDetalheVersao({ expandido: false });
      detalhe = rDet.el;
      ocultos += rDet.ocultos;
    }

    const total = this.versoesEstado === 'ok' ? this.versoesLista.length : 0;
    const el = h('aside.arq-versoes', { 'aria-label': 'Histórico de versões do arquivo' },
      h('div.arq-versoes-cab',
        h('strong', total > 0 ? `Versões (${total})` : 'Versões'),
        h('div.arq-versoes-cab-acoes',
          botao('', {
            classe: 'fantasma pequeno icone',
            icone: 'recarregar',
            rotuloAria: 'Atualizar histórico de versões',
            title: 'Atualizar versões',
            'data-acao': 'arq-versoes-recarregar',
          }, () => this.carregarVersoes()),
          botao('', { classe: 'fantasma pequeno icone', icone: 'fechar', rotuloAria: 'Fechar versões' }, () => {
            this.versoesAberto = false;
            this.versaoDiffExpandido = false;
            this.render();
          }),
        ),
      ),
      detalhe,
      corpo,
    );
    return { el, ocultos };
  }

  _calcularChaveCorpo() {
    if (this.versaoDiffExpandido && this.versaoDiff && this.versoesAberto) {
      const d = this.versaoDiff;
      return `diff:${d.sha || ''}:${d.carregando ? 1 : 0}:${d.estado || ''}:${d.semAlteracao ? 1 : 0}:${d.mudanca ? 1 : 0}:${d.erro || ''}:${(d.diff || '').length}`;
    }
    if (this.carregando) return 'carregando';
    if (this.erro) return `erro:${this.erro.status || ''}:${this.erro.codigo || ''}:${this.tipo}`;
    if (this.modo === 'editar') {
      const c = this.conflito409;
      return `editar:${this.area}:${this.caminho}:${this.revisaoMidia}:${this.podeEditarArquivo() ? 1 : 0}:${c ? `${c.etagAtual}:${c.mostrarDiff ? 1 : 0}:${(c.conteudoRemoto || '').length}` : ''}`;
    }
    if (this.tipo === 'video' || this.tipo === 'audio' || this.tipo === 'binario') {
      return `${this.tipo}:${this.area}:${this.caminho}:${this.no}:${this.revisaoMidia}`;
    }
    if (this.tipo === 'imagem' || (this.tipo === 'svg' && this.modo === 'previa')) {
      return `img:${this.area}:${this.caminho}:${this.no}:${this.revisaoMidia}:${this.imgOriginal ? 1 : 0}`;
    }
    if ((this.tipo === 'markdown' || this.tipo === 'texto') && this.modo === 'previa') {
      return `md:${this.area}:${this.caminho}:${this.revisaoMidia}:${this.conteudoDisco.length}`;
    }
    if (this.tipo === 'html' && this.modo === 'previa') {
      return `html:${this.area}:${this.caminho}:${this.no}:${this.revisaoMidia}`;
    }
    if (this.tipo === 'pdf') {
      return `pdf:${this.area}:${this.caminho}:${this.paginaPdf}:${this.zoom}:${this.metaPdf ? this.metaPdf.paginas : 0}`;
    }
    if (this.tipo === 'csv' && this.modo === 'tabela') {
      return `csv:${this.area}:${this.caminho}:${this.paginaCsv}:${this.revisaoMidia}:${this.conteudoDisco.length}`;
    }
    return `cod:${this.area}:${this.caminho}:${this.no}:${this.revisaoMidia}:${this.conteudoDisco.length}:${this.mostrarTodasLinhas ? 1 : 0}`;
  }

  _calcularChaveVersoes() {
    if (!this.versoesAberto) return 'fechada';
    const d = this.versaoDiff;
    return `aberta:${this.versoesEstado}:${this.versoesErroMsg}:${this.versoesLista.length}:${this.versaoSel || ''}:${this.versaoDiffExpandido ? 1 : 0}:${d ? `${d.sha || ''}:${d.carregando ? 1 : 0}:${d.estado || ''}:${d.semAlteracao ? 1 : 0}:${d.mudanca ? 1 : 0}:${d.erro || ''}:${(d.diff || '').length}` : ''}`;
  }

  _garantirCasca() {
    if (this._cascaMontada && this._section && this._section.parentNode === this.raiz) return;
    this._cabHost = h('div.arq-cab-host');
    this._faixaNuvemHost = h('div.arq-faixa-nuvem-host');
    this._faixaM73Host = h('div.arq-faixa-m73-host');
    this._conteudoHost = h('div.arq-conteudo-host');
    this._versoesHost = h('div.arq-versoes-host');
    this._principal = h('div.arq-principal', this._faixaNuvemHost, this._faixaM73Host, this._conteudoHost);
    this._corpo = h('div.arq-corpo', this._principal);
    this._section = h('section.arq-vis', { 'data-arq-tipo': this.tipo, 'data-arq-caminho': this.caminho }, this._cabHost, this._corpo);
    limpar(this.raiz, this._section);
    this._cascaMontada = true;
    this._chaveCorpo = null;
    this._chaveVersoes = null;
  }

  render() {
    if (this.destruido || !this.raiz) return;
    this._garantirCasca();
    this._section.setAttribute('data-arq-tipo', this.tipo);
    this._section.setAttribute('data-arq-caminho', this.caminho);

    // 1. Conteúdo principal: só recria (e só limpa mídia/iframe) quando a chave de conteúdo muda!
    const chaveCorpo = this._calcularChaveCorpo();
    if (chaveCorpo !== this._chaveCorpo) {
      limparMidiaEFrames(this._conteudoHost);
      this._codCtx = null;
      this._imgCtx = null;
      this._mdCtx = null;
      let ocultosC = 0;
      let conteudoEl;
      if (this.versaoDiffExpandido && this.versaoDiff && this.versoesAberto) {
        const rExp = this.montarDetalheVersao({ expandido: true });
        conteudoEl = rExp.el;
        ocultosC += rExp.ocultos;
      } else if (this.carregando) {
        conteudoEl = h('div.vazio', h('p.apoio', `Carregando ${this.nome}…`));
      } else if (this.erro) {
        const msg = this.tipo === 'pdf'
          ? 'Não deu pra mostrar. Baixar?'
          : mensagemAmigavel(this.erro);
        conteudoEl = h('div.vis-bin-wrap',
          h('div.cartao.vis-fallback',
            h('h3', msg),
            h('div.acoes',
              botao('Tentar novamente', { classe: 'pequeno' }, () => this.carregar()),
              this.erro.status !== 403
                ? botao('Baixar', { classe: 'primario pequeno', icone: 'baixar' }, () => dispararDownload(api.urlArquivoConteudo(this.area, this.caminho, this.no), this.nome))
                : null,
            ),
          ),
        );
      } else if (this.modo === 'editar') {
        conteudoEl = this.montarEditor();
      } else if (this.tipo === 'video') {
        conteudoEl = this.montarVideo();
      } else if (this.tipo === 'imagem' || (this.tipo === 'svg' && this.modo === 'previa')) {
        conteudoEl = this.montarImagem();
      } else if (this.tipo === 'audio') {
        conteudoEl = this.montarAudio();
      } else if ((this.tipo === 'markdown' || this.tipo === 'texto') && this.modo === 'previa') {
        const r = this.montarMarkdown();
        conteudoEl = r.el;
        ocultosC += r.ocultos;
      } else if (this.tipo === 'html' && this.modo === 'previa') {
        conteudoEl = this.montarHtmlPrevia();
      } else if (this.tipo === 'pdf') {
        conteudoEl = this.montarPdf();
      } else if (this.tipo === 'csv' && this.modo === 'tabela') {
        const r = this.montarCsvTabela();
        conteudoEl = r.el;
        ocultosC += r.ocultos;
      } else if (this.tipo === 'binario') {
        conteudoEl = this.montarBinario();
      } else {
        const r = this.montarCodigo();
        conteudoEl = r.el;
        ocultosC += r.ocultos;
      }
      this._ocultosConteudo = ocultosC;
      this._chaveCorpo = chaveCorpo;
      limpar(this._conteudoHost, conteudoEl);
    } else {
      if (this._codCtx) this._codCtx.atualizarFaixa();
      if (this._imgCtx) this._sincronizarImgEstado();
      if (this._mdCtx) this._mdCtx.sincronizar();
    }

    // 2. Painel de versões: atualiza apenas quando o estado das versões muda.
    const chaveVersoes = this._calcularChaveVersoes();
    if (chaveVersoes !== this._chaveVersoes) {
      const rVersoes = this.montarColunaVersoes();
      this._ocultosVersoes = rVersoes.ocultos;
      this._chaveVersoes = chaveVersoes;
      const temDiffLateral = Boolean(rVersoes.el && this.versaoDiff && !this.versaoDiffExpandido);
      this._corpo.className = rVersoes.el ? (temDiffLateral ? 'arq-corpo com-versoes com-diff' : 'arq-corpo com-versoes') : 'arq-corpo';
      if (rVersoes.el) {
        limpar(this._versoesHost, rVersoes.el);
        if (this._versoesHost.parentNode !== this._corpo) this._corpo.append(this._versoesHost);
      } else if (this._versoesHost.parentNode === this._corpo) {
        this._versoesHost.remove();
        limpar(this._versoesHost);
      }
    }

    // 3. Faixas e cabeçalho (sem destruir _conteudoHost)
    let ocultos = contarOcultos(this.caminho);
    if (this.metaTexto && this.metaTexto.anomalia_unicode === true && ocultos === 0) ocultos = 1;
    ocultos += this._ocultosConteudo + this._ocultosVersoes;

    const alertaM73 = ocultos > 0
      ? h('div.faixa.erro.arq-m73',
        h('span.faixa-tit', 'Caracteres ocultos ou bidi revelados (M-73).'),
        h('span', `${ocultos} ocorrência(s) destacada(s) como U+XXXX.`),
        botaoPedirIa(
          () => pedidoInvestigarM73({ origem: 'no arquivo aberto', quantidade: ocultos, detalhe: this.caminho }),
          { classe: 'pequeno', origem: 'arquivo-m73', rotuloAria: 'Pedir pra IA investigar alerta M-73 neste arquivo' },
        ),
      )
      : null;
    limpar(this._faixaM73Host, alertaM73);

    const faixaNuvem = this.somenteNuvem
      ? faixaSomenteNuvem({
        nuvem: this.nuvem,
        ocupado: this.trazendoNuvem,
        aoTrazer: podeEscrever()
          ? async () => {
            if (this.trazendoNuvem) return;
            this.trazendoNuvem = true;
            this.render();
            const ok = await executarTrazerDisco({
              area: this.area,
              vinculoId: this.nuvem && this.nuvem.vinculo_id ? this.nuvem.vinculo_id : '',
              origem: 'area',
              caminho: this.caminho,
            });
            this.trazendoNuvem = false;
            if (ok) {
              this.somenteNuvem = false;
              if (this.nuvem) this.nuvem = { ...this.nuvem, estado: 'sincronizado' };
              await this.carregar();
              return;
            }
            this.render();
          }
          : null,
      })
      : null;
    limpar(this._faixaNuvemHost, faixaNuvem);

    limpar(this._cabHost, this.montarCabecalho(ocultos));
  }
}

const abasVis = new Map(); // aba.id -> VisualizadorArquivo (gerido no módulo lazy)

export function desmontarAbaArquivo(abaId) {
  const vis = abasVis.get(abaId);
  if (vis) {
    vis.destruir();
    abasVis.delete(abaId);
  }
}

export function limparAbasArquivo() {
  for (const vis of abasVis.values()) vis.destruir();
  abasVis.clear();
}

export function montarAbaArquivo(aba, box, area, hooks = {}) {
  desmontarAbaArquivo(aba.id);
  const vis = new VisualizadorArquivo(box, {
    area,
    caminho: aba.caminho,
    no: aba.no || '',
    meta: aba.meta || {},
    linha: aba.linha || null,
    modo: aba.modo || null,
    abrirVersoes: !!aba.abrirVersoes,
    ...hooks,
  });
  abasVis.set(aba.id, vis);
  return vis;
}

export function notificarAbaArquivo(abaId, opcoes = {}) {
  const vis = abasVis.get(abaId);
  if (!vis) return;
  if (opcoes.no !== undefined) {
    const novoNo = typeof opcoes.no === 'string' ? opcoes.no.trim() : '';
    if (novoNo !== vis.no) {
      vis.no = novoNo;
      vis.carregar();
    }
  }
  if (opcoes.linha) vis.irParaLinha(opcoes.linha);
  const m = opcoes.modo ? vis.modoInicialValido(opcoes.modo) : null;
  if (m && m !== vis.modo) vis.definirModo(m);
  if (opcoes.abrirVersoes && !vis.versoesAberto) {
    vis.versoesAberto = true;
    vis.carregarVersoes();
  }
}
