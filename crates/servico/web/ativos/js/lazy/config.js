// Vista Configurações: Conta, Áreas (CRUD admin com etag_base e 8 cores fechadas),
// Aparência (tema, paleta, matiz da marca, cantos e texto), Sobre e as seções N4
// (W-68..W-71, W-136..W-139), cada uma num módulo lazy n4t-* carregado só quando a seção abre. Menu lateral
// no desktop, <select> + Anterior/Próxima no celular.

import { h, botao, limpar } from '../dom.js';
import {
  estado, ouvir, emitir, souAdmin, CORES_AREA, normalizarAreas, sinalAreaAtual, geracaoValida, logado, vistaVisivel,
  lerPref, salvarPref, removerPref, validarLista,
} from '../estado.js';
import { api, ErroApi, ehIndisponivel, mensagemAmigavel } from '../api.js';
import { abrirDialogo, confirmar, avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { esqueleto } from '../vistas.js';
import { txt, PRODUTO } from '../util.js';
import { carregarCssN4, blocoErroN4 } from './n4t-comum.js';
import { trocarVistaSuave } from './motion.js';

export const SECOES_CONFIG = [
  ['conta', 'Conta'],
  ['pessoas', 'Pessoas e acessos'],
  ['avisos', 'Avisos'],
  ['agentes', 'Agentes e consumo'],
  ['trabalho', 'Roteador e permissões'],
  ['filtros-revisao', 'Filtros de revisão'],
  ['ditado', 'Voz'],
  ['empresa', 'Empresa'],
  ['instalacao', 'Onde roda'],
  ['rede', 'Rede e firewall'],
  ['meu-uso-rede', 'Meu uso de rede'],
  ['atualizacoes', 'Atualizações'],
  ['areas', 'Áreas'],
  ['aparencia', 'Aparência'],
  ['ajuda', 'Ajuda'],
  ['sobre', 'Sobre'],
];

/** 4 grupos temáticos exibidos no menu lateral desktop e em `<optgroup>` no celular. */
export const GRUPOS_CONFIG = [
  ['voce', 'Você', ['conta', 'aparencia', 'avisos']],
  ['ia-voz', 'IA e Voz', ['agentes', 'trabalho', 'filtros-revisao', 'ditado']],
  ['organizacao', 'Organização', ['empresa', 'pessoas', 'areas']],
  ['sistema', 'Sistema', ['instalacao', 'rede', 'meu-uso-rede', 'atualizacoes', 'ajuda']],
];

const souPessoa = () => !!estado.eu && estado.eu.tipo_ator === 'pessoa';
const soApps = () => !!estado.eu && estado.eu.escopo_acesso === 'so_apps';

/** Quem vê cada seção (W-73: o que é só de administrador nem aparece para os outros). */
export function secaoVisivel(id) {
  const admin = souAdmin() && souPessoa();
  switch (id) {
    case 'pessoas':
    case 'instalacao':
    case 'rede':
      return admin && !soApps();
    case 'meu-uso-rede':
      return souPessoa() && !admin && !soApps();
    case 'agentes':
      return souPessoa() && !soApps();
    case 'trabalho':
    case 'filtros-revisao':
    case 'ditado':
    case 'empresa':
    case 'areas':
    case 'atualizacoes':
      return !soApps();
    default:
      return true;
  }
}

// Seção → módulo lazy e o painel que ele exporta.
const PAINEIS_N4 = {
  conta: ['a', 'PainelContaExtra'],
  pessoas: ['a', 'PainelPessoas'],
  avisos: ['a', 'PainelAvisos'],
  trabalho: ['a', 'PainelTrabalho'],
  'filtros-revisao': ['filtros', 'PainelFiltrosRevisao'],
  ditado: ['a', 'PainelDitado'],
  empresa: ['b', 'PainelEmpresa'],
  instalacao: ['b', 'PainelInstalacao'],
  atualizacoes: ['b', 'PainelAtualizacoes'],
  ajuda: ['b', 'PainelAjuda'],
  agentes: ['agentes', 'PainelAgentes'],
  rede: ['rede', 'PainelRedeAdmin'],
  'meu-uso-rede': ['rede', 'PainelUsoRede'],
};
const CARREGAR_MODULO = {
  a: () => import('./n4t-config-a.js'),
  b: () => import('./n4t-config-b.js'),
  agentes: () => import('./n4t-config-agentes.js'),
  filtros: () => import('./n4t-filtros-revisao.js'),
  rede: () => import('./n4t-rede.js'),
};

const ROTULOS_COR = {
  neutro: 'Neutro',
  azul: 'Azul',
  verde: 'Verde',
  ambar: 'Âmbar',
  coral: 'Coral',
  roxo: 'Roxo',
  ciano: 'Ciano',
  rosa: 'Rosa',
};

// Aparência: `portal.aparencia` vira atributos no <html>. O tema.js copia a escolha guardada antes da
// primeira pintura e liga o css/lazy/config.css, onde estão as regras de cada valor (scripts/gerar-aparencia.mjs).
// O padrão é a Grade: o tema.js liga o css/lazy/config.css em toda carga (blocking=render), sem bytes no
// pacote inicial (C-33); a Old School do app.css fica como opção.
// Paletas: `[id, nome, apoio, soEscura]`. A Grade mora no css/lazy/config.css e a Old School no
// app.css. As outras moram cada uma no seu css/lazy/paleta-<id>.css (scripts/gerar-paletas.mjs): o tema.js
// liga o da guardada antes da primeira pintura e esta tela liga os demais ao abrir, para as amostras e
// para a troca não piscar.
export const PALETAS = Object.freeze([
  ['grade', 'Grade (padrão)', 'Cor da marca à escolha'],
  ['oldschool', 'Old School', 'Grafite e amarelo'],
  ['matrix', 'Matrix', 'Verde de fósforo sobre preto', true],
  ['ambar', 'Âmbar', 'Terminal de fósforo âmbar', true],
  ['contraste', 'Alto contraste', 'Preto, branco e bordas fortes'],
  ['neutro', 'Neutro', 'Cinza sem cor de marca'],
  ['noturno', 'Noturno', 'Azul de céu à noite'],
  ['solar', 'Solar', 'Creme quente e azul petróleo'],
  ['sepia', 'Sépia', 'Papel envelhecido e tinta azul'],
  ['lavanda', 'Lavanda', 'Violeta suave'],
]);
const PALETAS_FIXAS = ['grade', 'oldschool'];
/** Versão do formato guardado: o tema.js só liga arquivo de paleta para escolha gravada nesta versão. */
export const VERSAO_APARENCIA = 2;

/** Liga o CSS de uma paleta nova (uma vez só); as duas fixas não têm arquivo. Devolve o `<link>` ou null. */
export function ligarPaleta(id, doc = typeof document !== 'undefined' ? document : null, base = import.meta.url) {
  if (!doc || !doc.head || PALETAS_FIXAS.includes(id) || !PALETAS.some(([p]) => p === id) || !/^https?:/.test(base)) return null;
  const href = new URL(`../../css/lazy/paleta-${id}.css`, base).href;
  const ja = doc.querySelector(`link[rel="stylesheet"][href$="/css/lazy/paleta-${id}.css"]`);
  if (ja) return ja;
  const link = doc.createElement('link');
  link.rel = 'stylesheet';
  link.href = href;
  doc.head.append(link);
  return link;
}
export const APARENCIA_PADRAO = Object.freeze({ paleta: 'grade', matiz: 268, cantos: 'arredondados', texto: 'padrao' });

/** Matiz de 5 em 5 graus ou a Ultramar (268), as que têm regra no css/lazy/config.css. */
export function matizValida(v) {
  return Number.isInteger(v) && v >= 0 && v < 360 && (v % 5 === 0 || v === 268);
}

export function normalizarAparencia(v) {
  const o = v && typeof v === 'object' ? v : {};
  const m = /^\d{1,3}$/.test(String(o.matiz)) ? Number(o.matiz) : NaN;
  return {
    paleta: validarLista(o.paleta, PALETAS.map(([id]) => id), APARENCIA_PADRAO.paleta),
    matiz: matizValida(m) ? m : APARENCIA_PADRAO.matiz,
    cantos: validarLista(o.cantos, ['arredondados', 'retos'], APARENCIA_PADRAO.cantos),
    texto: validarLista(o.texto, ['padrao', 'grande'], APARENCIA_PADRAO.texto),
  };
}

/**
 * Escolha guardada antes das paletas com nome (sem `v`): só existiam a Grade e a paleta do app.css.
 * Então paleta guardada que não é da lista de hoje era a do app.css, e vira `oldschool`. Não há
 * tabela com o id antigo: a regra olha a versão, não o nome.
 */
export function migrarAparencia(v) {
  if (!v || typeof v !== 'object' || v.v === VERSAO_APARENCIA) return v;
  const conhecida = PALETAS.some(([id]) => id === v.paleta);
  return typeof v.paleta === 'string' && v.paleta && !conhecida ? { ...v, paleta: 'oldschool' } : v;
}

const IDS_TEXTO_CHAT = ['pp', 'p', 'm', 'g'];
const MODOS_NAV = ['topo', 'lateral'];

function lerTextoChatGuardado() {
  try {
    const o = JSON.parse(lerPref('portal.aparencia') || 'null');
    return o && typeof o === 'object' && IDS_TEXTO_CHAT.includes(o.textoChat) ? o.textoChat : null;
  } catch {
    return null;
  }
}

export function lerNavegacao() {
  try {
    const o = JSON.parse(lerPref('portal.aparencia') || 'null');
    return o && typeof o === 'object' && o.nav === 'lateral' ? 'lateral' : 'topo';
  } catch {
    return 'topo';
  }
}

export function definirNavegacao(modo, doc = typeof document !== 'undefined' ? document : null) {
  const alvo = validarLista(modo, MODOS_NAV, 'topo');
  let atual = null;
  try {
    atual = JSON.parse(lerPref('portal.aparencia') || 'null');
  } catch {
    atual = null;
  }
  const base = atual && typeof atual === 'object' && !Array.isArray(atual) ? { ...atual } : {};
  if (alvo === 'lateral') base.nav = 'lateral';
  else delete base.nav;
  const chavesUteis = Object.keys(base).filter((k) => k !== 'v');
  if (chavesUteis.length === 0) removerPref('portal.aparencia');
  else salvarPref('portal.aparencia', JSON.stringify({ ...base, v: VERSAO_APARENCIA }));
  if (doc && doc.documentElement) {
    piscarSemTransicao(doc);
    if (alvo === 'lateral') doc.documentElement.setAttribute('data-nav', 'lateral');
    else doc.documentElement.removeAttribute('data-nav');
  }
  return alvo;
}

/** True se este aparelho definiu preferência pessoal (paleta, matiz, cantos ou texto). */
export function temPreferenciaPessoalAparencia() {
  try {
    const o = JSON.parse(lerPref('portal.aparencia') || 'null');
    if (!o || typeof o !== 'object' || Array.isArray(o)) return false;
    return ['paleta', 'matiz', 'cantos', 'texto'].some((k) => o[k] !== undefined);
  } catch {
    return false;
  }
}

/** Normaliza payload de GET /api/v1/publico/aparencia ou GET /api/v1/config/aparencia. */
export function normalizarAparenciaEmpresa(v) {
  const o = v && typeof v === 'object' ? v : {};
  const paleta = validarLista(o.paleta, PALETAS.map(([id]) => id), APARENCIA_PADRAO.paleta);
  const m = /^\d{1,3}$/.test(String(o.matiz)) ? Number(o.matiz) : NaN;
  const matiz = paleta === 'grade' && matizValida(m) ? m : APARENCIA_PADRAO.matiz;
  return {
    paleta,
    matiz,
    versao: typeof o.versao === 'string' || Number.isFinite(Number(o.versao)) ? o.versao : null,
  };
}

/** Aplica a aparência padrão da empresa no <html> quando a pessoa não tem preferência pessoal. */
export function aplicarAtributosEmpresa(apEmp, doc = typeof document !== 'undefined' ? document : null) {
  if (!apEmp || !doc || !doc.documentElement || temPreferenciaPessoalAparencia()) return false;
  const norm = normalizarAparenciaEmpresa(apEmp);
  ligarPaleta(norm.paleta, doc);
  doc.documentElement.setAttribute('data-paleta', norm.paleta);
  if (norm.paleta === 'grade') doc.documentElement.setAttribute('data-matiz', String(norm.matiz));
  else doc.documentElement.removeAttribute('data-matiz');
  return true;
}

let promAparenciaPublica = null;

/**
 * Busca `GET /api/v1/publico/aparencia` (sem disparar 401; funciona na tela #acesso e logado)
 * e aplica o padrão da empresa no <html> se a pessoa não definiu preferência pessoal.
 */
export async function aplicarPadraoEmpresaSeSemPreferencia({ forcar = false, doc = typeof document !== 'undefined' ? document : null } = {}) {
  if (doc && doc.documentElement && !temPreferenciaPessoalAparencia()) {
    const pre = doc.documentElement.getAttribute('data-paleta');
    if (pre && PALETAS.some(([id]) => id === pre)) ligarPaleta(pre, doc);
  }
  if (!forcar && estado.aparenciaEmpresa) {
    aplicarAtributosEmpresa(estado.aparenciaEmpresa, doc);
    return estado.aparenciaEmpresa;
  }
  if (promAparenciaPublica && !forcar) return promAparenciaPublica;
  if (typeof fetch !== 'function') return estado.aparenciaEmpresa || null;
  promAparenciaPublica = (async () => {
    try {
      const resp = await fetch('/api/v1/publico/aparencia', {
        headers: { Accept: 'application/json' },
        credentials: 'same-origin',
        cache: 'no-cache',
      });
      if (!resp || !resp.ok) return null;
      const dados = await resp.json().catch(() => null);
      if (!dados || typeof dados !== 'object' || dados.ok === false || !dados.paleta) return null;
      const norm = normalizarAparenciaEmpresa(dados);
      estado.aparenciaEmpresa = norm;
      aplicarAtributosEmpresa(norm, doc);
      return norm;
    } catch {
      return null;
    } finally {
      promAparenciaPublica = null;
    }
  })();
  return promAparenciaPublica;
}

export function piscarSemTransicao(doc = typeof document !== 'undefined' ? document : null) {
  if (!doc || !doc.documentElement) return;
  const r = doc.documentElement;
  r.setAttribute('data-trocando-tema', '1');
  if (typeof globalThis.requestAnimationFrame === 'function') {
    globalThis.requestAnimationFrame(() => globalThis.requestAnimationFrame(() => r.removeAttribute('data-trocando-tema')));
  } else {
    r.removeAttribute('data-trocando-tema');
  }
}

/** Remove preferência pessoal de paleta/matiz/cantos/texto (preservando textoChat e nav) e aplica padrão da empresa. */
export function seguirPadraoEmpresa(doc = typeof document !== 'undefined' ? document : null) {
  const textoChat = lerTextoChatGuardado();
  const nav = lerNavegacao() === 'lateral' ? 'lateral' : null;
  const extras = { ...(textoChat ? { textoChat } : {}), ...(nav ? { nav } : {}) };
  if (Object.keys(extras).length) salvarPref('portal.aparencia', JSON.stringify({ ...extras, v: VERSAO_APARENCIA }));
  else removerPref('portal.aparencia');
  const alvo = estado.aparenciaEmpresa
    ? { ...APARENCIA_PADRAO, paleta: estado.aparenciaEmpresa.paleta, matiz: estado.aparenciaEmpresa.matiz }
    : { ...APARENCIA_PADRAO };
  if (doc && doc.documentElement) {
    const aplicar = () => {
      piscarSemTransicao(doc);
      ligarPaleta(alvo.paleta, doc);
      doc.documentElement.setAttribute('data-paleta', alvo.paleta);
      if (alvo.paleta === 'grade') doc.documentElement.setAttribute('data-matiz', String(alvo.matiz));
      else doc.documentElement.removeAttribute('data-matiz');
      doc.documentElement.setAttribute('data-cantos', APARENCIA_PADRAO.cantos);
      doc.documentElement.setAttribute('data-texto', APARENCIA_PADRAO.texto);
    };
    trocarVistaSuave(aplicar);
  }
  return alvo;
}

function guardarAparencia(ap) {
  const textoChat = lerTextoChatGuardado();
  const nav = lerNavegacao() === 'lateral' ? 'lateral' : null;
  const extras = { ...(textoChat ? { textoChat } : {}), ...(nav ? { nav } : {}) };
  const emp = estado.aparenciaEmpresa;
  const empDiferente = Boolean(emp && (emp.paleta !== APARENCIA_PADRAO.paleta || (emp.paleta === 'grade' && emp.matiz !== APARENCIA_PADRAO.matiz)));
  const ehPadrao = !empDiferente && Object.keys(APARENCIA_PADRAO).every((k) => ap[k] === APARENCIA_PADRAO[k]);
  if (ehPadrao) {
    if (Object.keys(extras).length) salvarPref('portal.aparencia', JSON.stringify({ ...extras, v: VERSAO_APARENCIA }));
    else removerPref('portal.aparencia');
  } else {
    const salvo = { ...ap, ...extras, v: VERSAO_APARENCIA };
    salvarPref('portal.aparencia', JSON.stringify(salvo));
  }
  if (typeof document !== 'undefined' && document.documentElement) {
    const aplicar = () => {
      piscarSemTransicao();
      ligarPaleta(ap.paleta);
      for (const [k, v] of Object.entries(atributosAparencia(ap))) document.documentElement.setAttribute(k, v);
    };
    trocarVistaSuave(aplicar);
  }
  return ap;
}

/** Lê a escolha guardada; a que veio do formato antigo é regravada no formato de hoje na primeira leitura. */
export function lerAparencia() {
  let v = null;
  try {
    v = JSON.parse(lerPref('portal.aparencia') || 'null');
  } catch {
    v = null;
  }
  const ap = normalizarAparencia(migrarAparencia(v));
  if (v && typeof v === 'object' && v.v !== VERSAO_APARENCIA) guardarAparencia(ap);
  return ap;
}

export function atributosAparencia(ap) {
  return { 'data-paleta': ap.paleta, 'data-matiz': String(ap.matiz), 'data-cantos': ap.cantos, 'data-texto': ap.texto };
}

/** Junta a mudança à escolha guardada (igual ao padrão apaga a chave) e aplica no <html>. */
export function definirAparencia(parcial) {
  return guardarAparencia(normalizarAparencia({ ...lerAparencia(), ...(parcial || {}) }));
}

/** Atalhos de cor da marca; scripts/gerar-aparencia.mjs escreve uma regra pra cada (o teste confere). */
export const MATIZES_NOMEADAS = [
  [268, 'Ultramar'],
  [245, 'Índigo'],
  [230, 'Cobalto'],
  [200, 'Petróleo'],
  [165, 'Esmeralda'],
  [285, 'Violeta'],
  [315, 'Ameixa'],
  [350, 'Framboesa'],
  [30, 'Tijolo'],
];

/** CSS da Aparência e da tela (style-src 'self', zero inline style); o tema.js pode já ter ligado. */
function garantirCssConfig() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-lazy-config') || document.querySelector('link[rel="stylesheet"][href$="/css/lazy/config.css"]')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-config';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/config.css', import.meta.url).href;
  document.head.append(link);
}
garantirCssConfig();

const RE_SLUG_AREA = /^[a-z0-9][a-z0-9-]{0,30}$/;

function textoSeguro(valor, fallback = '') {
  const sp = h('span');
  revelarEm(sp, txt(valor, fallback));
  return sp;
}

export class VistaConfig {
  constructor(raiz, {
    aoSair, aoMudarTema, obterPreferenciaTema, aoMudarAparencia, obterAparencia, aoRecarregarAreas, aoTrocarArea, aoAbrirPasta,
  } = {}) {
    carregarCssN4();
    this.aoAbrirPasta = aoAbrirPasta;
    this.paineis = new Map();
    this.erroModulo = null;
    this.raiz = raiz;
    this.aoSair = aoSair;
    this.aoMudarTema = aoMudarTema;
    this.obterPreferenciaTema = obterPreferenciaTema;
    this.aoMudarAparencia = aoMudarAparencia || definirAparencia;
    this.obterAparencia = obterAparencia || lerAparencia;
    this.aoRecarregarAreas = aoRecarregarAreas || (() => {});
    this.aoTrocarArea = aoTrocarArea || (() => {});
    this.secao = 'conta';
    this.areasAdmin = null;
    this.areasSituacao = 'inicial';
    this.corpo = h('div.cfg-corpo');
    this.abas = new Map();
    this.gruposNav = new Map();
    this.gruposSelect = new Map();
    this.opcoesSecao = [];
    this.compararPadrao = false;
    this.rolarSobre = false;

    const rotuloPorId = new Map(SECOES_CONFIG);
    const nav = h('nav.cfg-nav', { role: 'tablist', 'aria-label': 'Seções de Configurações' },
      GRUPOS_CONFIG.map(([gid, grot, ids]) => {
        const links = ids.map((id) => {
          const rot = rotuloPorId.get(id) || id;
          const b = h('a.cfg-aba', {
            href: `/config/${id}`,
            role: 'tab',
            'aria-selected': id === this.secao ? 'true' : 'false',
            'data-config': id,
          }, rot);
          b.addEventListener('click', (e) => {
            if (e && ((typeof e.button === 'number' && e.button !== 0) || e.metaKey || e.ctrlKey || e.shiftKey)) return;
            if (e) e.preventDefault();
            this.definirSecao(id, true);
          });
          this.abas.set(id, b);
          return b;
        });
        const grpEl = h('div.cfg-grupo', { role: 'group', 'aria-label': grot, 'data-grupo-config': gid },
          h('div.cfg-grupo-tit', grot),
          ...links,
        );
        this.gruposNav.set(gid, [grpEl, ids]);
        return grpEl;
      }),
    );

    // Celular: <select> agrupado com <optgroup> no topo e Anterior/Próxima no rodapé (§5).
    const optgroups = GRUPOS_CONFIG.map(([gid, grot, ids]) => {
      const opts = ids.map((id) => {
        const op = h('option', { value: id }, rotuloPorId.get(id) || id);
        this.opcoesSecao.push(op);
        return op;
      });
      const og = h('optgroup', { label: grot, 'data-grupo-select': gid }, ...opts);
      this.gruposSelect.set(gid, [og, ids]);
      return og;
    });
    this.selSecao = h('select.campo.cfg-select', { 'aria-label': 'Seção de Configurações', 'data-config-select': '' }, optgroups);
    this.selSecao.addEventListener('change', () => this.definirSecao(this.selSecao.value, true));
    this.rodape = h('nav.cfg-rodape', { 'aria-label': 'Seção anterior e próxima' });
    this.conteudo = h('div.cfg-conteudo', this.corpo, this.rodape);

    limpar(raiz,
      h('div.vista-cab', h('h1', 'Configurações')),
      this.selSecao,
      h('div.cfg', nav, this.conteudo),
    );
    ouvir('nos-lista', () => { if (this.secao === 'ajuda' && vistaVisivel(this.raiz)) this.render(); });
    ouvir('sessoes-lista', () => { if (this.secao === 'ajuda' && vistaVisivel(this.raiz)) this.render(); });
    ouvir('areas-lista', () => { if (this.secao === 'areas' && vistaVisivel(this.raiz)) this.render(); });
    // PS-C2: a lista admin de áreas marca a ativa; na troca, some e volta da API se a seção estiver aberta.
    ouvir('area-trocada', () => {
      this.areasAdmin = null;
      this.areasSituacao = 'inicial';
      if (this.secao === 'areas' && vistaVisivel(this.raiz)) this.render();
    });
    // W-95: sair / 401 apaga a lista admin (com arquivadas e pastas) e a conta desenhada.
    ouvir('estado-limpo', () => {
      this.areasAdmin = null;
      this.areasSituacao = 'inicial';
      for (const p of this.paineis.values()) if (p && p.zerar) p.zerar();
      this.paineis.clear();
      limpar(this.corpo);
    });
    ouvir('area-trocada', () => {
      for (const p of this.paineis.values()) if (p && p.zerar) p.zerar();
      if (PAINEIS_N4[this.secao] && vistaVisivel(this.raiz)) this.render();
    });
    ouvir('n4t-evento', (ev) => {
      const n = ev && typeof ev.nome === 'string' ? ev.nome : '';
      const alvo = n.startsWith('agente_conta.') ? 'agentes' : n.startsWith('rede.') ? (this.secao === 'meu-uso-rede' ? 'meu-uso-rede' : 'rede') : '';
      if (!alvo || alvo !== this.secao) return;
      const p = this.paineis.get(alvo);
      if (p && p.recarregar && vistaVisivel(this.raiz)) p.recarregar();
    });
  }

  /** Esconde as seções e grupos vazios para o papel e acerta o <select> e o rodapé. */
  pintarNav() {
    const rotuloPorId = new Map(SECOES_CONFIG);
    const ordemNav = GRUPOS_CONFIG.flatMap(([, , ids]) => ids);
    const visiveis = ordemNav.filter((id) => secaoVisivel(id)).map((id) => [id, rotuloPorId.get(id) || id]);
    for (const [k, bt] of this.abas) bt.hidden = !secaoVisivel(k);
    for (const op of this.opcoesSecao) op.hidden = !secaoVisivel(op.getAttribute('value'));
    for (const [grpEl, ids] of this.gruposNav.values()) grpEl.hidden = !ids.some((id) => secaoVisivel(id));
    for (const [og, ids] of this.gruposSelect.values()) og.hidden = !ids.some((id) => secaoVisivel(id));
    this.selSecao.value = this.secao;
    const i = visiveis.findIndex(([id]) => id === this.secao);
    const ant = i > 0 ? visiveis[i - 1] : null;
    const prox = i >= 0 && i < visiveis.length - 1 ? visiveis[i + 1] : null;
    const link = ([id, rot], rel, seta) => {
      const a = h('a.cfg-passo', { href: `/config/${id}`, rel, 'data-config-passo': rel }, rel === 'prev' ? `${seta} ${rot}` : `${rot} ${seta}`);
      a.addEventListener('click', (e) => { e.preventDefault(); this.definirSecao(id, true); });
      return a;
    };
    limpar(this.rodape, ant ? link(ant, 'prev', '←') : h('span'), prox ? link(prox, 'next', '→') : h('span'));
  }

  /** Painel N4 da seção, criado na primeira vez (o módulo só baixa quando a seção abre). */
  painelN4(id) {
    if (this.paineis.has(id)) return this.paineis.get(id);
    const [mod, classe] = PAINEIS_N4[id];
    this.paineis.set(id, null);
    // Só redesenha se a seção ainda está aberta e na tela (a página pode ter saído enquanto o módulo baixava).
    const aoMudar = () => { if (this.secao === id && typeof document !== 'undefined' && vistaVisivel(this.raiz)) this.render(); };
    CARREGAR_MODULO[mod]().then((m) => {
      const aoIrSecao = (alvo) => {
        if (alvo.startsWith('pasta:')) { if (this.aoAbrirPasta) this.aoAbrirPasta(alvo.slice(6)); return; }
        if (alvo.startsWith('vista:')) { emitir('navegar', { vista: alvo.slice(6) }); return; }
        this.definirSecao(alvo, true);
      };
      this.paineis.set(id, new m[classe]({ aoMudar, aoIrSecao, soMeu: id === 'meu-uso-rede' }));
      this.erroModulo = null;
      aoMudar();
    }).catch((e) => {
      this.paineis.delete(id);
      this.erroModulo = e;
      aoMudar();
    });
    return null;
  }

  podeGerirAreas() {
    return souAdmin() && estado.eu && estado.eu.tipo_ator === 'pessoa';
  }

  definirSecao(id, porClique = false) {
    if (id === 'sobre') {
      id = 'ajuda';
      this.rolarSobre = true;
    } else {
      this.rolarSobre = false;
    }
    if (!SECOES_CONFIG.some((x) => x[0] === id) || !secaoVisivel(id)) id = 'conta';
    const antes = this.secao;
    const pAntes = this.paineis.get(antes);
    if (antes !== id && pAntes && pAntes.pararMic) pAntes.pararMic();
    this.secao = id;
    estado.subvista.config = id;
    for (const [k, bt] of this.abas) bt.setAttribute('aria-selected', k === id ? 'true' : 'false');
    // L-03: cada subseção com a própria URL (/config/<id>), que a recarga e o link direto abrem.
    if (typeof history !== 'undefined' && typeof location !== 'undefined' && estado.vista === 'config' && !estado.sessaoAberta) {
      const alvo = `/config/${id}`;
      if (location.pathname !== alvo) {
        if (porClique) history.pushState(null, '', alvo);
        else history.replaceState(null, '', alvo);
      }
    }
    if (id === 'areas' && this.areasSituacao === 'inicial') this.carregarAreasAdmin();
    if (id === 'aparencia' && !estado.aparenciaEmpresa && !this.buscouAparenciaEmpresa) {
      this.buscouAparenciaEmpresa = true;
      aplicarPadraoEmpresaSeSemPreferencia().then((emp) => {
        if (emp && this.secao === 'aparencia' && typeof document !== 'undefined' && vistaVisivel(this.raiz)) this.render();
      });
    }
    this.render();
  }

  async carregarAreasAdmin() {
    if (!logado()) return;
    const ger = estado.geracaoArea;
    this.areasSituacao = 'carregando';
    this.render();
    try {
      const { dados } = await api.areas(true, sinalAreaAtual());
      if (!logado() || !geracaoValida(ger)) return;
      const lista = Array.isArray(dados.areas) ? dados.areas : Array.isArray(dados) ? dados : [];
      // C-F4 / B-7: `caminho` (só na resposta de admin) e `pendencias` da sessão ficam.
      this.areasAdmin = normalizarAreas(lista, estado.areaAtiva, estado.areas);
      this.areasSituacao = 'ok';
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!geracaoValida(ger)) return;
      this.areasAdmin = estado.areas;
      this.areasSituacao = ehIndisponivel(e) ? 'indisponivel' : 'erro';
    }
    this.render();
  }

  seletorCor(corInicial, aoMudar) {
    let atual = CORES_AREA.includes(corInicial) ? corInicial : 'ambar';
    const grupo = h('div.cores-area-grupo', { role: 'radiogroup', 'aria-label': 'Cor da área' });
    const botoes = CORES_AREA.map((c) => {
      const b = h('button.cor-area-op', {
        type: 'button',
        role: 'radio',
        'aria-checked': c === atual ? 'true' : 'false',
        'aria-label': ROTULOS_COR[c] || c,
        'data-cor-op': c,
      }, h('span.area-cor', { 'data-cor-area': c, 'aria-hidden': 'true' }), h('span', ROTULOS_COR[c] || c));
      b.addEventListener('click', () => {
        atual = c;
        for (const x of botoes) x.setAttribute('aria-checked', x.getAttribute('data-cor-op') === c ? 'true' : 'false');
        aoMudar(c);
      });
      return b;
    });
    limpar(grupo, ...botoes);
    return grupo;
  }

  abrirDialogoEditarArea(area) {
    let corSel = area.cor || 'ambar';
    const inpNome = h('input.campo', { type: 'text', value: area.nome, 'aria-label': 'Nome da área', autocomplete: 'off' });
    // PS-A1: a pasta da área não muda depois de criada; o servidor só mostra o `caminho`.
    const inpPasta = h('input.campo', { type: 'text', value: area.caminho || '', readonly: true, 'aria-label': 'Pasta da área (fixa)', autocomplete: 'off', spellcheck: 'false' });
    const erro = h('div.alerta', { role: 'alert', hidden: true });
    const btSalvar = botao('Salvar alterações', { classe: 'primario' }, async () => {
      const nome = inpNome.value.trim();
      if (!nome) {
        erro.hidden = false;
        erro.textContent = 'Informe o nome da área.';
        return;
      }
      btSalvar.disabled = true;
      erro.hidden = true;
      try {
        const corpo = { nome, cor: corSel };
        if (area.etag) corpo.etag_base = area.etag;
        await api.atualizarArea(area.id, corpo);
        dlg.close();
        avisar('Área atualizada.');
        await this.carregarAreasAdmin();
        this.aoRecarregarAreas();
      } catch (e) {
        erro.hidden = false;
        erro.textContent = e instanceof ErroApi && e.status === 409
          ? 'A área foi alterada em outra aba (HTTP 409). Recarregue e tente novamente.'
          : mensagemAmigavel(e);
        if (e instanceof ErroApi && e.status === 409) this.carregarAreasAdmin();
      } finally {
        btSalvar.disabled = false;
      }
    });
    const dlg = abrirDialogo({
      titulo: `Editar área · ${area.id}`,
      corpo: [
        h('div.form-grade',
          h('label.rotulo', 'Nome', inpNome),
          h('label.rotulo', 'Cor (lista fechada)', this.seletorCor(corSel, (c) => { corSel = c; })),
          h('label.rotulo', 'Pasta na VPS (fixa)', inpPasta),
          erro,
        ),
      ],
      rodape: [botao('Cancelar', {}, () => dlg.close()), btSalvar],
    });
    inpNome.focus();
  }

  blocoAreas() {
    const lista = this.areasAdmin || estado.areas || [];
    const podeGerir = this.podeGerirAreas();
    const partes = [];

    if (this.areasSituacao === 'carregando') {
      partes.push(esqueleto(2));
    } else {
      partes.push(h('section.cartao.cfg-bloco', { 'aria-label': 'Áreas cadastradas' },
        h('div.orq-card-cab',
          h('h2', 'Áreas de trabalho'),
          botao('Atualizar', { classe: 'pequeno', icone: 'recarregar' }, () => this.carregarAreasAdmin()),
        ),
        this.areasSituacao === 'indisponivel'
          ? h('p.apoio', 'Sincronização de áreas indisponível no momento; exibindo áreas da sessão atual.')
          : null,
        h('ul.lista.areas-cfg-lista', lista.map((a) => h('li',
          h('article.cartao.orq-card', { 'data-area-cfg': a.id },
            h('div.orq-card-cab',
              h('span.app-cab-esq',
                h('span.area-cor', { 'data-cor-area': a.cor, 'aria-hidden': 'true' }),
                h('strong', textoSeguro(a.nome)),
                h('span.mono.apoio', a.id),
              ),
              a.id === estado.areaAtiva ? h('span.selo.ok', 'ativa') : null,
              a.arquivada ? h('span.selo', 'arquivada') : null,
            ),
            a.caminho ? h('div.mono.apoio', { 'data-area-caminho': '1' }, textoSeguro(a.caminho)) : null,
            a.somente_leitura ? h('span.selo', 'somente leitura') : null,
            h('div.acoes',
              !a.arquivada && a.id !== estado.areaAtiva
                ? botao('Entrar nesta área', { classe: 'pequeno' }, () => this.aoTrocarArea(a.id))
                : null,
              podeGerir ? botao('Editar', { classe: 'pequeno', 'data-acao': 'editar-area' }, () => this.abrirDialogoEditarArea(a)) : null,
              podeGerir && a.id !== 'trabalho' && !a.arquivada
                ? botao('Arquivar', { classe: 'perigo pequeno', 'data-acao': 'arquivar-area' }, async () => {
                  const ok = await confirmar({
                    titulo: `Arquivar área "${a.nome}"?`,
                    texto: 'A área sai do seletor ativo, mas seus arquivos e histórico continuam preservados.',
                    rotuloOk: 'Arquivar área',
                    perigo: true,
                  });
                  if (!ok) return;
                  try {
                    await api.arquivarArea(a.id);
                    avisar('Área arquivada.');
                    await this.carregarAreasAdmin();
                    this.aoRecarregarAreas();
                  } catch (e) { avisar(mensagemAmigavel(e), true); }
                })
                : null,
              podeGerir && a.arquivada
                ? botao('Reativar', { classe: 'pequeno', 'data-acao': 'desarquivar-area' }, async () => {
                  try {
                    await api.desarquivarArea(a.id);
                    avisar('Área reativada.');
                    await this.carregarAreasAdmin();
                    this.aoRecarregarAreas();
                  } catch (e) { avisar(mensagemAmigavel(e), true); }
                })
                : null,
            ),
          ),
        ))),
      ));
    }

    if (podeGerir) {
      let corNova = 'azul';
      let origemPasta = 'vazia';
      const raizExemplo = (() => {
        const comCaminho = lista.find((a) => a && typeof a.caminho === 'string' && a.caminho.includes('/'));
        if (!comCaminho) return '/srv/corppane/areas';
        const idx = comCaminho.caminho.replace(/\/+$/, '').lastIndexOf('/');
        return idx > 0 ? comCaminho.caminho.slice(0, idx) : '/srv/corppane/areas';
      })();
      const inpId = h('input.campo', { type: 'text', placeholder: 'ex.: cliente-x (minúsculas e hífen)', 'aria-label': 'Slug da nova área', autocomplete: 'off', spellcheck: 'false' });
      const inpNome = h('input.campo', { type: 'text', placeholder: 'Nome exibido', 'aria-label': 'Nome da nova área', autocomplete: 'off' });
      const inpPasta = h('input.campo.mono', { type: 'text', placeholder: `${raizExemplo}/cliente-x`, 'aria-label': 'Pasta existente da nova área', 'data-campo': 'pasta-existente-area', autocomplete: 'off', spellcheck: 'false' });
      const textoPrevPadrao = () => {
        const slug = String(inpId.value || '').trim().toLowerCase() || '<slug>';
        return `Pasta criada automaticamente pelo CorpPane: ${raizExemplo}/${slug} (e nos nós conectados, ~/corppane/areas/${slug} no Linux ou %USERPROFILE%\\corppane\\areas\\${slug} no Windows).`;
      };
      const prevPadrao = h('p.apoio', { 'data-previa-pasta-padrao': '1' }, textoPrevPadrao());
      const campoPastaExistente = h('label.rotulo', { hidden: true, 'data-bloco-pasta-existente': '1' }, 'Caminho da pasta existente no servidor', inpPasta);
      const btModoPadrao = h('button.botao.primario', { type: 'button', role: 'radio', 'aria-checked': 'true', 'data-origem-pasta': 'vazia' }, 'Criar pasta padrão do CorpPane');
      const btModoExistente = h('button.botao', { type: 'button', role: 'radio', 'aria-checked': 'false', 'data-origem-pasta': 'pasta_existente' }, 'Usar uma pasta que já tenho');
      const atualizarModoPasta = (modo) => {
        origemPasta = modo === 'pasta_existente' ? 'pasta_existente' : 'vazia';
        const ehExistente = origemPasta === 'pasta_existente';
        btModoPadrao.setAttribute('aria-checked', ehExistente ? 'false' : 'true');
        btModoExistente.setAttribute('aria-checked', ehExistente ? 'true' : 'false');
        btModoPadrao.classList.toggle('primario', !ehExistente);
        btModoExistente.classList.toggle('primario', ehExistente);
        prevPadrao.hidden = ehExistente;
        campoPastaExistente.hidden = !ehExistente;
        if (ehExistente) inpPasta.focus();
      };
      btModoPadrao.addEventListener('click', () => atualizarModoPasta('vazia'));
      btModoExistente.addEventListener('click', () => atualizarModoPasta('pasta_existente'));
      inpId.addEventListener('input', () => { prevPadrao.textContent = textoPrevPadrao(); });
      const seletorModoPasta = h('div.tema-grupo', { role: 'radiogroup', 'aria-label': 'Como definir a pasta da área', 'data-campo': 'origem-pasta-area' }, btModoPadrao, btModoExistente);
      const chkConfigProjeto = h('input', { type: 'checkbox', 'data-campo': 'config-projeto-area' });
      const campoConfigProjeto = h('label.n4t-check',
        chkConfigProjeto,
        h('span', 'Pasta confiável: carregar CLAUDE.md, AGENTS.md e .mcp.json desta área (começa desligado por segurança)'),
      );
      const erro = h('div.alerta', { role: 'alert', hidden: true });
      const btCriar = botao('Criar área', { classe: 'primario', tipo: 'submit', 'data-acao': 'criar-area' });
      const form = h('form.cartao.cfg-bloco.form-grade', { 'aria-label': 'Nova área de trabalho' },
        h('h2', 'Nova área'),
        h('p.apoio', 'Escolha se o CorpPane cria uma pasta padrão nova para esta área ou se você prefere apontar para uma pasta que já existe. Ao instalar e parear novos nós, a pasta padrão é preparada e vinculada automaticamente.'),
        h('label.rotulo', 'Identificador (slug)', inpId),
        h('label.rotulo', 'Nome', inpNome),
        h('label.rotulo', 'Cor', this.seletorCor(corNova, (c) => { corNova = c; })),
        h('div.rotulo', 'Pasta da área', seletorModoPasta),
        prevPadrao,
        campoPastaExistente,
        campoConfigProjeto,
        erro,
        h('div.acoes', btCriar),
      );
      form.addEventListener('submit', async (e) => {
        e.preventDefault();
        erro.hidden = true;
        const id = String(inpId.value || '').trim().toLowerCase();
        const nome = String(inpNome.value || '').trim();
        if (!RE_SLUG_AREA.test(id)) {
          erro.hidden = false;
          erro.textContent = 'Identificador inválido: use de 1 a 31 letras minúsculas, números e hífen.';
          return;
        }
        if (!nome) {
          erro.hidden = false;
          erro.textContent = 'Informe o nome da área.';
          return;
        }
        const caminhoExistente = String(inpPasta.value || '').trim();
        if (origemPasta === 'pasta_existente' && !caminhoExistente) {
          erro.hidden = false;
          erro.textContent = 'Informe o caminho da pasta existente ou escolha "Criar pasta padrão do CorpPane".';
          return;
        }
        btCriar.disabled = true;
        try {
          const corpo = { id, nome, cor: corNova, origem: origemPasta };
          if (origemPasta === 'pasta_existente') {
            corpo.caminho = caminhoExistente;
          }
          await api.criarArea(corpo);
          if (chkConfigProjeto.checked) {
            try {
              const m = await import('./n4t-config-b.js');
              if (typeof m.ativarConfigProjetoConfiavel === 'function') {
                await m.ativarConfigProjetoConfiavel();
              }
            } catch { /* opcional: pode ligar depois em Configurações › Roteador */ }
          }
          inpId.value = '';
          inpNome.value = '';
          inpPasta.value = '';
          chkConfigProjeto.checked = false;
          atualizarModoPasta('vazia');
          prevPadrao.textContent = textoPrevPadrao();
          avisar(`Área "${nome}" criada.`);
          await this.carregarAreasAdmin();
          this.aoRecarregarAreas();
        } catch (err) {
          erro.hidden = false;
          erro.textContent = mensagemAmigavel(err);
        } finally {
          btCriar.disabled = false;
        }
      });
      partes.push(form);
    } else {
      partes.push(h('div.nota', 'Apenas administradores com sessão de pessoa podem criar, renomear ou arquivar áreas.'));
    }

    return partes;
  }

  blocoTema() {
    const atual = this.obterPreferenciaTema ? this.obterPreferenciaTema() : 'sistema';
    const opcoes = [
      ['claro', 'Claro'],
      ['escuro', 'Escuro'],
      ['sistema', 'Sistema'],
    ];
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Tema da interface' },
      h('h2', 'Tema'),
      h('p.apoio', 'Escolha claro, escuro ou acompanhe o sistema operacional. A preferência fica salva só neste navegador.'),
      h('div.tema-grupo', { role: 'group', 'aria-label': 'Selecionar tema' },
        opcoes.map(([id, rot]) => botao(rot, {
          classe: atual === id ? 'primario' : '',
          'aria-pressed': atual === id ? 'true' : 'false',
          'data-tema-config': id,
        }, () => {
          piscarSemTransicao();
          if (this.aoMudarTema) this.aoMudarTema(id);
          this.render();
        })),
      ),
    );
  }

  aparenciaAtual() {
    const base = normalizarAparencia(this.obterAparencia());
    if (this.obterAparencia === lerAparencia && !temPreferenciaPessoalAparencia() && estado.aparenciaEmpresa) {
      return normalizarAparencia({ ...base, paleta: estado.aparenciaEmpresa.paleta, matiz: estado.aparenciaEmpresa.matiz });
    }
    return base;
  }

  mudarAparencia(parcial, redesenhar = true) {
    this.aoMudarAparencia(parcial);
    if (redesenhar) this.render();
  }

  /** Grupo de botões de escolha única (mesmo desenho do grupo de Tema). */
  grupoEscolha(rotuloAria, chave, atual, opcoes) {
    return h('div.tema-grupo', { role: 'group', 'aria-label': rotuloAria },
      opcoes.map(([id, rot]) => botao(rot, {
        classe: atual === id ? 'primario' : '',
        'aria-pressed': atual === id ? 'true' : 'false',
        [`data-${chave}-config`]: id,
      }, () => this.mudarAparencia({ [chave]: id }))),
    );
  }

  blocoPaleta(ap) {
    const atual = PALETAS.find(([id]) => id === ap.paleta);
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Paleta de cores' },
      h('h2', 'Paleta'),
      h('p.apoio', 'Todas passam no contraste WCAG AA no texto, nos estados e no foco. A Grade deixa escolher a cor da marca; Matrix e Âmbar são só escuras e valem nos dois temas.'),
      h('div.paleta-grupo', { role: 'group', 'aria-label': 'Selecionar paleta' },
        PALETAS.map(([id, rot, apoio, soEscura]) => {
          ligarPaleta(id);
          const amostra = id === 'grade' ? { 'data-amostra': String(ap.matiz) }
            : id === 'oldschool' ? { 'data-amostra': 'oldschool' } : { 'data-amostra-paleta': id };
          const b = h('button.paleta-opcao', {
            type: 'button',
            'aria-pressed': ap.paleta === id ? 'true' : 'false',
            'data-paleta-config': id,
          },
          h('span.amostra-matiz', { 'aria-hidden': 'true', ...amostra }),
          h('span.paleta-txt', h('strong', rot), h('span.apoio', soEscura ? `${apoio} · só escura` : apoio)));
          b.addEventListener('click', () => this.mudarAparencia({ paleta: id }));
          return b;
        }),
      ),
      atual && atual[3] ? h('p.apoio', { 'data-paleta-so-escura': '' }, `${atual[1]} é só escura: fica igual com o tema claro ou escuro.`) : null,
    );
  }

  blocoMatiz(ap) {
    const nomes = new Map(MATIZES_NOMEADAS);
    const saida = h('output.matiz-valor.mono', { for: 'cfg-matiz' }, `${ap.matiz}°`);
    const atalhos = MATIZES_NOMEADAS.map(([hue, nome]) => {
      const b = h('button.matiz-atalho', {
        type: 'button',
        'aria-pressed': ap.matiz === hue ? 'true' : 'false',
        'data-matiz-config': String(hue),
        title: `${nome} (${hue}°)`,
      }, h('span.amostra-matiz', { 'aria-hidden': 'true', 'data-amostra': String(hue) }), h('span', nome));
      b.addEventListener('click', () => this.mudarAparencia({ matiz: hue }));
      return b;
    });
    const regua = h('input.matiz-regua', {
      id: 'cfg-matiz',
      type: 'range',
      min: '0',
      max: '355',
      step: '5',
      value: String(Math.round(ap.matiz / 5) * 5 % 360),
      'aria-label': 'Matiz da marca, em graus',
      'aria-valuetext': `${ap.matiz} graus${nomes.has(ap.matiz) ? `, ${nomes.get(ap.matiz)}` : ''}`,
    });
    // Arrastar a régua troca a cor na hora sem redesenhar a seção (a régua não perde o foco).
    regua.addEventListener('input', () => {
      const v = Number(regua.value);
      this.mudarAparencia({ matiz: v }, false);
      saida.textContent = `${v}°`;
      regua.setAttribute('aria-valuetext', `${v} graus${nomes.has(v) ? `, ${nomes.get(v)}` : ''}`);
      for (const b of atalhos) b.setAttribute('aria-pressed', b.getAttribute('data-matiz-config') === String(v) ? 'true' : 'false');
    });
    regua.addEventListener('change', () => this.render());
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Cor da marca' },
      h('h2', 'Cor da marca'),
      h('p.apoio', 'Botão principal, aba ativa, links, foco e a fala da pessoa seguem esta cor. Âmbar (tua vez), verde (feito) e vermelho (erro) não mudam.'),
      h('div.matiz-grupo', { role: 'group', 'aria-label': 'Atalhos de cor da marca' }, atalhos),
      h('div.matiz-linha',
        h('label', { for: 'cfg-matiz' }, 'Ajuste fino'),
        regua,
        saida,
        botao('Resetar 268°', {
          classe: 'pequeno fantasma',
          'data-acao': 'resetar-matiz',
          disabled: ap.matiz === APARENCIA_PADRAO.matiz ? true : undefined,
        }, () => this.mudarAparencia({ matiz: APARENCIA_PADRAO.matiz })),
      ),
    );
  }

  blocoPrevia(ap = this.aparenciaAtual()) {
    const chkAmostra = h('input', { type: 'checkbox', checked: true, 'aria-label': 'Interruptor de exemplo' });
    const inpAmostra = h('input.campo.aparencia-previa-input', { type: 'text', value: 'Exemplo de campo com foco', 'aria-label': 'Campo de texto de exemplo' });
    const btAmostra = botao('Principal', { classe: 'primario pequeno' }, () => {
      const novo = btAmostra.getAttribute('data-copiado') === '1';
      if (novo) {
        btAmostra.removeAttribute('data-copiado');
        btAmostra.textContent = 'Principal';
      } else {
        btAmostra.setAttribute('data-copiado', '1');
        btAmostra.textContent = 'Salvo ✓';
      }
    });
    const painelComparar = h('div.aparencia-comparar', { hidden: !this.compararPadrao, 'data-comparar-padrao': '1' },
      h('div.aparencia-comparar-item', h('span.amostra-matiz', { 'aria-hidden': 'true', 'data-amostra': '268' }), h('span', 'Padrão (Grade 268°)')),
      h('div.aparencia-comparar-item', h('span.amostra-matiz', {
        'aria-hidden': 'true',
        ...(ap.paleta === 'grade' ? { 'data-amostra': String(ap.matiz) } : ap.paleta === 'oldschool' ? { 'data-amostra': 'oldschool' } : { 'data-amostra-paleta': ap.paleta }),
      }), h('span', `Atual (${(PALETAS.find(([id]) => id === ap.paleta) || [, ap.paleta])[1]}${ap.paleta === 'grade' ? ` ${ap.matiz}°` : ''})`)),
    );
    const btComparar = botao(this.compararPadrao ? 'Ocultar comparação' : 'Comparar com padrão', {
      classe: 'pequeno fantasma',
      'data-acao': 'comparar-padrao',
      'aria-pressed': this.compararPadrao ? 'true' : 'false',
    }, () => {
      this.compararPadrao = !this.compararPadrao;
      painelComparar.hidden = !this.compararPadrao;
      btComparar.textContent = this.compararPadrao ? 'Ocultar comparação' : 'Comparar com padrão';
      btComparar.setAttribute('aria-pressed', this.compararPadrao ? 'true' : 'false');
    });
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Prévia das cores', 'data-bloco': 'previa-aparencia' },
      h('div.orq-card-cab', h('h2', 'Prévia ao vivo'), btComparar),
      h('div.aparencia-previa',
        h('div.acoes',
          btAmostra,
          botao('Comum', { classe: 'pequeno' }),
          botao('Parar', { classe: 'perigo pequeno' }),
        ),
        h('div.aparencia-previa-interativa',
          h('label.n4t-check', chkAmostra, ' Opção ativa'),
          h('div.previa-selos',
            h('span.selo.marca', 'marca'),
            h('span.selo.vez', 'tua vez'),
            h('span.selo.ok', 'feito'),
            h('span.selo.erro', 'erro'),
          ),
        ),
        inpAmostra,
        h('p.previa-fala', 'Fala da pessoa no chat, sobre a cor suave da marca.'),
        h('p.apoio', h('span.previa-link', 'Texto na cor da marca'), ' · apoio · ', h('code', 'código')),
        painelComparar,
      ),
    );
  }

  blocoPadraoEmpresa() {
    const pessoal = temPreferenciaPessoalAparencia();
    const emp = estado.aparenciaEmpresa;
    const palInfo = emp ? PALETAS.find(([id]) => id === emp.paleta) : null;
    const matInfo = emp && emp.paleta === 'grade' ? MATIZES_NOMEADAS.find(([h]) => h === emp.matiz) : null;
    const descEmp = emp
      ? `${palInfo ? palInfo[1] : emp.paleta}${emp.paleta === 'grade' ? ` · ${matInfo ? `${matInfo[1]} (${emp.matiz}°)` : `${emp.matiz}°`}` : ''}`
      : 'Grade (padrão)';
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Padrão da empresa' },
      h('h2', 'Padrão da empresa'),
      h('div.aparencia-empresa-faixa',
        h('span', pessoal
          ? `Você está usando preferência pessoal neste navegador. Padrão da empresa: ${descEmp}.`
          : `Seguindo o padrão da empresa (${descEmp}).`),
        botao('Seguir padrão da empresa', {
          classe: 'pequeno',
          'data-acao': 'aparencia-seguir-empresa',
          disabled: pessoal ? undefined : true,
        }, () => {
          const alvo = seguirPadraoEmpresa();
          if (this.aoMudarAparencia !== definirAparencia) this.aoMudarAparencia(alvo);
          this.render();
        }),
      ),
    );
  }

  blocoNavegacao() {
    const atual = lerNavegacao();
    return h('section.cartao.cfg-bloco', { 'aria-label': 'Layout de navegação' },
      h('h2', 'Navegação'),
      h('p.apoio', 'Escolha entre a barra horizontal no topo em 2 linhas (libera +232 px no palco) ou a barra lateral (recolhível com Ctrl+B), ambas com a mesma densidade e superfícies limpas.'),
      h('div.tema-grupo', { role: 'group', 'aria-label': 'Selecionar navegação' },
        [
          ['topo', 'Barra no topo (2 linhas)'],
          ['lateral', 'Barra lateral'],
        ].map(([id, rot]) => botao(rot, {
          classe: atual === id ? 'primario' : '',
          'aria-pressed': atual === id ? 'true' : 'false',
          'data-nav-config': id,
        }, () => {
          definirNavegacao(id);
          this.render();
        })),
      ),
    );
  }

  blocosAparencia() {
    const ap = this.aparenciaAtual();
    const padrao = Object.keys(APARENCIA_PADRAO).every((k) => ap[k] === APARENCIA_PADRAO[k]);
    return [
      h('div.aparencia-layout',
        h('div.aparencia-controles',
          this.blocoTema(),
          this.blocoNavegacao(),
          this.blocoPadraoEmpresa(),
          this.blocoPaleta(ap),
          ...(ap.paleta === 'grade' ? [this.blocoMatiz(ap)] : []),
          h('section.cartao.cfg-bloco', { 'aria-label': 'Forma e texto' },
            h('h2', 'Cantos e texto'),
            h('p.apoio', 'Cantos retos são os da Grade (4, 8 e 12 px). Texto grande sobe um ponto em toda a interface.'),
            this.grupoEscolha('Selecionar cantos', 'cantos', ap.cantos, [['arredondados', 'Arredondados'], ['retos', 'Retos']]),
            this.grupoEscolha('Selecionar tamanho do texto', 'texto', ap.texto, [['padrao', 'Texto padrão'], ['grande', 'Texto grande']]),
          ),
          h('section.cartao.cfg-bloco',
            h('h2', 'Tipografia e movimento'),
            h('p.apoio', 'Bricolage Grotesque nos títulos, Geist no texto e Geist Mono em códigos e caminhos. Animações respeitam movimento reduzido do sistema. As escolhas ficam salvas só neste navegador.'),
            h('div.acoes', botao('Voltar ao padrão', {
              'data-acao': 'aparencia-padrao',
              disabled: padrao ? true : undefined,
            }, () => this.mudarAparencia({ ...APARENCIA_PADRAO }))),
          ),
        ),
        h('div.aparencia-previa-col', this.blocoPrevia(ap)),
      ),
    ];
  }

  render() {
    this.pintarNav();
    if (this.secao === 'conta') {
      const eu = estado.eu || {};
      const extra = estado.eu && souPessoa() ? this.blocoN4('conta') : null;
      const linkAp = h('a.cfg-link-aparencia', {
        href: '/config/aparencia',
        'data-acao': 'ir-aparencia',
      }, 'Ajustar tema e cores em Aparência →');
      linkAp.addEventListener('click', (e) => {
        if (e && ((typeof e.button === 'number' && e.button !== 0) || e.metaKey || e.ctrlKey || e.shiftKey)) return;
        if (e) e.preventDefault();
        this.definirSecao('aparencia', true);
      });
      limpar(this.corpo,
        h('section.cartao.cfg-bloco', { 'aria-label': 'Dados da conta' },
          h('h2', 'Conta'),
          h('dl.no-detalhe',
            h('div', h('dt', 'Nome'), h('dd', txt(eu.nome, '—'))),
            h('div', h('dt', 'Identificador'), h('dd.mono', txt(eu.pessoa, '—'))),
            h('div', h('dt', 'Papel'), h('dd', eu.papel === 'administrador' ? 'administrador' : 'usuário')),
            h('div', h('dt', 'Autenticação'), h('dd', txt(eu.modo_auth, 'sessão web'))),
          ),
          h('div.acoes',
            botao('Sair desta conta', { classe: 'perigo', 'data-acao': 'sair-conta' }, () => this.aoSair && this.aoSair()),
            linkAp,
          ),
        ),
        ...[].concat(extra || []),
      );
      return;
    }

    if (PAINEIS_N4[this.secao]) {
      const ativo = typeof document !== 'undefined' ? document.activeElement : null;
      const campoFocado = ativo && this.corpo && typeof this.corpo.contains === 'function' && this.corpo.contains(ativo) && typeof ativo.getAttribute === 'function'
        ? ativo.getAttribute('data-campo')
        : null;
      const selIni = campoFocado && typeof ativo.selectionStart === 'number' ? ativo.selectionStart : null;
      const selFim = campoFocado && typeof ativo.selectionEnd === 'number' ? ativo.selectionEnd : null;
      limpar(this.corpo, ...[].concat(this.blocoN4(this.secao)));
      if (campoFocado) {
        const alvo = [...this.corpo.querySelectorAll('[data-campo]')].find((el) => el.getAttribute('data-campo') === campoFocado);
        if (alvo) {
          if (typeof alvo.focus === 'function') alvo.focus();
          if (selIni !== null && typeof alvo.setSelectionRange === 'function') {
            try { alvo.setSelectionRange(selIni, selFim ?? selIni); } catch { /* ignora */ }
          }
        }
      }
      if (this.secao === 'ajuda' && this.rolarSobre) {
        const secSobre = this.corpo.querySelector('#cfg-sobre');
        if (secSobre) {
          this.rolarSobre = false;
          if (typeof secSobre.scrollIntoView === 'function') secSobre.scrollIntoView({ behavior: 'smooth', block: 'start' });
        }
      }
      return;
    }

    if (this.secao === 'areas') {
      if (this.areasSituacao === 'inicial') {
        this.carregarAreasAdmin();
        if (this.areasSituacao === 'carregando') return;
      }
      limpar(this.corpo, ...this.blocoAreas());
      return;
    }

    if (this.secao === 'aparencia') {
      limpar(this.corpo, ...this.blocosAparencia());
      return;
    }

    if (this.secao === 'sobre') {
      const online = estado.nos.filter((n) => n.estado_conexao === 'conectado').length;
      limpar(this.corpo,
        h('section.cartao.cfg-bloco',
          h('h2', PRODUTO),
          h('dl.no-detalhe',
            h('div', h('dt', 'Área ativa'), h('dd.mono', txt(estado.areaAtiva, 'trabalho'))),
            h('div', h('dt', 'Máquinas conectadas'), h('dd.num', `${online} de ${estado.nos.length}`)),
            h('div', h('dt', 'Conversas carregadas'), h('dd.num', String(estado.sessoes.size))),
          ),
        ),
      );
      return;
    }

    limpar(this.corpo, h('div.vazio.cartao', { 'data-estado': 'vazio' }, h('p', 'Seção desconhecida.')));
  }

  /** Conteúdo de uma seção N4: o painel quando o módulo chegou, esqueleto antes, erro se não baixou. */
  blocoN4(id) {
    if (!vistaVisivel(this.raiz)) return [];
    const p = this.painelN4(id);
    if (p) return p.render();
    if (this.erroModulo) return blocoErroN4(this.erroModulo, () => { this.erroModulo = null; this.render(); });
    const e = esqueleto(2);
    e.setAttribute('data-estado', 'carregando');
    return e;
  }
}
