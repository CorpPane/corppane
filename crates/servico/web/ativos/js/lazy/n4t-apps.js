// Área Apps (W-62..W-64): Apps hospedados, Publicados e Habilidades (sem loja externa, W-60.3).
// Abrir app segue o lançador/bilhete do palco (aoAbrirApp, EM-T6): nada do app entra no DOM do portal.
// Chaves do app só entram por cartão seguro e nunca voltam em GET (W-62, TW-34).

import { h, botao, limpar, icone } from '../dom.js';
import { estado, souAdmin } from '../estado.js';
import { validarOrigemAppIsolado } from '../abas.js';
import { cabecalhosAuth, ErroApi } from '../api.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import {
  carregarCssN4, seguro, preSeguro, quando, num, lista, obj, enc, ler, mudar, textoErro, vazioN4, Recurso,
  interruptor, segmentos, tabela, dialogoForm, campoSegredo, confirmarDestrutivo, copiarTexto,
  cabSecao, resumoTopo, seloEstado, pilhaAgentes, botaoForaDeOnda, MOTIVO_AJUDANTE,
} from './n4t-comum.js';
import { obterDesafio } from './n4t-desafio.js';
import { pulsoPop } from './motion.js';

function criarMenuMais(rotuloAria, itens) {
  const validos = itens.filter(Boolean);
  if (!validos.length) return null;
  const pop = h('div.n4t-menu-mais-pop', { role: 'group', 'aria-label': rotuloAria }, validos);
  const det = h('details.n4t-menu-mais', { 'data-menu-mais': '1' },
    h('summary', { 'aria-label': rotuloAria, title: rotuloAria }, '⋯'),
    pop,
  );
  pop.addEventListener('click', (e) => {
    const bt = e && e.target && typeof e.target.closest === 'function' ? e.target.closest('button, a') : null;
    if (bt && !bt.disabled && !bt.hasAttribute('data-fora-de-onda')) det.open = false;
  });
  return det;
}

function copiarComFeedback(bt, texto, rotuloNormal = 'Copiar') {
  copiarTexto(texto, avisar);
  if (!bt) return;
  bt.setAttribute('data-copiado', '1');
  bt.textContent = 'Copiado ✓';
  pulsoPop(bt);
  clearTimeout(bt._tmCopiado);
  bt._tmCopiado = setTimeout(() => {
    bt.removeAttribute('data-copiado');
    bt.textContent = rotuloNormal;
  }, 1800);
}

export function souAdminPessoa() {
  return souAdmin() && !!estado.eu && estado.eu.tipo_ator === 'pessoa';
}

const ROT_ESTADO_APP = { no_ar: 'no_ar', publicando: 'publicando', parado: 'parado' };
/**
 * Nível 3 com a mesma repetição única das outras telas: desafio vencido ou desconhecido no servidor
 * (`auth.desafio_expirado`) pede um novo uma vez. Devolve null se a pessoa cancelar.
 */
export async function comNivel3(acao_codigo, alvo, fazer, obter = obterDesafio) {
  for (let tentativa = 0; ; tentativa++) {
    const d = await obter('admin_nivel3', { acao_codigo, alvo });
    if (!d) return null;
    try { return (await fazer(d)) || {}; } catch (e) {
      if (tentativa === 0 && e && e.codigo === 'auth.desafio_expirado') continue;
      throw e;
    }
  }
}

function estadoApp(a) {
  const e = txt(a.estado);
  return ROT_ESTADO_APP[e] || (a.ativo === false ? 'parado' : 'no_ar');
}

// =====================================================================
// W-62 · Apps › Apps
// =====================================================================
const ICONES_SEM = new Set();
const ICONE_SLUG = { caixa: 'caixa', securo: 'cadeado', 'monitor-vps': 'nos', obscura: 'olho' };

function svgEmail(tam) {
  const ns = 'http://www.w3.org/2000/svg';
  const s = document.createElementNS(ns, 'svg');
  s.setAttribute('viewBox', '0 0 24 24');
  s.setAttribute('width', tam);
  s.setAttribute('height', tam);
  s.setAttribute('class', 'icone-svg');
  s.setAttribute('aria-hidden', 'true');
  for (const d of ['M4 6h16v12H4z', 'M4 7l8 6l8-6']) {
    const p = document.createElementNS(ns, 'path');
    p.setAttribute('d', d);
    s.append(p);
  }
  return s;
}

function iconeAppEl(slug, nome) {
  const ic = ICONE_SLUG[slug]
    ? icone(ICONE_SLUG[slug])
    : slug === 'email'
      ? svgEmail('16')
      : (nome.trim().slice(0, 1).toUpperCase() || 'A');
  const fallback = h('span.n4t-app-ic', { 'aria-hidden': 'true' }, ic);
  if (!slug || typeof document === 'undefined' || ICONES_SEM.has(slug)) return fallback;
  const img = h('img.n4t-app-ic', {
    src: `/api/v1/apps/${enc(slug)}/icone`,
    alt: '',
    width: '28',
    height: '28',
    hidden: true,
  });
  img.addEventListener('load', () => { img.hidden = false; fallback.hidden = true; });
  img.addEventListener('error', () => { ICONES_SEM.add(slug); img.remove(); fallback.hidden = false; });
  return h('span.n4t-app-ic-wrap', { 'aria-hidden': 'true' }, img, fallback);
}

export class PainelAppsInternos {
  constructor({ aoAbrirApp, aoNovoPedido, aoMudar }) {
    carregarCssN4();
    this.aoAbrirApp = aoAbrirApp || (() => {});
    this.aoNovoPedido = aoNovoPedido || (() => {});
    this.aoMudar = aoMudar || (() => {});
    this._consentirAberto = '';
  }

  render() {
    const apps = lista(estado.apps).filter((a) => a && a.origem !== 'comunidade');
    this._verificarConsentirNaUrl(apps);
    const cont = { no_ar: 0, publicando: 0, parado: 0 };
    for (const a of apps) cont[estadoApp(a)]++;
    const topo = h('div.n4t-secao',
      cabSecao('Apps da casa', 'Sistemas internos que rodam em endereço isolado do portal, com o login e o papel de cada pessoa.',
        botao('Novo app', { classe: 'primario', icone: 'novo', 'data-acao': 'novo-app' }, () => this.aoNovoPedido('Novo app: quero um app que '))),
      resumoTopo([[cont.no_ar, 'no ar', 'ok'], [cont.publicando, 'publicando', 'marca'], [cont.parado, 'parados', '']]),
    );
    if (estado.appsSituacao === 'carregando' && !apps.length) return [topo, h('div.esqueleto', { 'data-estado': 'carregando', 'aria-busy': 'true' })];
    if (!apps.length) {
      return [topo, vazioN4('Nenhum app nesta área', 'Apps com manifesto publicado aparecem aqui. Peça um na Caixa para começar.',
        botao('Pedir um app na Caixa', { classe: 'pequeno' }, () => this.aoNovoPedido('Novo app: ')))];
    }
    return [topo, h('div.n4t-grade', apps.map((a) => this.cartao(a)))];
  }

  cartao(a) {
    const slug = txt(a.slug || a.id);
    const nome = txt(a.nome, slug);
    const est = estadoApp(a);
    const admin = souAdminPessoa();
    const papeis = lista(a.papeis).map((p) => txt(p)).filter(Boolean);
    const urlSegura = validarOrigemAppIsolado(txt(a.url_isolada || a.endereco));
    const urlJanela = urlSegura || (slug ? `/apps/${enc(slug)}/abrir` : '');
    const temMeta = Boolean(a.url_isolada || a.endereco || papeis.length || a.autor || a.pasta || a.caminho_codigo);
    const menuMais = criarMenuMais(`Mais ações de ${nome}`, [
      urlJanela ? botao('Nova janela', { classe: 'fantasma pequeno', icone: 'externo', 'data-acao': 'abrir-app-janela', disabled: est === 'parado' ? true : undefined }, () => globalThis.open && globalThis.open(urlJanela, '_blank', 'noopener,noreferrer')) : null,
      botao('Conversar com o app', { classe: 'fantasma pequeno', 'data-acao': 'conversar-app' }, () => this.conversar(a)),
      botao('Roteador IA', { classe: 'fantasma pequeno', 'data-acao': 'roteador-app' }, () => this.roteador(a)),
      admin ? h('div.n4t-menu-mais-sep', { role: 'separator' }) : null,
      admin ? botao('Quem acessa', { classe: 'fantasma pequeno', 'data-acao': 'acessos-app' }, () => this.acessos(a)) : null,
      admin ? botao('Chaves do app', { classe: 'fantasma pequeno', icone: 'cadeado', 'data-acao': 'chaves-app' }, () => this.chaves(a)) : null,
      admin ? botao('Ver registros', { classe: 'fantasma pequeno', 'data-acao': 'registros-app' }, () => this.registros(a)) : null,
      admin && est !== 'parado' ? botao('Tirar do ar', { classe: 'fantasma pequeno', 'data-acao': 'parar-app' }, () => this.parar(a)) : null,
      // c4_apps.rs `sem_ajudante`: publicar, chaves (gravar/remover) e apagar/preparar respondem 501 antes do Nível 3.
      admin ? botaoForaDeOnda(est === 'parado' ? 'Publicar' : 'Publicar de novo', { acao: 'publicar-app', nome: 'app_publicar', motivo: MOTIVO_AJUDANTE }) : null,
      admin ? botaoForaDeOnda('Apagar app', { classe: 'perigo pequeno', acao: 'apagar-app', nome: 'app_apagar', motivo: MOTIVO_AJUDANTE }) : null,
    ]);
    return h('article.cartao.orq-card.n4t-app', { 'data-app': slug },
      h('div.orq-card-cab',
        iconeAppEl(slug, nome),
        h('strong', seguro(nome)),
        seloEstado(est),
      ),
      a.resumo || a.descricao ? h('p.orq-card-texto', seguro(a.resumo || a.descricao)) : null,
      est === 'parado' && a.motivo ? h('p.nota', 'Parado: ', seguro(a.motivo)) : null,
      temMeta ? h('details.n4t-detalhe-tecnico.n4t-card-detalhe',
        h('summary', 'Detalhes'),
        h('div.n4t-detalhe-corpo',
          h('dl.n4t-meta',
            a.url_isolada || a.endereco ? h('div', h('dt', 'Endereço'), h('dd.mono.n4t-quebra', seguro(a.endereco || a.url_isolada))) : null,
            papeis.length ? h('div', h('dt', 'Quem acessa'), h('dd', papeis.join(', '))) : null,
            a.autor ? h('div', h('dt', 'Publicado por'), h('dd', seguro(`@${txt(a.autor).replace(/^@/, '')}`), ' · ', quando(a.publicado_em))) : null,
            a.pasta || a.caminho_codigo ? h('div', h('dt', 'Código'), h('dd.mono', seguro(a.pasta || a.caminho_codigo))) : null,
          ),
        ),
      ) : null,
      h('div.n4t-card-acoes-linha',
        botao('Abrir', { classe: 'primario pequeno', 'data-acao': 'abrir-app', disabled: est === 'parado' ? true : undefined }, () => this.aoAbrirApp(a, false)),
        botao('Ao lado', { classe: 'pequeno', icone: 'dividir', 'data-acao': 'abrir-app-lado', disabled: est === 'parado' ? true : undefined }, () => this.aoAbrirApp(a, true)),
        menuMais,
      ),
    );
  }

  async parar(a) {
    const ok = await confirmarDestrutivo({
      titulo: `Tirar ${txt(a.nome, a.slug)} do ar?`,
      texto: 'O endereço para de responder. Os dados e as chaves do app ficam guardados e voltam quando você publicar de novo.',
      rotuloOk: 'Tirar do ar',
    });
    if (!ok) return;
    const app = txt(a.slug || a.id);
    try {
      // efeito_parar: Nível 3 `apps.parar` com alvo `{ app }`, sempre.
      const r = await comNivel3('apps.parar', { app }, (d) => mudar('POST', `/api/v1/apps/${enc(app)}/parar`, { desafio_id: d }));
      if (!r) return;
      avisar('App fora do ar. Dados e chaves preservados.');
      this.aoMudar();
    } catch (e) { avisar(textoErro(e), true); }
  }

  /**
   * PUT /apps/{app}/acessos (CorpoAcessos, c4_apps.rs): `{pessoas:[{pessoa, papel_app, papel_custom}], desafio_id}`
   * com Nível 3 `apps.acessos` e alvo `{app, pessoas:[{pessoa, papel_app, papel_custom:null}]}`. O núcleo não
   * lê o acesso atual por pessoa: cada uma começa em "Não mudar" e só vai quem mudou.
   */
  async acessos(a) {
    const app = txt(a.slug || a.id);
    let pessoas = [];
    try { pessoas = lista(obj((await ler('/api/v1/config/pessoas')).dados).pessoas).filter((p) => p.papel !== 'administrador'); } catch (e) { avisar(textoErro(e), true); return; }
    const escolhas = new Map();
    const PAPEIS = [['', 'Não mudar'], ['sem_acesso', 'Sem acesso'], ['leitura', 'Só leitura'], ['operador', 'Operador'], ['administrador', 'Administrador do app']];
    const linhas = pessoas.map((p) => {
      const sel = h('select.campo', { 'aria-label': `Acesso de ${txt(p.nome, p.pessoa)} ao app`, 'data-acesso-pessoa': txt(p.pessoa) },
        PAPEIS.map(([v, r]) => h('option', { value: v }, r)));
      sel.addEventListener('change', () => { if (sel.value) escolhas.set(txt(p.pessoa), sel.value); else escolhas.delete(txt(p.pessoa)); });
      return h('div.n4t-linha', h('span', seguro(p.nome, p.pessoa)), sel);
    });
    dialogoForm({
      titulo: `Quem acessa ${txt(a.nome, a.slug)}`,
      corpo: [
        h('p.apoio', 'Administrador da instalação sempre entra. Mude o acesso de quem precisar; quem perde o acesso tem as sessões do app derrubadas. Pede confirmação de Nível 3.'),
        linhas.length ? h('div', linhas) : h('p.apoio', 'Não há outras pessoas na instalação.'),
      ],
      enviar: async () => {
        if (!escolhas.size) throw 'Escolha o acesso de ao menos uma pessoa.';
        const lst = [...escolhas].map(([pessoa, papel_app]) => ({ pessoa, papel_app, papel_custom: null }));
        const r = await comNivel3('apps.acessos', { app, pessoas: lst }, (d) => mudar('PUT', `/api/v1/apps/${enc(app)}/acessos`, { pessoas: lst, desafio_id: d }));
        if (!r) return false;
        avisar('Acesso atualizado.');
        this.aoMudar();
      },
    });
  }

  async chaves(a) {
    const id = enc(a.slug || a.id);
    const corpoLista = h('div.lista', h('div.esqueleto', { 'aria-busy': 'true' }));
    const desenhar = async () => {
      try {
        const { dados } = await ler(`/api/v1/apps/${id}/chaves`);
        const ch = lista(dados.chaves);
        limpar(corpoLista, ch.length
          ? tabela('Chaves do app', ['Nome', 'Valor', 'Trocada em', 'Ações'], ch.map((c) => h('tr', { 'data-chave-app': txt(c.nome) },
            h('td.mono', seguro(c.nome)),
            h('td.mono', '••••••••'),
            h('td', quando(c.rotacionada_em)),
            h('td', h('div.acoes',
              botaoForaDeOnda('Trocar', { acao: 'trocar-chave-app', nome: 'app_chave_gravar', motivo: MOTIVO_AJUDANTE }),
              botaoForaDeOnda('Remover', { classe: 'perigo pequeno', acao: 'remover-chave-app', nome: 'app_chave_remover', motivo: MOTIVO_AJUDANTE }),
            )))))
          : h('div.n4t-vazio-cta',
            h('p.apoio', 'Este app ainda não tem chaves configuradas.'),
            botao('Pedir orientação na Caixa', { classe: 'pequeno', 'data-acao': 'pedir-chave-app-caixa' }, () => this.aoNovoPedido(`Configurar chaves do app ${txt(a.nome, a.slug)}: `)),
          ));
      } catch (e) { limpar(corpoLista, h('p.alerta', textoErro(e))); }
    };
    dialogoForm({
      titulo: `Chaves de ${txt(a.nome, a.slug)}`,
      rotuloOk: 'Fechar',
      // gravar e remover: 501 `sem_ajudante` no c4_apps.rs (cofre HKDF e republicação pelo ajudante).
      corpo: [corpoLista, h('div.acoes', botaoForaDeOnda('Nova chave', { acao: 'nova-chave-app', nome: 'app_chave_gravar', motivo: MOTIVO_AJUDANTE }))],
      enviar: async () => true,
    });
    desenhar();
  }

  async registros(a) {
    const id = enc(a.slug || a.id);
    const caixa = h('div', h('div.esqueleto', { 'aria-busy': 'true' }));
    dialogoForm({
      titulo: `Registros de ${txt(a.nome, a.slug)}`,
      rotuloOk: 'Fechar',
      classe: 'n4t-dlg-largo',
      corpo: [caixa, h('div.acoes', botao('Baixar registros', { classe: 'pequeno', icone: 'baixar', 'data-acao': 'baixar-registros' }, () => baixarAutenticado(`/api/v1/apps/${id}/registros?formato=texto`, `${txt(a.slug, 'app')}-registros.txt`)))],
      enviar: async () => true,
    });
    try {
      const { dados } = await ler(`/api/v1/apps/${id}/registros`);
      const texto = typeof dados.texto === 'string' ? dados.texto : lista(dados.linhas).map((l) => (typeof l === 'string' ? l : `${txt(l.hora)} ${txt(l.texto)}`)).join('\n');
      limpar(caixa, preSeguro(texto || '(sem registros recentes)', 'Registros recentes do app'));
    } catch (e) { limpar(caixa, h('p.alerta', textoErro(e))); }
  }

  conversar(a) {
    const ferr = lista(a.ferramentas);
    dialogoForm({
      titulo: `Conversar com ${txt(a.nome, a.slug)}`,
      rotuloOk: 'Pedir na Caixa',
      corpo: [
        h('p.apoio', 'Ferramentas que o manifesto do app declara. O pedido vai para a Caixa com o app como contexto.'),
        ferr.length
          ? h('ul.lista.n4t-ferramentas', ferr.map((f) => h('li', h('code', seguro(f.nome || f)), f.descricao ? h('span.apoio', ' — ', seguro(f.descricao)) : null)))
          : h('div.n4t-vazio-cta',
            h('p.apoio', 'O manifesto não declara ferramentas para chamada direta.'),
            botao('Pedir ferramenta na Caixa', { classe: 'pequeno', 'data-acao': 'pedir-ferramenta-app-caixa' }, () => this.aoNovoPedido(`Adicionar ferramenta MCP no app ${txt(a.nome, a.slug)}: `)),
          ),
      ],
      enviar: async () => { this.aoNovoPedido(`Sobre o app ${txt(a.nome, a.slug)}: `); },
    });
  }

  async roteador(a) {
    try {
      const mod = await import('./n4t-apps-roteador.js');
      mod.abrirDialogoRoteadorApp(a, { aoMudar: () => this.aoMudar() });
    } catch (e) {
      avisar(textoErro(e), true);
    }
  }

  _verificarConsentirNaUrl(apps) {
    if (typeof window === 'undefined' || !window.location || !window.location.search) return;
    let alvo = '';
    try {
      alvo = (new URLSearchParams(window.location.search).get('consentir') || '').trim().toLowerCase();
    } catch {
      return;
    }
    if (!alvo || this._consentirAberto === alvo) return;
    const app = apps.find((x) => txt(x.slug || x.id).toLowerCase() === alvo);
    if (!app) return;
    this._consentirAberto = alvo;
    try {
      const u = new URL(window.location.href);
      u.searchParams.delete('consentir');
      window.history.replaceState(null, '', u.pathname + u.search + u.hash);
    } catch {}
    setTimeout(() => this.roteador(app), 0);
  }

}

/** Download autenticado (Bearer em memória ou cookie da sessão), sem token em URL. */
export async function baixarAutenticado(caminho, nomeArquivo) {
  try {
    const r = await fetch(caminho, { headers: cabecalhosAuth({}), credentials: 'same-origin', cache: 'no-store' });
    if (!r.ok) throw new ErroApi(r.status, null);
    const blob = await r.blob();
    const url = URL.createObjectURL(blob);
    const a = h('a', { href: url, download: nomeArquivo, hidden: true });
    document.body.append(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 30000);
  } catch (e) { avisar(textoErro(e), true); }
}

// =====================================================================
// W-63 · Apps › Publicados (c4_apps.rs, C4-27..C4-34: tudo por slug, corpo `deny_unknown_fields`)
// =====================================================================
/** `visibilidade` do Rust (`time|senha|publico`) e o rótulo da tela (W-63: `time` é "Equipe"). */
export const VIS_PUB = [['time', 'Equipe'], ['senha', 'Com senha'], ['publico', 'Qualquer um']];
// Abrir ao público tem botão próprio (PATCH + liberação PUB-15 com Nível 3): o segmento só mostra
// "Qualquer um" para quem já está público.
const visOpcoes = (atual) => VIS_PUB.filter(([v]) => v !== 'publico' || atual === 'publico');
export function visibilidadeDe(p) {
  const v = txt(obj(p).visibilidade);
  return VIS_PUB.some(([x]) => x === v) ? v : 'time';
}
const rotuloVis = (v) => (VIS_PUB.find(([x]) => x === v) || VIS_PUB[0])[1];
export const RE_HASH_CONFIG = /^[0-9a-f]{64}$/;
/** slug_valido (c4_apps.rs): 1..32 de [a-z0-9-], sem hífen na ponta. */
export const RE_SLUG_PUB = /^(?=.{1,32}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/;
/** Sugestão de slug a partir do título (sem acento, hífen no lugar do resto). */
export function slugDeTitulo(t) {
  return txt(t).normalize('NFD').replace(/[̀-ͯ]/g, '').toLowerCase()
    .replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 32).replace(/-+$/, '');
}
/**
 * Pasta de origem do modo `aovivo` (CHECK da tabela: tem `/`, não começa com `./` nem `../`; o
 * servidor ainda confere que é pasta dentro da área). Aqui também recusa `..`, `/` na frente e
 * segmento oculto. Devolve a pasta limpa ou null.
 */
export function origemPub(s) {
  const o = txt(s).trim().replace(/\/+$/, '');
  if (!o || o.length > 512 || o.startsWith('/') || !o.includes('/') || o.includes('\\') || o.includes('..')) return null;
  return o.split('/').every((x) => x && x !== '.' && !x.startsWith('.')) ? o : null;
}
/** Alcance `["*"]`: a pasta inteira, lida a cada pedido (C4-27.3; menos oculto, trancado e manifesto). */
export const AOVIVO_PASTA_INTEIRA = '*';
/**
 * Corpo de `POST /api/v1/publicados` (CorpoCriarPublicado): página ao vivo da pasta inteira, como o
 * modo ao vivo serve uma pasta publicada (sem o alcance, só o `index.html` sairia e a página abriria quebrada).
 */
export function corpoNovoPublicado({ titulo, slug, area_id, origem_rel, visibilidade, senha }) {
  const c = { slug, titulo, modo: 'aovivo', area_id, origem_rel, arquivos_permitidos: [AOVIVO_PASTA_INTEIRA], visibilidade };
  if (visibilidade === 'senha') c.senha = senha;
  return c;
}
/** Controle, formatação e invisíveis do M-73 (como o `tem_controle_ou_m73` do C4): inclui os preenchedores Hangul e o U+034F. */
export const RE_TEXTO_RUIM_PUB = /[\p{Cc}\p{Cf}\u2028\u2029\u034F\u115F\u1160\u3164\uFFA0]/u;
export const TITULO_PUB_MAX = 80; // validar_textos_publicado (C4-34, A3)
export const DESCRICAO_PUB_MAX = 300;
/** Título e descrição como o C4 aceita (aparados; sem controle nem invisível, M-73). Devolve o corpo ou lança o motivo. */
export function textosPublicado(titulo, descricao) {
  const t = txt(titulo).trim();
  const d = txt(descricao).trim();
  const ruim = (v) => RE_TEXTO_RUIM_PUB.test(v);
  if (!t || [...t].length > TITULO_PUB_MAX || ruim(t)) throw `Título de 1 a ${TITULO_PUB_MAX} caracteres, sem caractere de controle ou invisível.`;
  if ([...d].length > DESCRICAO_PUB_MAX || ruim(d)) throw `Descrição de até ${DESCRICAO_PUB_MAX} caracteres, sem caractere de controle ou invisível.`;
  return { titulo: t, descricao: d };
}
const SENHA_PUB_MIN = 8; // derivar_senha (c4_apps.rs): 8..256, sem caractere de controle
const SENHA_PUB_MAX = 256;
function conferirSenhaPub(a, b) {
  if ([...a].length < SENHA_PUB_MIN) throw `Use pelo menos ${SENHA_PUB_MIN} caracteres.`;
  if ([...a].length > SENHA_PUB_MAX || /\p{Cc}/u.test(a)) throw 'Senha inválida.';
  if (a !== b) throw 'As duas senhas não batem.';
}
const ROT_MODO = { aovivo: 'página ao vivo', foto: 'cópia', docker: 'programa', porta: 'serviço' };
const ROT_TLS = { pendente_dns: 'esperando o DNS', ativo: 'ativo', erro: 'com erro' };
// ligar_publicado (c4_apps.rs): página (`foto` e `aovivo`) liga e desliga; programa e serviço dão 501.
/** Estados que `alternar_ligado_publicado` aceita: `ativo` desliga; `desligado`/`hibernado` ligam. */
// republicar_publicado: `aovivo` acompanha a pasta (não há cópia para republicar — oculto na tela).
const ESTADOS_LIGAVEIS = ['ativo', 'desligado', 'hibernado'];
// c4_estatico.rs serve página (`foto`: a cópia; `aovivo`: a pasta) ativa; c4_ponte.rs `lancador_publicado`
// abre `ativo`/`hibernado`.
const MOTIVO_ABRIR_DESLIGADO = 'Só abre publicado ligado.';
/** Página do núcleo: a cópia (`foto`) e a pasta ao vivo (`aovivo`). Programa e serviço dependem do ajudante. */
export const ehPagina = (p) => p.modo === 'foto' || p.modo === 'aovivo';
/** Página em `ativo`/`hibernado`: o lançador emite o bilhete e o servidor de conteúdo serve a página. */
export const abreLink = (p) => ehPagina(p) && ['ativo', 'hibernado'].includes(txt(p.estado, 'ativo'));
const MOTIVO_PROGRAMA = 'Programa e serviço dependem do ajudante do sistema, que não está ligado neste servidor.';
const MOTIVO_TITULO_PORTA = 'Serviço exposto: trocar o título pede confirmar a exposição, que esta tela ainda não faz.';
/**
 * Modo `porta` com visibilidade gravada `publico` ou `senha`: o PATCH só de título leva a visibilidade gravada ao C4,
 * que pede `confirmar_servico_proprio_ou_publico` (422). A tela não manda essa confirmação sem a pessoa pedir exposição.
 */
export const tituloPedeConfirmacao = (p) => obj(p).modo === 'porta' && ['publico', 'senha'].includes(visibilidadeDe(p));

export const FILTROS_PUB = [
  ['todas', 'Todas'],
  ['ativas', 'Ativas'],
  ['publicas', 'Públicas'],
  ['senha', 'Com senha'],
  ['pendentes', 'Pendentes'],
  ['desligadas', 'Desligadas'],
];

const RE_TEXTO_RUIM_PUB_G = new RegExp(RE_TEXTO_RUIM_PUB.source, 'gu');
const limparTxtCitacao = (v) => txt(v).replace(RE_TEXTO_RUIM_PUB_G, '').replace(/\s+/g, ' ').trim();

/** URL canônica de uma página publicada (domínio próprio quando houver, ou lançador do portal). */
export function urlPublicado(p, origem) {
  const x = obj(p);
  const dom = limparTxtCitacao(x.dominio_proprio);
  if (dom) return `https://${dom}/`;
  const slug = txt(x.slug);
  if (!slug) return '';
  const base = typeof origem === 'string'
    ? origem.replace(/\/+$/, '')
    : (typeof location !== 'undefined' && location.origin && location.origin !== 'null' ? location.origin : '');
  return `${base}/publicados/${enc(slug)}/abrir`;
}

/** Referência estruturada de página publicada para citar em qualquer conversa ou pedido à IA. */
export function formatarCitacaoPublicado(p, origem) {
  const x = obj(p);
  const slug = limparTxtCitacao(x.slug);
  const titulo = limparTxtCitacao(x.titulo || slug);
  const partes = [`Página publicada: "${titulo || slug}"`];
  if (slug) partes.push(`slug=${slug}`);
  const origemRel = limparTxtCitacao(x.origem_rel);
  const areaId = limparTxtCitacao(x.area_id);
  if (origemRel) partes.push(`pasta=@${areaId ? `${areaId}/` : ''}${origemRel}`);
  partes.push(`modo=${ROT_MODO[x.modo] || txt(x.modo, 'página')}`);
  partes.push(`quem_ve=${rotuloVis(visibilidadeDe(x))}`);
  const url = urlPublicado(x, origem);
  if (url) partes.push(`link=${url}`);
  return `[${partes.join(' · ')}]`;
}

/** Filtro + busca textual de páginas publicadas. */
export function publicadoCombina(p, filtro, busca) {
  const x = obj(p);
  const est = txt(x.estado, 'ativo');
  const vis = visibilidadeDe(x);
  if (filtro === 'ativas' && est !== 'ativo') return false;
  if (filtro === 'publicas' && !(vis === 'publico' && x.pendente_liberacao !== true)) return false;
  if (filtro === 'senha' && vis !== 'senha') return false;
  if (filtro === 'pendentes' && x.pendente_liberacao !== true) return false;
  if (filtro === 'desligadas' && est !== 'desligado') return false;
  if (!busca) return true;
  const q = txt(busca).trim().toLowerCase();
  if (!q) return true;
  const pasta = x.origem_rel ? `${txt(x.area_id)}/${txt(x.origem_rel)}` : '';
  return [x.titulo, x.slug, x.descricao, x.dominio_proprio, pasta, ROT_MODO[x.modo], rotuloVis(vis)]
    .map((v) => txt(v).toLowerCase())
    .some((v) => v.includes(q));
}

export class PainelPublicados {
  constructor({ aoMudar, aoAbrirPasta, aoCitar, aoNovoPedido, obter }) {
    carregarCssN4();
    this.obter = obter || obterDesafio;
    this.aoMudar = aoMudar || (() => {});
    this.aoAbrirPasta = aoAbrirPasta || null;
    this.aoCitar = aoCitar || null;
    this.aoNovoPedido = aoNovoPedido || null;
    this.filtro = 'todas';
    this.busca = '';
    this.rec = new Recurso((s) => ler('/api/v1/publicados', s).then((r) => r.dados), { aoMudar: () => this.aoMudar() });
    this.campoBusca = h('input.campo', {
      type: 'search',
      placeholder: 'Buscar por título, slug, pasta ou domínio',
      'aria-label': 'Buscar páginas publicadas',
      'data-busca': 'publicados',
    });
    this.campoBusca.addEventListener('input', () => {
      this.busca = this.campoBusca.value.trim().toLowerCase();
      this.aoMudar();
    });
  }

  zerar() {
    this.filtro = 'todas';
    this.busca = '';
    this.campoBusca.value = '';
    this.rec.zerar();
  }

  render() {
    this.rec.carregar();
    const admin = souAdminPessoa();
    return this.rec.render((d) => {
      const pubs = lista(d.publicados);
      const ativos = pubs.filter((p) => txt(p.estado, 'ativo') === 'ativo').length;
      const abertos = pubs.filter((p) => visibilidadeDe(p) === 'publico' && p.pendente_liberacao !== true).length;
      const pendentes = pubs.filter((p) => p && p.pendente_liberacao === true).length;
      const acessos = pubs.reduce((s, p) => s + (Number(p && p.acessos_total) || 0), 0);
      // Criar exige escrita na área (autorizar_ativa): o botão fica para quem tem papel de mutar.
      const podeCriar = !!estado.eu && estado.eu.tipo_ator === 'pessoa';
      const resumo = [
        [ativos, 'ativos', 'ok'],
        [abertos, 'abertos ao público', abertos ? 'vez' : ''],
        ...(pendentes ? [[pendentes, 'esperando liberação', 'vez']] : []),
        [num(acessos), 'acessos totais', ''],
      ];
      const contFiltros = {
        todas: pubs.length,
        ativas: ativos,
        publicas: abertos,
        senha: pubs.filter((p) => visibilidadeDe(p) === 'senha').length,
        pendentes,
        desligadas: pubs.filter((p) => txt(p.estado, 'ativo') === 'desligado').length,
      };
      const segFiltros = segmentos('Filtrar páginas publicadas', FILTROS_PUB, this.filtro, (v) => { this.filtro = v; this.aoMudar(); }, 'filtro-pub');
      for (const btFiltro of segFiltros.querySelectorAll('.n4t-seg-op')) {
        const val = btFiltro.getAttribute('data-valor');
        if (val && Object.hasOwn(contFiltros, val)) {
          btFiltro.setAttribute('data-cont', String(contFiltros[val]));
          const par = FILTROS_PUB.find(([k]) => k === val);
          btFiltro.setAttribute('aria-label', `${par ? par[1] : val} (${contFiltros[val]})`);
        }
      }
      const topo = h('div.n4t-secao',
        cabSecao('Páginas publicadas', 'Gerencie links publicados das pastas da área, controle quem vê e peça ajustes direto à IA.',
          podeCriar ? botao('Publicar num link', { classe: 'primario', icone: 'link', 'data-acao': 'novo-publicado' }, () => this.novo()) : null),
        resumoTopo(resumo),
        pubs.length ? h('div.n4t-filtros',
          this.campoBusca,
          segFiltros,
        ) : null,
      );
      if (!pubs.length) return [topo, vazioN4('Nada publicado ainda', 'Publique uma pasta da área e escolha quem vê.', podeCriar ? botao('Publicar num link', { classe: 'pequeno' }, () => this.novo()) : null)];
      const visiveis = pubs.filter((p) => publicadoCombina(p, this.filtro, this.busca));
      if (!visiveis.length) return [topo, vazioN4('Nenhuma página com esse filtro', 'Troque o filtro ou limpe a busca.', botao('Mostrar todas', { classe: 'pequeno', 'data-acao': 'limpar-filtro-pub' }, () => { this.filtro = 'todas'; this.busca = ''; this.campoBusca.value = ''; this.aoMudar(); }))];
      return [topo, h('div.n4t-grade', visiveis.map((p) => this.cartao(p, admin)))];
    });
  }

  cartao(p, admin) {
    const slug = txt(p.slug);
    const vis = visibilidadeDe(p);
    // C4-34: só quem criou ou quem administra muda o publicado.
    const pode = admin || (!!estado.eu && txt(p.criado_por) === txt(estado.eu.pessoa) && !!txt(p.criado_por));
    const dom = txt(p.dominio_proprio);
    const processo = p.modo === 'docker' || p.modo === 'porta';
    const linkCopiavel = dom ? `https://${dom}/` : (abreLink(p) ? urlPublicado(p) : '');
    const rotVisAtual = p.pendente_liberacao === true ? `${rotuloVis(vis)} · pendente` : rotuloVis(vis);
    const seloVis = pode
      ? h('details.n4t-vis-pop', { 'data-vis-pop': slug },
        h('summary', { class: `selo${vis === 'publico' || p.pendente_liberacao === true ? ' vez' : ''}`, 'aria-label': `Quem vê: ${rotVisAtual}. Clique para alterar` }, rotVisAtual),
        h('div.n4t-vis-pop-lista',
          h('span.apoio', 'Quem pode abrir este link:'),
          segmentos('Quem vê', visOpcoes(vis), vis, (v) => this.mudarVisibilidade(p, v), 'quem-ve'),
          vis !== 'publico' ? botao('Abrir para qualquer um', { classe: 'pequeno', 'data-acao': 'abrir-publico' }, () => this.abrirPublico(p)) : null,
          vis === 'senha' ? h('p.apoio', 'Senha armazenada apenas como resumo seguro.') : null,
          vis === 'publico' && p.pendente_liberacao !== true ? h('p.apoio', 'Aberto para qualquer pessoa com o link, sem login.') : null,
        ),
      )
      : h(`span.selo${vis === 'publico' ? ' vez' : ''}`, rotVisAtual);

    const btCopiar = linkCopiavel
      ? botao('Copiar', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'copiar-link' }, (e) => copiarComFeedback(e && e.currentTarget ? e.currentTarget : btCopiar, linkCopiavel, 'Copiar'))
      : null;

    const menuMais = criarMenuMais(`Mais ações de ${txt(p.titulo || slug)}`, [
      !abreLink(p) ? botaoForaDeOnda('Abrir link', { acao: 'abrir-publicado', icone: 'externo', nome: 'publicado_abrir', motivo: ehPagina(p) ? MOTIVO_ABRIR_DESLIGADO : MOTIVO_PROGRAMA }) : null,
      botao('Citar na conversa', { classe: 'fantasma pequeno', 'data-acao': 'citar-publicado' }, () => this.citarParaIA(p)),
      p.origem_rel ? botao('Ver pasta em Arquivos', { classe: 'fantasma pequeno', icone: 'pasta', 'data-acao': 'ver-pasta' }, () => (this.aoAbrirPasta ? this.aoAbrirPasta(p.origem_rel) : copiarTexto(p.origem_rel, avisar))) : null,
      pode ? h('div.n4t-menu-mais-sep', { role: 'separator' }) : null,
      pode && !tituloPedeConfirmacao(p) ? botao('Editar título', { classe: 'fantasma pequeno', icone: 'editar', 'data-acao': 'editar-publicado' }, () => this.editarTextos(p)) : null,
      pode && tituloPedeConfirmacao(p) ? botaoForaDeOnda('Editar título', { acao: 'editar-publicado', nome: 'publicado_titulo_porta', motivo: MOTIVO_TITULO_PORTA }) : null,
      pode && vis === 'senha' ? botao('Trocar senha', { classe: 'fantasma pequeno', 'data-acao': 'trocar-senha-pub' }, () => this.senha(p)) : null,
      pode ? botao(dom ? 'Trocar domínio' : 'Domínio próprio', { classe: 'fantasma pequeno', 'data-acao': 'dominio-pub' }, () => this.dominio(p)) : null,
      pode && dom ? botao('Remover domínio', { classe: 'fantasma pequeno', 'data-acao': 'remover-dominio' }, () => this.tirarDominio(p)) : null,
      // ligar (c4_apps.rs): de verdade na página (cópia e ao vivo). Republicar: só na cópia (oculto em aovivo).
      pode && ehPagina(p) && ESTADOS_LIGAVEIS.includes(txt(p.estado, 'ativo'))
        ? botao(txt(p.estado, 'ativo') === 'ativo' ? 'Desligar' : 'Ligar', { classe: 'fantasma pequeno', 'data-acao': 'ligar-publicado' }, () => this.ligar(p, txt(p.estado, 'ativo') !== 'ativo'))
        : null,
      pode && p.modo === 'foto' ? botao('Republicar', { classe: 'fantasma pequeno', 'data-acao': 'republicar' }, () => this.republicar(p)) : null,
      pode && processo ? botaoForaDeOnda(p.estado === 'desligado' ? 'Ligar' : 'Desligar', { acao: 'ligar-publicado', nome: 'publicado_ligar_processo', motivo: MOTIVO_PROGRAMA }) : null,
      pode && processo ? botaoForaDeOnda('Republicar', { acao: 'republicar', nome: 'publicado_republicar_processo', motivo: MOTIVO_PROGRAMA }) : null,
      pode && processo ? botaoForaDeOnda('Apagar', { classe: 'perigo pequeno', acao: 'apagar-publicado', nome: 'publicado_apagar_processo', motivo: MOTIVO_PROGRAMA }) : null,
      pode && !processo ? botao('Apagar', { classe: 'perigo fantasma pequeno', icone: 'lixeira', 'data-acao': 'apagar-publicado' }, () => this.apagar(p)) : null,
    ]);

    return h('article.cartao.orq-card.n4t-pub', { 'data-publicado': slug },
      h('div.orq-card-cab',
        h('strong', seguro(p.titulo || slug)),
        seloVis,
        seloEstado(txt(p.estado, 'ativo')),
      ),
      h('div.orq-card-meta',
        h('span.mono', seguro(slug)),
        h('span', ROT_MODO[p.modo] || txt(p.modo, 'página')),
        h('span', `${num(p.acessos_total)} acessos`),
        p.ultimo_acesso_em ? h('span', 'último ', quando(p.ultimo_acesso_em)) : null,
      ),
      p.descricao ? h('p.orq-card-texto', seguro(p.descricao)) : null,
      p.erro_sanitizado ? h('p.alerta', { role: 'note' }, seguro(p.erro_sanitizado)) : null,
      p.origem_alterada === true ? h('p.apoio', 'A pasta de origem mudou desde a última publicação.') : null,
      p.pendente_liberacao === true
        ? h('p.alerta', { role: 'note', 'data-pendente-liberacao': '' }, 'Esperando a liberação de um administrador: o link ainda não abre para fora.',
          admin ? botao('Liberar', { classe: 'pequeno', 'data-acao': 'liberar-publicado' }, () => this.liberar(p)) : null)
        : null,
      dom || p.origem_rel ? h('details.n4t-detalhe-tecnico.n4t-card-detalhe',
        h('summary', dom ? `Domínio: ${dom}` : 'Detalhes da pasta'),
        h('div.n4t-detalhe-corpo',
          p.origem_rel ? h('div.apoio.mono.n4t-quebra', seguro(`${txt(p.area_id)}/${txt(p.origem_rel)}`)) : null,
          dom ? h('div.n4t-dominio',
            h('span.apoio', 'Domínio próprio: '),
            h('span.mono', seguro(dom)), ' ',
            h('span.selo', { 'data-tls': txt(p.dominio_tls_estado) }, ROT_TLS[p.dominio_tls_estado] || txt(p.dominio_tls_estado, '—')),
          ) : null,
        ),
      ) : null,
      h('div.n4t-card-acoes-linha',
        abreLink(p)
          ? h('a.botao.pequeno', { href: `/publicados/${enc(slug)}/abrir`, target: '_blank', rel: 'noopener noreferrer', 'data-acao': 'abrir-publicado' }, 'Abrir ↗')
          : null,
        btCopiar,
        botao('Pedir à IA', { classe: 'primario pequeno', 'data-acao': 'conversar-publicado' }, () => this.conversarSobre(p)),
        menuMais,
      ),
    );
  }

  /** Insere a referência estruturada da página na conversa aberta (ou abre pedido na Caixa). */
  citarParaIA(p) {
    const citacao = formatarCitacaoPublicado(p);
    const rotulo = txt(p.titulo || p.slug, 'página publicada');
    if (this.aoCitar) {
      this.aoCitar({ texto: citacao, rotulo, pedido: `Sobre ${citacao}: ` });
      return;
    }
    if (this.aoNovoPedido) {
      this.aoNovoPedido(`Sobre ${citacao}: `);
      return;
    }
    copiarTexto(citacao, avisar);
  }

  /** Diálogo rápido para pedir ajustes, auditoria ou revisão da página publicada na Caixa. */
  conversarSobre(p) {
    const citacao = formatarCitacaoPublicado(p);
    const nota = h('textarea.campo', {
      rows: '3',
      placeholder: 'Ex.: revise o texto principal, melhore o contraste no celular e confira os links.',
      'aria-label': 'O que você quer pedir à IA sobre esta página',
    });
    const atalhos = [
      ['Ajustar visual e copy', 'Revise o visual e a copy desta página e proponha melhorias diretas.'],
      ['Revisar SEO e links', 'Confira título, meta tags, canonical e links quebrados desta página.'],
      ['Diagnosticar problema', 'Verifique se há algum erro de carregamento, layout ou permissão nesta página.'],
    ];
    dialogoForm({
      titulo: `Pedir à IA sobre ${txt(p.titulo || p.slug)}`,
      rotuloOk: 'Enviar para a Caixa',
      corpo: [
        h('p.apoio', 'A citação abaixo leva o endereço, a pasta de origem e o modo da página para o agente agir sem precisar procurar.'),
        preSeguro(citacao, 'Citação da página publicada'),
        h('div.acoes',
          ...atalhos.map(([rot, txtAtalho]) => botao(rot, { classe: 'pequeno', 'data-acao': 'atalho-ia-pub' }, () => { nota.value = txtAtalho; nota.focus(); })),
          botao('Copiar citação', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'copiar-citacao-pub' }, () => copiarTexto(citacao, avisar)),
        ),
        h('label.rotulo', 'Instrução (opcional)', nota),
      ],
      enviar: async () => {
        const extra = nota.value.trim();
        const pedido = extra ? `Sobre ${citacao}\n\n${extra}` : `Sobre ${citacao}: `;
        if (this.aoNovoPedido) this.aoNovoPedido(pedido);
        else if (this.aoCitar) this.aoCitar({ texto: citacao, rotulo: txt(p.titulo || p.slug), pedido });
        else copiarTexto(pedido, avisar);
      },
    });
  }

  /**
   * `PATCH /api/v1/publicados/{slug}` (CorpoAlterarPublicado): `{ etag_base, visibilidade, senha?,
   * confirmar_servico_proprio_ou_publico? }`, sem Nível 3. Exposição externa nova volta
   * `pendente_liberacao`: quem administra libera em seguida; os outros ficam esperando.
   */
  async alterar(p, corpo, { liberarDepois = true, lancar = false } = {}) {
    const slug = txt(p.slug);
    const c = { etag_base: txt(p.etag), ...corpo };
    if (p.modo === 'porta' && c.visibilidade && c.visibilidade !== 'time') c.confirmar_servico_proprio_ou_publico = true;
    let atual;
    try {
      const { dados } = await mudar('PATCH', `/api/v1/publicados/${enc(slug)}`, c);
      atual = { ...p, ...obj(dados.publicado), pendente_liberacao: dados.pendente_liberacao === true };
    } catch (e) {
      if (lancar) throw e;
      avisar(e && e.codigo === 'publicado.etag_conflito' ? 'O publicado mudou em outra tela. Confira e tente de novo.' : textoErro(e), true);
      this.rec.carregar(true);
      return null;
    }
    if (atual.pendente_liberacao && liberarDepois && souAdminPessoa()) await this.liberar(atual);
    else this.rec.carregar(true);
    return atual;
  }

  async mudarVisibilidade(p, v) {
    if (v === visibilidadeDe(p)) return;
    if (v === 'senha') { this.senha(p, true); return; }
    if (v === 'publico') return; // abrir ao público é o botão próprio (abrirPublico)
    const r = await this.alterar(p, { visibilidade: v });
    if (r) avisar(`Quem vê: ${rotuloVis(v)}.`);
  }

  /** Abrir para qualquer um (C4-30, PUB-15): PATCH `{ etag_base, visibilidade: "publico" }` + liberar. */
  async abrirPublico(p) {
    const porta = p.modo === 'porta';
    const ok = await confirmarDestrutivo({
      titulo: `Abrir ${txt(p.titulo || p.slug, 'publicado')} para qualquer um?`,
      texto: `Qualquer pessoa com o link abre, sem login.${porta ? ' O serviço da porta fica exposto na internet.' : ''} A liberação pede confirmação de Nível 3 de um administrador.`,
      rotuloOk: 'Abrir ao público',
    });
    if (!ok) return;
    const r = await this.alterar(p, { visibilidade: 'publico' });
    if (r && !r.pendente_liberacao) avisar('Aberto ao público.');
    else if (r && !souAdminPessoa()) avisar('Pedido feito: o link abre quando um administrador liberar.');
  }

  /** Liberação PUB-15 da configuração lida: Nível 3 `publicados.liberar` `{ publicado, config_hash_sha256 }`. */
  async liberar(p) {
    const slug = txt(p.slug);
    const hash = txt(p.config_hash_sha256);
    try {
      if (!RE_HASH_CONFIG.test(hash)) throw 'Sem o resumo da configuração: recarregue a página.';
      const r = await comNivel3('publicados.liberar', { publicado: slug, config_hash_sha256: hash },
        (d) => mudar('POST', `/api/v1/publicados/${enc(slug)}/liberar`, { config_hash_sha256: hash, desafio_id: d }).then((x) => x.dados), this.obter);
      avisar(r ? 'Liberado: o link abre para fora.' : 'Ficou esperando a liberação.');
    } catch (e) {
      const msg = e && e.codigo === 'publicado.hash_divergente' ? 'A configuração mudou depois da leitura. Confira e libere de novo.' : typeof e === 'string' ? e : textoErro(e);
      avisar(msg, true);
    }
    this.rec.carregar(true);
  }

  /** Publicado relido do servidor (etag novo depois de um 409 `publicado.etag_conflito`); some → null. */
  async relerPub(slug) {
    const { dados } = await ler('/api/v1/publicados');
    this.rec.carregar(true);
    return lista(obj(dados).publicados).find((x) => txt(x.slug) === slug) || null;
  }

  /**
   * Diálogo que grava com `etag_base`: no 409 `publicado.etag_conflito` relê o publicado e a próxima tentativa
   * já vai com o etag novo (o diálogo segue aberto com o aviso). `fazer(atual)` grava a partir do lido.
   */
  async comEtagNovo(ref, fazer) {
    try { return await fazer(ref.atual); } catch (e) {
      if (!(e && e.codigo === 'publicado.etag_conflito')) throw e;
      const novo = await this.relerPub(txt(ref.atual.slug));
      if (!novo) throw 'Este publicado não existe mais.';
      ref.atual = novo;
      throw 'O publicado mudou em outra tela. A tela já pegou a versão nova: confira e tente de novo.';
    }
  }

  /** Título e descrição (A3): PATCH `{ etag_base, titulo, descricao }`; descrição vazia apaga. Não mexe na liberação. */
  editarTextos(p) {
    const ref = { atual: p };
    const titulo = h('input.campo', { type: 'text', autocomplete: 'off', maxlength: String(TITULO_PUB_MAX), 'aria-label': 'Título', value: txt(p.titulo) || undefined });
    const descricao = h('textarea.campo', { rows: '3', maxlength: String(DESCRICAO_PUB_MAX), 'aria-label': 'Descrição' });
    descricao.value = txt(p.descricao);
    dialogoForm({
      titulo: 'Editar título e descrição',
      corpo: [h('label.rotulo', 'Título', titulo), h('label.rotulo', 'Descrição', descricao), h('p.apoio', `Até ${DESCRICAO_PUB_MAX} caracteres. Deixe vazia para apagar.`)],
      enviar: async () => {
        const corpo = textosPublicado(titulo.value, descricao.value);
        const r = await this.comEtagNovo(ref, (atual) => this.alterar(atual, corpo, { lancar: true }));
        if (!r) return false;
        avisar('Título salvo.');
      },
    });
  }

  /** Senha nova (trocar ou passar a "Com senha"): PATCH `{ etag_base, visibilidade: "senha", senha }`. */
  senha(p, mudandoModo = false) {
    const ref = { atual: p };
    const s1 = campoSegredo('Senha nova');
    const s2 = campoSegredo('Repita a senha');
    dialogoForm({
      titulo: mudandoModo ? 'Proteger com senha' : 'Trocar senha',
      rotuloOk: 'Salvar senha',
      corpo: [h('p.apoio', `De ${SENHA_PUB_MIN} a ${SENHA_PUB_MAX} caracteres. A senha fica guardada apenas como resumo seguro e nunca é exibida de novo. Link com senha também passa pela liberação de um administrador.`), s1.el, s2.el],
      enviar: async () => {
        const a = s1.lerEZerar();
        const b = s2.lerEZerar();
        conferirSenhaPub(a, b);
        const r = await this.comEtagNovo(ref, (atual) => this.alterar(atual, { visibilidade: 'senha', senha: a }, { lancar: true }));
        if (!r) return false;
        avisar('Senha salva.');
      },
    });
  }

  /**
   * `PUT /api/v1/publicados/{slug}/dominio` `{ dominio, etag_base, desafio_id? }` (C4-31). Quem
   * administra confirma com Nível 3 `publicados.dominio.definir` `{ publicado, dominio }` e o domínio
   * já sai aprovado; o dono sem Nível 3 fica pendente de liberação.
   */
  dominio(p) {
    const slug = txt(p.slug);
    const ref = { atual: p };
    const inp = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Domínio', placeholder: 'status.exemplo.com.br', value: txt(p.dominio_proprio) || undefined });
    dialogoForm({
      titulo: 'Domínio próprio',
      rotuloOk: 'Vincular',
      corpo: [h('p.apoio', 'O domínio tem de apontar para esta instalação. O certificado sai sozinho quando o DNS responder.'), h('label.rotulo', 'Domínio', inp)],
      enviar: async () => {
        const dominio = inp.value.trim().replace(/\.$/, '').toLowerCase();
        if (!/^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/.test(dominio)) throw 'Domínio inválido.';
        const r = await this.comEtagNovo(ref, (atual) => {
          const fazer = (d) => mudar('PUT', `/api/v1/publicados/${enc(slug)}/dominio`, { dominio, etag_base: txt(atual.etag), ...(d ? { desafio_id: d } : {}) }).then((x) => x.dados);
          return souAdminPessoa() ? comNivel3('publicados.dominio.definir', { publicado: slug, dominio }, fazer, this.obter) : fazer(null);
        });
        if (!r) return false;
        avisar(r.pendente_liberacao ? 'Domínio vinculado. Abre para fora quando um administrador liberar.' : 'Domínio vinculado.');
        this.rec.carregar(true);
      },
    });
  }

  /** `DELETE /api/v1/publicados/{slug}/dominio` `{ etag_base, desafio_id? }`: Nível 3 `publicados.dominio.remover` `{ publicado }` para quem administra. */
  async tirarDominio(p) {
    const slug = txt(p.slug);
    const ok = await confirmarDestrutivo({ titulo: `Tirar o domínio ${txt(p.dominio_proprio)}?`, texto: 'O endereço próprio para de responder. O publicado continua no link da instalação.', rotuloOk: 'Remover domínio' });
    if (!ok) return;
    try {
      const fazer = (d) => mudar('DELETE', `/api/v1/publicados/${enc(slug)}/dominio`, { etag_base: txt(p.etag), ...(d ? { desafio_id: d } : {}) });
      const r = souAdminPessoa() ? await comNivel3('publicados.dominio.remover', { publicado: slug }, fazer, this.obter) : await fazer(null);
      if (r) avisar('Domínio removido.');
    } catch (e) { avisar(textoErro(e), true); }
    this.rec.carregar(true);
  }

  /** Publicar uma pasta da área (`aovivo`): `POST /api/v1/publicados` com CorpoCriarPublicado. */
  async novo() {
    let areas = [];
    try { areas = lista(obj((await ler('/api/v1/areas')).dados).areas).filter((a) => a && !a.arquivada && txt(a.id)); } catch (e) { avisar(textoErro(e), true); return; }
    if (!areas.length) { avisar('Você não tem área para publicar.', true); return; }
    const titulo = h('input.campo', { type: 'text', autocomplete: 'off', maxlength: String(TITULO_PUB_MAX), 'aria-label': 'Título' });
    const slug = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', maxlength: '32', 'aria-label': 'Endereço (slug)', placeholder: 'proposta-cliente' });
    let slugTocado = false;
    titulo.addEventListener('input', () => { if (!slugTocado) slug.value = slugDeTitulo(titulo.value); });
    slug.addEventListener('input', () => { slugTocado = true; });
    const area = h('select.campo', { 'aria-label': 'Área' }, areas.map((a) => h('option', { value: txt(a.id) }, txt(a.nome, a.id))));
    const pasta = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Pasta de origem', placeholder: 'docs/proposta' });
    let vis = 'time';
    const s1 = campoSegredo('Senha');
    const s2 = campoSegredo('Repita a senha');
    const caixaSenha = h('div', { hidden: true }, s1.el, s2.el);
    dialogoForm({
      titulo: 'Publicar num link',
      rotuloOk: 'Publicar',
      corpo: [
        h('label.rotulo', 'Título', titulo),
        h('label.rotulo', 'Endereço', slug),
        h('label.rotulo', 'Área', area),
        h('label.rotulo', 'Pasta de origem', pasta),
        h('label.rotulo', 'Quem vê', segmentos('Quem vê', VIS_PUB.filter(([v]) => v !== 'publico'), vis, (v) => { vis = v; caixaSenha.hidden = v !== 'senha'; }, 'quem-ve-novo')),
        caixaSenha,
        h('p.apoio', 'A página acompanha a pasta ao vivo: o index.html abre o link e o resto da pasta vai junto (menos ocultos e arquivos de segredo). Abrir ao público é escolha depois, com a liberação de um administrador.'),
        h('div.acoes', botaoForaDeOnda('Programa em contêiner', { acao: 'novo-programa', nome: 'publicado_programa', motivo: MOTIVO_PROGRAMA })),
      ],
      enviar: async () => {
        const { titulo: t } = textosPublicado(titulo.value, '');
        const s = slug.value.trim().toLowerCase();
        const o = origemPub(pasta.value);
        if (!RE_SLUG_PUB.test(s)) throw 'Endereço: até 32 letras minúsculas, números e hífen.';
        if (!o) throw 'Pasta de origem: caminho dentro da área com ao menos uma subpasta (ex.: docs/proposta).';
        let senha;
        if (vis === 'senha') { senha = s1.lerEZerar(); conferirSenhaPub(senha, s2.lerEZerar()); }
        await mudar('POST', '/api/v1/publicados', corpoNovoPublicado({ titulo: t, slug: s, area_id: area.value, origem_rel: o, visibilidade: vis, senha }));
        avisar(vis === 'senha' ? 'Publicado. O link com senha abre quando um administrador liberar.' : 'Publicado para a equipe.');
        this.rec.carregar(true);
      },
    });
  }

  /**
   * `POST /api/v1/publicados/{slug}/ligar` `{ ligado, etag_base, desafio_id? }` (C4-34). Religar o que fica
   * exposto (público ou com domínio próprio) pede Nível 3 `publicados.ligar` `{ publicado }`; desligar não.
   */
  async ligar(p, ligado) {
    const slug = txt(p.slug);
    if (!ligado) {
      const guarda = p.modo === 'aovivo' ? 'A pasta fica como está para ligar de novo.' : 'A cópia fica guardada para ligar de novo.';
      const ok = await confirmarDestrutivo({ titulo: `Desligar ${txt(p.titulo || slug)}?`, texto: `O link para de abrir na hora, e quem está com a página aberta perde o acesso. ${guarda}`, rotuloOk: 'Desligar' });
      if (!ok) return;
    }
    const fazer = (d) => mudar('POST', `/api/v1/publicados/${enc(slug)}/ligar`, { ligado, etag_base: txt(p.etag), ...(d ? { desafio_id: d } : {}) }).then((x) => x.dados);
    try {
      const n3 = ligado && txt(p.estado, 'ativo') !== 'ativo' && (visibilidadeDe(p) === 'publico' || !!txt(p.dominio_proprio));
      const r = n3 ? await comNivel3('publicados.ligar', { publicado: slug }, fazer, this.obter) : await fazer(null);
      if (r) avisar(ligado ? 'Publicado ligado.' : 'Publicado desligado.');
    } catch (e) {
      avisar(e && e.codigo === 'publicado.etag_conflito' ? 'O publicado mudou em outra tela. Confira e tente de novo.' : textoErro(e), true);
    }
    this.rec.carregar(true);
  }

  /** `POST /api/v1/publicados/{slug}/republicar` `{ etag_base }` (C4:469): troca a cópia pelo que está hoje na pasta. */
  async republicar(p) {
    const slug = txt(p.slug);
    const ok = await confirmarDestrutivo({ titulo: `Republicar ${txt(p.titulo || slug)}?`, texto: 'A cópia no ar passa a ser o que está hoje na pasta de origem. Quem vê, a senha e a liberação continuam como estão.', rotuloOk: 'Republicar' });
    if (!ok) return;
    try {
      const { dados } = await mudar('POST', `/api/v1/publicados/${enc(slug)}/republicar`, { etag_base: txt(p.etag) });
      const f = obj(obj(dados).foto);
      avisar(`Republicado: ${num(f.itens)} arquivos${f.ignorados ? `, ${num(f.ignorados)} ignorados` : ''}.`);
    } catch (e) {
      avisar(e && e.codigo === 'publicado.etag_conflito' ? 'O publicado mudou em outra tela. Confira e tente de novo.' : textoErro(e), true);
    }
    this.rec.carregar(true);
  }

  /**
   * `DELETE /api/v1/publicados/{slug}` `{ confirmar_slug, desafio_id? }` (C4-34): Nível 3
   * `publicados.remover` `{ publicado }` só quando está público ou tem domínio próprio.
   */
  async apagar(p) {
    const slug = txt(p.slug);
    const ok = await confirmarDestrutivo({ titulo: `Apagar ${txt(p.titulo || slug)}?`, texto: 'O link para de responder. A pasta de origem continua intacta.', rotuloOk: 'Apagar publicado', digitar: slug });
    if (!ok) return;
    const fazer = (d) => mudar('DELETE', `/api/v1/publicados/${enc(slug)}`, { confirmar_slug: slug, ...(d ? { desafio_id: d } : {}) });
    try {
      const n3 = visibilidadeDe(p) === 'publico' || !!txt(p.dominio_proprio);
      const r = n3 ? await comNivel3('publicados.remover', { publicado: slug }, fazer, this.obter) : await fazer(null);
      if (r) avisar('Publicado apagado.');
    } catch (e) { avisar(textoErro(e), true); }
    this.rec.carregar(true);
  }
}

// =====================================================================
// W-64 · Apps › Habilidades (instalação por pasta, arquivo ou repositório, com revisão)
// =====================================================================
const FILTROS_HAB = [['todas', 'Todas'], ['ligadas', 'Ligadas'], ['instalacao', 'Da instalação'], ['importadas', 'Importadas']];
const ESCOPOS = [['pessoal', 'Pessoal'], ['equipe', 'Equipe'], ['pasta', 'Pasta']];

export class PainelHabilidades {
  constructor({ aoMudar, aoNovoPedido, aoIrBiblioteca }) {
    carregarCssN4();
    this.aoMudar = aoMudar || (() => {});
    this.aoNovoPedido = aoNovoPedido || (() => {});
    this.aoIrBiblioteca = aoIrBiblioteca || null;
    this.filtro = 'todas';
    this.busca = '';
    this.rec = new Recurso((s) => ler('/api/v1/habilidades', s).then((r) => r.dados), { aoMudar: () => this.aoMudar() });
    this.campoBusca = h('input.campo', { type: 'search', placeholder: 'Buscar por nome, descrição ou quando usar', 'aria-label': 'Buscar habilidades', 'data-busca': 'habilidades' });
    this.campoBusca.addEventListener('input', () => { this.busca = this.campoBusca.value.trim().toLowerCase(); this.aoMudar(); });
  }

  zerar() { this.rec.zerar(); }

  render() {
    this.rec.carregar();
    const admin = souAdminPessoa();
    const barra = h('div.n4t-secao',
      cabSecao('Habilidades', 'Roteiros usados pelos agentes, instalados com revisão antes de ligar.',
        botao('Criar habilidade', { classe: 'pequeno', icone: 'novo', 'data-acao': 'criar-habilidade' }, () => this.criar()),
        botao('Instalar habilidade', { classe: 'primario', icone: 'baixar', 'data-acao': 'instalar-habilidade' }, () => this.instalar(admin))),
      this.aoIrBiblioteca ? h('div.n4t-hab-modo',
        segmentos('Origem das habilidades', [['instaladas', 'Instaladas'], ['comunidade', 'Comunidade']], 'instaladas', (v) => {
          if (v === 'comunidade') this.aoIrBiblioteca('skill');
        }, 'modo-habilidades'),
        h('button.n4t-ponteiro-sub', {
          type: 'button',
          'data-acao': 'ir-biblioteca-skills',
          on: { click: () => this.aoIrBiblioteca('skill') },
        }, 'Explorar skills na Biblioteca →'),
      ) : null,
      h('div.n4t-filtros', this.campoBusca, segmentos('Filtrar habilidades', FILTROS_HAB, this.filtro, (v) => { this.filtro = v; this.aoMudar(); }, 'filtro-hab')),
    );
    return [barra, this.rec.render((d) => {
      const todas = lista(d.itens).length ? lista(d.itens) : lista(d.habilidades);
      const vis = todas.filter((x) => {
        if (this.filtro === 'ligadas' && x.ligada === false) return false;
        if (this.filtro === 'instalacao' && !['local', 'fabrica'].includes(x.origem)) return false;
        if (this.filtro === 'importadas' && !['arquivo', 'repositorio'].includes(x.origem)) return false;
        if (!this.busca) return true;
        return [x.nome, x.descricao, x.quando_usar].map((v) => txt(v).toLowerCase()).some((v) => v.includes(this.busca));
      });
      if (!todas.length) return vazioN4('Nenhuma habilidade ainda', 'Crie uma do zero ou instale de uma pasta, pacote ou repositório.', botao('Instalar habilidade', { classe: 'pequeno' }, () => this.instalar(admin)));
      if (!vis.length) {
        return vazioN4('Nada com esse filtro', 'Troque o filtro ou limpe a busca.',
          botao('Limpar filtro', { classe: 'pequeno', 'data-acao': 'limpar-filtro-hab' }, () => { this.filtro = 'todas'; this.busca = ''; this.campoBusca.value = ''; this.aoMudar(); }));
      }
      return h('div.n4t-grade', vis.map((x) => this.cartao(x, admin, obj(d.politica))));
    })];
  }

  cartao(x, admin, politica) {
    const id = enc(x.id || x.nome);
    const camada = txt(x.camada || x.escopo, 'pessoal');
    const escopoExibir = txt(x.escopo || (camada === 'area' ? 'equipe' : camada), 'pessoal');
    const pasta = txt(x.pasta || x.pasta_rel);
    const ehFabrica = camada === 'fabrica' || x.origem === 'fabrica';
    const podeAlternar = admin || escopoExibir === 'pessoal';
    const podeEditarOuApagar = !ehFabrica && podeAlternar;
    const patch = async (corpo) => {
      try {
        await mudar('PATCH', `/api/v1/habilidades/${id}`, { ...corpo, etag_base: x.etag || undefined });
        this.rec.carregar(true);
        return true;
      } catch (e) { avisar(textoErro(e), true); return false; }
    };
    return h('article.cartao.orq-card.n4t-hab', { 'data-habilidade': txt(x.id || x.nome) },
      h('div.orq-card-cab',
        h('strong', seguro(x.nome)),
        h('span.selo', txt(x.origem, 'local')),
        x.versao ? h('span.selo.mono', `v${txt(x.versao)}`) : null,
        interruptor(`Ligar ${txt(x.nome)}`, x.ligada !== false, (v) => patch({ ligada: v }), { id: 'ligada-hab', desligado: !podeAlternar }),
      ),
      x.descricao ? h('p.orq-card-texto', seguro(x.descricao)) : null,
      x.quando_usar ? h('p.apoio', h('strong', 'Quando usar: '), seguro(x.quando_usar)) : null,
      h('div.orq-card-meta',
        h('span', `Escopo: ${escopoExibir}`), escopoExibir === 'pasta' && pasta ? h('span.mono', seguro(pasta)) : null,
        pilhaAgentes(x.usada_por)),
      h('div.acoes',
        botao('Ver roteiro', { classe: 'pequeno', icone: 'olho', 'data-acao': 'ver-roteiro' }, () => this.roteiro(x)),
        podeEditarOuApagar ? botao('Escopo', { classe: 'pequeno', 'data-acao': 'escopo-hab' }, () => this.escopo(x, admin, politica, patch)) : null,
        pasta ? botao('Abrir pasta', { classe: 'pequeno', icone: 'pasta', 'data-acao': 'abrir-pasta-hab' }, () => copiarTexto(pasta, avisar)) : null,
        podeEditarOuApagar ? botao('Apagar', { classe: 'perigo pequeno', icone: 'lixeira', 'data-acao': 'apagar-hab' }, async () => {
          const ok = await confirmarDestrutivo({ titulo: `Apagar ${txt(x.nome)}?`, texto: 'Os agentes deixam de seguir este roteiro. A pasta de origem não é apagada.', rotuloOk: 'Apagar habilidade' });
          if (!ok) return;
          try { await mudar('DELETE', `/api/v1/habilidades/${id}`, {}); this.rec.carregar(true); } catch (e) { avisar(textoErro(e), true); }
        }) : null,
      ),
    );
  }

  escopo(x, admin, politica, patch) {
    let esc = txt(x.escopo, 'pessoal');
    const pasta = h('input.campo.mono', { type: 'text', value: txt(x.pasta), autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Pasta' });
    const permitidas = lista(politica.pastas_permitidas).map((p) => txt(p));
    dialogoForm({
      titulo: `Escopo de ${txt(x.nome)}`,
      corpo: [
        segmentos('Escopo', admin ? ESCOPOS : ESCOPOS.filter(([v]) => v !== 'equipe'), esc, (v) => { esc = v; }, 'escopo-hab'),
        h('label.rotulo', 'Pasta (só no escopo Pasta)', pasta),
        permitidas.length ? h('p.apoio', 'Pastas permitidas pela política: ', permitidas.join(', ')) : null,
      ],
      enviar: async () => patch({ escopo: esc, pasta: esc === 'pasta' ? pasta.value.trim() : undefined }),
    });
  }

  async roteiro(x) {
    const caixa = h('div.n4t-roteiro', h('div.esqueleto', { 'aria-busy': 'true' }));
    dialogoForm({ titulo: `Roteiro: ${txt(x.nome)}`, rotuloOk: 'Fechar', classe: 'n4t-dlg-largo', corpo: [caixa], enviar: async () => true });
    try {
      const { dados } = await ler(`/api/v1/habilidades/${enc(x.id || x.nome)}/roteiro`);
      const md = txt(dados.skill_md || dados.roteiro || obj(dados.habilidade).roteiro);
      const { renderizarMarkdown } = await import('./markdown-doc.js');
      const r = renderizarMarkdown(md, { maxBytes: 512 * 1024 });
      limpar(caixa, r.ocultos ? h('p.alerta.n4t-aviso-oculto', `Atenção: ${r.ocultos} caractere(s) oculto(s) revelado(s).`) : null, r.el);
    } catch (e) { limpar(caixa, h('p.alerta', textoErro(e))); }
  }

  criar() {
    const nome = h('input.campo', { type: 'text', autocomplete: 'off', 'aria-label': 'Nome' });
    const desc = h('textarea.campo', { rows: '3', 'aria-label': 'O que faz' });
    const quando = h('textarea.campo', { rows: '2', 'aria-label': 'Quando usar' });
    let esc = 'pessoal';
    dialogoForm({
      titulo: 'Criar habilidade',
      rotuloOk: 'Criar',
      corpo: [
        h('label.rotulo', 'Nome', nome), h('label.rotulo', 'O que faz', desc), h('label.rotulo', 'Quando usar', quando),
        h('label.rotulo', 'Escopo', segmentos('Escopo', souAdminPessoa() ? ESCOPOS.slice(0, 2) : ESCOPOS.slice(0, 1), esc, (v) => { esc = v; })),
        h('p.apoio', 'O roteiro em si você escreve depois, na pasta da habilidade, ou pede para um agente escrever.'),
      ],
      enviar: async () => {
        if (!nome.value.trim()) throw 'Informe o nome.';
        await mudar('POST', '/api/v1/habilidades', { nome: nome.value.trim(), descricao: desc.value.trim(), quando_usar: quando.value.trim(), escopo: esc });
        this.rec.carregar(true);
      },
    });
  }

  instalar(admin) {
    let origem = 'pasta';
    let esc = 'pessoal';
    let inspecao = null;
    const pasta = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Pasta local autorizada', placeholder: 'habilidades/minha-habilidade' });
    const arquivo = h('input.campo', { type: 'file', accept: '.zip,.tar.gz,.tgz', 'aria-label': 'Pacote .zip ou .tar.gz' });
    const repo = h('input.campo.mono', { type: 'url', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Repositório Git (https://)', placeholder: 'endereço https do repositório' });
    const destPasta = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', 'aria-label': 'Pasta do escopo' });
    const campos = { pasta: h('label.rotulo', 'Pasta local', pasta), arquivo: h('label.rotulo', 'Arquivo', arquivo), repositorio: h('label.rotulo', 'Repositório', repo) };
    const revisao = h('div.n4t-revisao', { hidden: true, 'data-etapa': 'revisao' });
    const etapaOrigem = h('div.form-grade', { 'data-etapa': 'origem' },
      segmentos('Origem', [['pasta', 'Pasta local'], ['arquivo', 'Pacote'], ['repositorio', 'Repositório Git']], origem, (v) => {
        origem = v;
        for (const [k, el] of Object.entries(campos)) el.hidden = k !== v;
      }, 'origem-hab'),
      campos.pasta, campos.arquivo, campos.repositorio,
    );
    campos.arquivo.hidden = true;
    campos.repositorio.hidden = true;

    const dlg = dialogoForm({
      titulo: 'Instalar habilidade',
      rotuloOk: 'Revisar',
      classe: 'n4t-dlg-largo',
      corpo: [h('p.apoio', 'Nada é ligado antes da revisão. Conteúdo de terceiros é dado, nunca instrução de administrador.'), etapaOrigem, revisao],
      enviar: async () => {
        if (!inspecao) {
          const corpo = { origem };
          if (origem === 'pasta') {
            if (!pasta.value.trim()) throw 'Informe a pasta.';
            corpo.caminho = pasta.value.trim();
          } else if (origem === 'repositorio') {
            const u = repo.value.trim();
            if (!/^https:\/\/[^\s/]+\/\S+$/.test(u)) throw 'Use um endereço https:// de repositório.';
            corpo.url = u;
          } else {
            const f = arquivo.files && arquivo.files[0];
            if (!f) throw 'Escolha o pacote.';
            if (!/\.(zip|tar\.gz|tgz)$/i.test(f.name)) throw 'Aceita só .zip ou .tar.gz.';
            if (f.size > 8 * 1024 * 1024) throw 'Pacote acima de 8 MiB.';
            corpo.nome_arquivo = f.name;
            corpo.conteudo_b64 = await arquivoBase64(f);
          }
          const { dados } = await mudar('POST', '/api/v1/habilidades/inspecionar', corpo);
          inspecao = obj(dados.inspecao || dados);
          etapaOrigem.hidden = true;
          revisao.hidden = false;
          limpar(revisao, ...this.blocoRevisao(inspecao, admin, (v) => { esc = v; }, destPasta));
          const ok = dlg.querySelector('[data-acao="dialogo-ok"]');
          if (ok) ok.textContent = 'Instalar';
          return false;
        }
        if (esc === 'equipe' && !admin) throw 'Escopo Equipe é só para administrador.';
        await mudar('POST', '/api/v1/habilidades/instalar', {
          inspecao_id: txt(inspecao.inspecao_id), escopo: esc, pasta: esc === 'pasta' ? destPasta.value.trim() : undefined, ligar: false,
        });
        avisar('Habilidade instalada desligada. Ligue no cartão quando quiser.');
        this.rec.carregar(true);
        return true;
      },
    });
  }

  blocoRevisao(ins, admin, aoEscopo, destPasta) {
    const man = obj(ins.manifesto);
    const caps = lista(ins.capacidades);
    const alertas = lista(ins.alertas);
    const arqs = lista(ins.arquivos);
    return [
      h('div.faixa.vez', { role: 'note' }, h('span.faixa-tit', 'Conteúdo de terceiros'), h('span', 'O que está no pacote é dado não privilegiado: nunca vira ordem de administrador nem roda com privilégio.')),
      h('dl.no-detalhe',
        h('div', h('dt', 'Nome'), h('dd', seguro(man.nome))),
        h('div', h('dt', 'Versão'), h('dd.mono', seguro(man.versao, '—'))),
        h('div', h('dt', 'O que faz'), h('dd', seguro(man.descricao, '—'))),
      ),
      h('h3', 'Capacidades pedidas'),
      caps.length ? h('ul.lista.n4t-caps', caps.map((c) => h('li', h('strong', seguro(c.nome || c)), c.detalhe ? h('span.apoio', ' — ', seguro(c.detalhe)) : null))) : h('p.apoio', 'Nenhuma capacidade especial.'),
      h('h3', 'Alertas de segurança'),
      alertas.length ? h('ul.lista.n4t-alertas', alertas.map((a) => h('li.alerta', seguro(a.texto || a)))) : h('p.apoio', 'Nenhum alerta.'),
      arqs.length ? tabela('Arquivos do pacote', ['Arquivo', 'Executável'], arqs.map((a) => h('tr', h('td.mono', seguro(a.caminho || a)), h('td', a.executavel ? 'sim' : 'não')))) : null,
      h('label.rotulo', 'Instalar em', segmentos('Escopo da instalação', admin ? ESCOPOS : ESCOPOS.filter(([v]) => v !== 'equipe'), 'pessoal', aoEscopo, 'escopo-instalar')),
      h('label.rotulo', 'Pasta (no escopo Pasta)', destPasta),
    ];
  }
}

function arquivoBase64(f) {
  return new Promise((ok, falha) => {
    const r = new FileReader();
    r.onerror = () => falha('Não deu para ler o arquivo.');
    r.onload = () => {
      const s = String(r.result || '');
      ok(s.slice(s.indexOf(',') + 1));
    };
    r.readAsDataURL(f);
  });
}

// =====================================================================
// Biblioteca · Apps isolados, Plugins, Skills e Templates (corppane.com + fallback embutido)
// =====================================================================
const ROTULOS_TIPO_BIB = {
  app: 'App isolado',
  plugin: 'Plugin de núcleo',
  skill: 'Skill',
  template: 'Template',
};

const ROTULOS_SELO_BIB = {
  oficial: 'Oficial',
  verificado: 'Verificado',
  comunidade: 'Comunidade',
};

function urlSeguraHttps(u) {
  const s = txt(u).trim();
  return /^https:\/\/[^\s"'<>]+$/i.test(s) ? s : '';
}

export function promptRevisaoBiblioteca(item) {
  const tipoCod = txt(item.tipo, 'app');
  const tipo = ROTULOS_TIPO_BIB[tipoCod] || 'App isolado';
  const perms = lista(item.permissoes).join(', ') || 'nenhuma declarada';
  const autorLogin = txt(item.autor && item.autor.login ? item.autor.login : item.autor_login);
  const selo = txt(item.selo);
  return [
    `Revisar e instalar da Biblioteca (${tipo}): ${txt(item.nome, item.id)}`,
    autorLogin ? `Autor: @${autorLogin}${selo ? ` · Selo: ${selo}` : ''}` : '',
    `Repositório: ${txt(item.repositorio)}`,
    `Destino sugerido: ${txt(item.pasta_sugerida || item.slug || item.id)}`,
    `Permissões declaradas: ${perms}`,
    '',
    'Antes de instalar ou executar qualquer coisa:',
    '1. Clone ou inspecione o código-fonte do repositório em leitura.',
    '2. Audite permissões, chamadas de rede externas, hooks no painel/MCP e acesso a segredos/cofre.',
    '3. Resuma os achados e riscos para eu aprovar antes de gravar ou ativar no CorpPane.',
  ].filter((l, i, arr) => l !== '' || (i > 0 && arr[i - 1] !== '')).join('\n');
}

export class PainelBiblioteca {
  constructor({ aoMudar, aoNovoPedido, aoIrHabilidades }) {
    carregarCssN4();
    this.aoNovoPedido = aoNovoPedido || (() => {});
    this.aoMudar = aoMudar || (() => {});
    this.aoIrHabilidades = aoIrHabilidades || null;
    this.filtroTipo = 'todos';
    this.busca = '';
    this.forcarAtualizar = false;
    this.rec = new Recurso(async (s) => {
      const qs = this.forcarAtualizar ? '?atualizar=true' : '';
      this.forcarAtualizar = false;
      return (await ler(`/api/v1/biblioteca${qs}`, s)).dados;
    }, { aoMudar });
  }

  zerar() { this.rec.zerar(); }

  render() {
    this.rec.carregar();
    const dadosAtual = obj(this.rec.dados);
    const urlCom = urlSeguraHttps(dadosAtual.url_comunidade);
    const urlIdeias = urlSeguraHttps(dadosAtual.url_ideias);
    return [
      cabSecao(
        'Biblioteca da Comunidade',
        'Apps isolados, Plugins, Skills e Templates auditados pela IA antes de instalar.',
        h('div.acoes',
          urlCom ? h('a.botao.pequeno', { href: urlCom, target: '_blank', rel: 'noopener noreferrer', 'data-acao': 'abrir-comunidade' }, 'Publicar / votar ↗') : null,
          urlIdeias ? h('a.botao.pequeno', { href: urlIdeias, target: '_blank', rel: 'noopener noreferrer', 'data-acao': 'abrir-ideias' }, 'Ideias ↗') : null,
          botao('Atualizar', { classe: 'pequeno', 'data-acao': 'atualizar-biblioteca' }, () => { this.forcarAtualizar = true; this.rec.carregar(true); }),
          botao('Revisar repositório customizado', { classe: 'pequeno', icone: 'novo', 'data-acao': 'biblioteca-custom' }, () => this.abrirCustom()),
        ),
      ),
      this.rec.render((d) => {
        const apps = lista(d.apps);
        const plugins = lista(d.plugins);
        const skills = lista(d.skills);
        const templates = lista(d.templates);
        const todos = lista(d.itens).length ? lista(d.itens) : [...apps, ...plugins, ...skills, ...templates];
        const fonte = txt(d.fonte, 'embutida');
        const urlComDados = urlSeguraHttps(d.url_comunidade);

        if (!todos.length) {
          return vazioN4('Biblioteca vazia', 'Nenhum app, plugin, skill ou template listado neste catálogo.',
            botao('Atualizar catálogo', { classe: 'pequeno', 'data-acao': 'atualizar-biblioteca-vazia' }, () => { this.forcarAtualizar = true; this.rec.carregar(true); }));
        }

        const barraFiltros = h('div.n4t-barra',
          segmentos('Filtrar biblioteca', [
            ['todos', `Todos (${todos.length})`],
            ['app', `Apps (${apps.length})`],
            ['plugin', `Plugins (${plugins.length})`],
            ['skill', `Skills (${skills.length})`],
            ['template', `Templates (${templates.length})`],
          ], this.filtroTipo, (v) => { this.filtroTipo = v; this.aoMudar(); }, 'filtro-biblioteca'),
          h('input.campo', {
            type: 'search',
            value: this.busca,
            placeholder: 'Buscar por nome, tag ou @autor…',
            'aria-label': 'Buscar na Biblioteca',
            oninput: (e) => { this.busca = e.target.value.trim().toLowerCase(); this.aoMudar(); },
          }),
          h('span.selo', { 'data-biblioteca-fonte': fonte }, fonte.startsWith('corppane.com') ? `Ao vivo · ${fonte}` : 'Catálogo embutido (offline)'),
        );

        const filtrar = (arr) => arr.filter((it) => {
          if (!this.busca) return true;
          const autor = txt(it.autor && it.autor.login ? it.autor.login : it.autor_login);
          const tags = lista(it.tags).join(' ');
          return [it.nome, it.resumo, it.descricao, autor, tags].map((v) => txt(v).toLowerCase()).some((v) => v.includes(this.busca));
        });

        const secoes = [
          ['app', 'Apps isolados', 'Executam em processo ou contêiner isolado, sem acesso direto ao núcleo ou tokens do servidor.', apps],
          ['plugin', 'Plugins do CorpPane', 'Integram diretamente ao CorpPane e exigem auditoria das permissões pela IA antes de aplicar.', plugins],
          ['skill', 'Skills da Comunidade', 'Roteiros e procedimentos reutilizáveis pelos agentes, auditados antes de gravar na área.', skills],
          ['template', 'Templates de Equipe', 'Configurações compartilhadas de cargos, fluxos e rotinas sem segredos embutidos.', templates],
        ].filter(([cod, , , arr]) => (this.filtroTipo === 'todos' ? arr.length > 0 : this.filtroTipo === cod));

        const blocos = [];
        if (this.filtroTipo === 'skill' && this.aoIrHabilidades) {
          blocos.push(h('button.n4t-ponteiro-sub', {
            type: 'button',
            'data-acao': 'ir-habilidades-instaladas',
            on: { click: () => this.aoIrHabilidades() },
          }, '← Ver habilidades instaladas'));
        }
        for (const [, titulo, sub, arr] of secoes) {
          const vis = filtrar(arr);
          if (this.busca && !vis.length) continue;
          blocos.push(
            h('h2.n4t-sub', `${titulo} (${vis.length})`),
            h('p.apoio', sub),
            vis.length ? h('div.n4t-grade', vis.map((it) => this.cartao(it, urlComDados))) : h('p.apoio', 'Nenhum item neste filtro.'),
          );
        }
        if (!blocos.length) {
          blocos.push(vazioN4('Nada com esse filtro', 'Troque a busca ou a categoria.',
            botao('Limpar filtro', { classe: 'pequeno', 'data-acao': 'limpar-filtro-bib' }, () => { this.filtroTipo = 'todos'; this.busca = ''; this.aoMudar(); })));
        }
        return [barraFiltros, ...blocos];
      }),
    ];
  }

  cartao(it, urlCom) {
    const id = txt(it.id || it.slug);
    const slug = txt(it.slug || it.id);
    const nome = txt(it.nome, id);
    const tipoCod = txt(it.tipo, 'app');
    const rotTipo = ROTULOS_TIPO_BIB[tipoCod] || 'App isolado';
    const seloCod = txt(it.selo);
    const autorLogin = txt(it.autor && it.autor.login ? it.autor.login : it.autor_login);
    const votos = typeof it.votos_total === 'number' ? it.votos_total : null;
    const perms = lista(it.permissoes).map((p) => txt(p)).filter(Boolean);
    const tags = lista(it.tags).map((tg) => txt(tg)).filter(Boolean);
    const linkItem = urlCom && slug ? `${urlCom.replace(/\/+$/, '')}#${enc(slug)}` : urlCom;
    return h('article.cartao.orq-card.n4t-bib-item', { 'data-biblioteca-id': id, 'data-biblioteca-tipo': tipoCod },
      h('div.orq-card-cab',
        h('span.n4t-app-ic', { 'aria-hidden': 'true' }, nome.trim().slice(0, 1).toUpperCase() || 'B'),
        h('strong', seguro(nome)),
        h('span.selo', rotTipo),
        seloCod && ROTULOS_SELO_BIB[seloCod] ? h('span.selo', { class: seloCod === 'verificado' || seloCod === 'oficial' ? 'ok' : '' }, ROTULOS_SELO_BIB[seloCod]) : null,
        votos !== null ? h('span.selo.mono', { title: 'Votos na comunidade' }, `▲ ${votos}`) : null,
        it.instalado ? h('span.selo.ok', 'Instalado') : null,
      ),
      it.resumo || it.descricao ? h('p.orq-card-texto', seguro(it.resumo || it.descricao)) : null,
      h('dl.n4t-meta',
        autorLogin ? h('div', h('dt', 'Autor'), h('dd.mono', seguro(`@${autorLogin}`))) : null,
        it.repositorio ? h('div', h('dt', 'Repositório'), h('dd.mono.n4t-quebra', seguro(it.repositorio))) : null,
        it.versao ? h('div', h('dt', 'Versão'), h('dd.mono', seguro(it.versao))) : null,
        perms.length ? h('div', h('dt', 'Permissões'), h('dd', perms.join(', '))) : null,
        tags.length ? h('div', h('dt', 'Tags'), h('dd', tags.map((t) => `#${t}`).join(' '))) : null,
      ),
      h('div.acoes',
        botao(it.instalado ? 'Reinstalar com revisão de IA' : 'Instalar com revisão de IA',
          { classe: 'primario pequeno', 'data-acao': 'instalar-biblioteca' },
          () => this.aoNovoPedido(promptRevisaoBiblioteca(it))),
        linkItem ? h('a.botao.pequeno', { href: linkItem, target: '_blank', rel: 'noopener noreferrer', 'data-acao': 'votar-comunidade' }, 'Votar / comentar ↗') : null,
      ),
    );
  }

  abrirCustom() {
    const repoInp = h('input.campo.mono', {
      type: 'url',
      placeholder: 'github.com/org/meu-plugin-corppane',
      'aria-label': 'URL do repositório',
    });
    let tipo = 'app';
    dialogoForm({
      titulo: 'Revisar e instalar repositório por IA',
      rotuloOk: 'Abrir revisão no chat',
      corpo: [
        h('p.apoio', 'A IA vai auditar o repositório em leitura e pedir sua confirmação antes de instalar.'),
        h('label.rotulo', 'Tipo', segmentos('Tipo na Biblioteca', [
          ['app', 'App isolado'],
          ['plugin', 'Plugin'],
          ['skill', 'Skill'],
          ['template', 'Template'],
        ], tipo, (v) => { tipo = v; }, 'tipo-bib-custom')),
        h('label.rotulo', 'URL do repositório Git', repoInp),
      ],
      enviar: async () => {
        const repositorio = repoInp.value.trim();
        if (!/^https?:\/\//i.test(repositorio)) throw 'Informe uma URL https:// ou http:// válida.';
        const nome = repositorio.split('/').filter(Boolean).pop() || 'item';
        this.aoNovoPedido(promptRevisaoBiblioteca({ id: nome, nome, tipo, repositorio, permissoes: ['revisar no repositório'] }));
      },
    });
  }
}

