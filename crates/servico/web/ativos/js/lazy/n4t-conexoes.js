// Área Conexões (W-65..W-67): Conectores, Integrações, Navegadores ao vivo e Chaves.
// Invariantes: a tela nunca pede senha, código 2FA nem cookie pelo chat (W-66); segredo só
// por cartão seguro direto ao cofre e nunca volta em GET (W-67); responder pedido de conector
// só por pessoa, com o `resumo` exato e sem `quem` (S-24); ao vivo por POST + SSE sem token em URL.

import { h, botao, limpar } from '../dom.js';
import { estado, souAdmin } from '../estado.js';
import { cabecalhosAuth } from '../api.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import {
  carregarCssN4, seguro, preSeguro, quando, lista, obj, enc, ler, mudar, textoErro, vazioN4, Recurso, interruptor, segmentos,
  tabela, seletor, dialogoForm, campoSegredo, confirmarDestrutivo, copiarTexto, cabSecao, seloEstado, pilhaAgentes, iniciais,
  botaoForaDeOnda, botaoDoisCliques, MOTIVO_EM_BREVE,
} from './n4t-comum.js';
import { obterDesafio } from './n4t-desafio.js';
import { PainelMcpExterno } from './mcp-externo.js';
import {
  criarAgenteMuse, renderBannerSugestaoMuse, sessaoDetectaMuse, sugestaoMuseDispensada, temAgenteMuse,
} from './muse-sugestao.js';

const souPessoa = () => !!estado.eu && estado.eu.tipo_ator === 'pessoa';
/** c5_cofres.rs MOTIVO_COFRE_EXTERNO: a troca é no provedor (501). */
const MOTIVO_COFRE_EXTERNO = 'Chave de cofre externo: troque o valor no próprio cofre.';
const MODOS_CHAVE = Object.freeze({
  intermediado: { tipo: 'api', uso: 'intermediado', rotulo: 'Intermediado — só no servidor (padrão seguro)' },
  processo: { tipo: 'env', uso: 'processo', rotulo: 'Processo / CLI (orq-chave e login do GitHub)' },
  senha: { tipo: 'senha', uso: 'intermediado', rotulo: 'Senha de site (só navegador)' },
});
const CAMPOS_LOGIN_PADRAO = Object.freeze([
  { chave: 'usuario', rotulo: 'E-mail, CPF ou usuário', tipo: 'texto', obrigatorio: false, secreto: false, dica: 'Fica cifrado só no Cofre (nunca vai pro chat)' },
  { chave: 'senha', rotulo: 'Senha', tipo: 'senha', obrigatorio: true, secreto: true, dica: '' },
  { chave: 'totp', rotulo: '2FA / TOTP (opcional)', tipo: 'totp', obrigatorio: false, secreto: true, dica: 'Referência pass://…/totp ou segredo 2FA' },
]);
const MAX_OPCOES_PROTON = 100;
const RE_MODO_SENHA_PEDIDO = /\b(?:tipo\s*:\s*senha|tipo\s+senha|senha\s+de\s+site|preencher_cofre|login\.[a-z0-9.-]+)\b/i;
const RE_MODO_PROCESSO_PEDIDO = /\b(?:modo(?:\s+de\s+uso)?\s*:?\s*[«"']?processo|processo\s*\/\s*cli|orq-chave)\b/i;
const RE_URL_ALVO_PEDIDO = /(?:destino(?:\s+a\s+liberar)?|alvos?(?:\s+permitidos?)?)\s*:?\s*(https:\/\/[^\s),;'"<>`\]}]+)/gi;

function resolverCamposFormChave(p, modoUso) {
  const declarados = lista(p && p.campos).filter((c) => c && txt(c.chave).trim());
  if (declarados.length) {
    return declarados.map((c) => ({
      chave: txt(c.chave).trim().toLowerCase(),
      rotulo: txt(c.rotulo).trim() || txt(c.chave).trim(),
      tipo: txt(c.tipo, 'senha').trim().toLowerCase(),
      obrigatorio: c.obrigatorio !== false,
      secreto: c.secreto !== false,
      dica: txt(c.dica).trim(),
    }));
  }
  return modoUso === 'senha' ? CAMPOS_LOGIN_PADRAO : [];
}

function mapearItemProtonNosCampos(item, camposDefs, campoSel = 'password') {
  if (!item) return {};
  const cofreRef = txt(item.cofre) || txt(item.share_id);
  const itemRef = txt(item.titulo) || txt(item.item_id);
  const disponiveis = lista(item.campos).length ? lista(item.campos).map((x) => txt(x)) : ['password'];
  const achar = (cands) => {
    for (const c of cands) {
      const f = disponiveis.find((d) => d.toLowerCase() === c.toLowerCase());
      if (f) return f;
    }
    return '';
  };
  const mapa = {};
  for (const def of camposDefs) {
    const k = def.chave;
    let alvo = '';
    if (k === 'usuario' || k === 'email' || k === 'login' || k === 'username') alvo = achar(['username', 'email', k]);
    else if (k === 'senha' || k === 'password') alvo = achar(['password', k]);
    else if (k === 'totp' || k === 'otp' || k === '2fa') alvo = achar(['totp', 'otp', k]);
    else alvo = achar([k]);
    if (alvo) mapa[k] = `pass://${cofreRef}/${itemRef}/${alvo}`;
  }
  if (!Object.keys(mapa).length && camposDefs.length) {
    const dest = camposDefs.find((d) => d.chave === 'senha' || d.secreto) || camposDefs[0];
    mapa[dest.chave] = `pass://${cofreRef}/${itemRef}/${campoSel || disponiveis[0]}`;
  }
  return mapa;
}

function valorPrincipalMapa(camposObj) {
  for (const pref of ['senha', 'password', 'secret', 'token', 'api_key', 'chave']) {
    if (camposObj[pref] && camposObj[pref].trim()) return camposObj[pref];
  }
  return Object.values(camposObj).find((v) => String(v).trim()) || '';
}

function criarBlocoCamposDeclarados(ehProtonAtualFn) {
  const caixa = h('div.form-grade', { 'data-campos-declarados': '1', hidden: true });
  const mapa = new Map();
  let defsAtuais = [];

  const renderizar = (defs, valorFallback = '') => {
    const prev = {};
    for (const [k, s] of mapa.entries()) prev[k] = s.input.value;
    if (!Object.keys(prev).length && valorFallback) prev.senha = valorFallback;
    defsAtuais = lista(defs);
    mapa.clear();
    if (!defsAtuais.length) {
      caixa.hidden = true;
      limpar(caixa);
      return prev.senha || '';
    }
    caixa.hidden = false;
    const nos = defsAtuais.map((def) => {
      const mascarar = def.tipo === 'senha' || def.tipo === 'totp' || def.secreto !== false;
      const val = prev[def.chave] || '';
      if (mascarar && def.tipo !== 'multilinha') {
        const s = campoSegredo(`${def.rotulo}${def.obrigatorio ? '' : ' (opcional)'}`);
        s.input.value = val;
        s.input.setAttribute('data-campo-declarado', def.chave);
        if (def.dica) s.input.placeholder = def.dica;
        else if (ehProtonAtualFn()) s.input.placeholder = `${def.rotulo} (ou pass://…)`;
        mapa.set(def.chave, { def, input: s.input, lerEZerar: s.lerEZerar });
        return s.el;
      }
      const inp = def.tipo === 'multilinha'
        ? h('textarea.campo.mono', {
          rows: '3',
          maxlength: '16384',
          placeholder: def.dica || `Informe ${def.rotulo.toLowerCase()}`,
          'aria-label': def.rotulo,
          'data-campo-declarado': def.chave,
          autocomplete: 'off',
          spellcheck: 'false',
        })
        : h('input.campo.mono', {
          type: def.tipo === 'email' ? 'email' : 'text',
          value: val,
          maxlength: '16384',
          placeholder: def.dica || (ehProtonAtualFn() ? `${def.rotulo} (ou pass://…)` : `Informe ${def.rotulo.toLowerCase()}`),
          'aria-label': def.rotulo,
          'data-campo-declarado': def.chave,
          autocomplete: 'off',
          spellcheck: 'false',
        });
      if (def.tipo === 'multilinha') inp.value = val;
      mapa.set(def.chave, {
        def,
        input: inp,
        lerEZerar: () => {
          const v = inp.value;
          inp.value = '';
          return v;
        },
      });
      return h('label.rotulo', `${def.rotulo}${def.obrigatorio ? '' : ' (opcional)'}`, inp);
    });
    limpar(caixa, ...nos);
    return '';
  };

  const coletarValidar = () => {
    const out = {};
    for (const def of defsAtuais) {
      const slot = mapa.get(def.chave);
      const val = slot ? String(slot.input.value || '') : '';
      if (def.obrigatorio && !val.trim()) {
        return { erro: `Preencha o campo obrigatório "${def.rotulo}".` };
      }
      if (val.trim()) out[def.chave] = val;
    }
    const principal = valorPrincipalMapa(out);
    if (!principal.trim()) return { erro: 'Informe ao menos um campo da credencial.' };
    return { campos: out, valor: principal };
  };

  const zerar = () => {
    for (const slot of mapa.values()) slot.input.value = '';
  };

  const aplicarProton = (item, campoSel) => {
    const mapeados = mapearItemProtonNosCampos(item, defsAtuais, campoSel);
    const preenchidos = [];
    for (const [k, refVal] of Object.entries(mapeados)) {
      const slot = mapa.get(k);
      if (!slot) continue;
      slot.input.value = refVal;
      if ((slot.input.type || slot.input.getAttribute('type')) === 'password') {
        slot.input.type = 'text';
        slot.input.setAttribute('type', 'text');
      }
      preenchidos.push(k);
    }
    return preenchidos;
  };

  return {
    caixa,
    ativo: () => defsAtuais.length > 0,
    defs: () => defsAtuais,
    renderizar,
    coletarValidar,
    zerar,
    aplicarProton,
  };
}

function filtrarItensProtonLista(itens = [], consulta = '') {
  const todos = lista(itens);
  const partes = txt(consulta).trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!partes.length) return todos;
  return todos.filter((it) => {
    const alvo = [
      txt(it && it.cofre),
      txt(it && it.titulo),
      ...lista(it && it.urls).map((u) => txt(u)),
    ].join(' ').toLowerCase();
    return partes.every((p) => alvo.includes(p));
  });
}

function detectarModoPedidoChave(p) {
  if (p && txt(p.uso) === 'processo') return 'processo';
  if (p && txt(p.tipo) === 'senha') return 'senha';
  const nome = txt(p && p.nome).trim().toUpperCase();
  const texto = `${txt(p && p.servico)}\n${txt(p && p.onde)}\n${txt(p && p.pra)}`;
  if (/(?:^|_)SENHA(?:_|$)/.test(nome) || RE_MODO_SENHA_PEDIDO.test(texto)) return 'senha';
  if (RE_MODO_PROCESSO_PEDIDO.test(texto)) return 'processo';
  return 'intermediado';
}

function extrairAlvosPedidoChave(p) {
  const declarados = lista(p && p.alvos).map((a) => txt(a)).filter(Boolean);
  if (declarados.length) return normalizarAlvosChave(declarados);
  const texto = `${txt(p && p.onde)}\n${txt(p && p.pra)}`;
  const achados = [];
  for (const m of texto.matchAll(RE_URL_ALVO_PEDIDO)) {
    const limpo = txt(m[1]).replace(/[.,;:!?]+$/, '');
    try {
      const u = new URL(limpo);
      if (u.protocol === 'https:' && !achados.includes(u.origin.toLowerCase())) {
        achados.push(u.origin.toLowerCase());
      }
    } catch { /* ignora */ }
  }
  return achados;
}

function sugerirTermosFiltroPedido(p, alvos = []) {
  const termos = [];
  const add = (v) => {
    const t = txt(v).trim().toLowerCase();
    if (t.length >= 3 && !termos.includes(t)) termos.push(t);
  };
  for (const a of lista(alvos)) {
    try {
      const u = new URL(a);
      if (u.hostname) {
        add(u.hostname);
        const partes = u.hostname.split('.').filter((x) => !['www', 'login', 'accounts', 'account', 'app', 'api', 'com', 'net', 'org', 'br', 'io', 'dev'].includes(x));
        if (partes[0]) add(partes[0]);
      }
    } catch { /* ignora */ }
  }
  const stop = new Set(['senha', 'key', 'token', 'secret', 'api', 'pass', 'auth', 'cred', 'chave', 'consultoria', 'teste', 'test', 'prod', 'producao', 'leitura']);
  for (const tok of `${txt(p && p.servico)} ${txt(p && p.nome)}`.toLowerCase().split(/[^a-z0-9.]+/)) {
    if (tok.length >= 3 && !stop.has(tok)) add(tok);
  }
  return termos;
}

const CACHE_PROTON_N4T_TTL_MS = 300_000;
const cacheItensProtonN4t = new Map();

function criarSeletorProtonPass({ obterCofreId, termosIniciais = [], acaoBotao = 'buscar-itens-proton', aoAplicar }) {
  const caixaProtonLista = h('div.apoio', { hidden: true, 'data-lista-proton': '1' });
  const carregarLista = async (forcar = false) => {
    const cid = obterCofreId();
    if (!cid) return;
    caixaProtonLista.hidden = false;
    const agoraMs = Date.now();
    const emCache = !forcar && cacheItensProtonN4t.get(cid);
    if (!emCache || agoraMs - emCache.em >= CACHE_PROTON_N4T_TTL_MS) {
      limpar(caixaProtonLista, 'Carregando metadados do Proton Pass…');
    }
    try {
      let todos;
      if (emCache && agoraMs - emCache.em < CACHE_PROTON_N4T_TTL_MS) {
        todos = emCache.itens;
      } else {
        const qs = forcar ? '?atualizar=1' : '';
        const { dados } = await ler(`/api/v1/conexoes/cofres/${enc(cid)}/itens${qs}`);
        todos = lista(dados && dados.itens);
        cacheItensProtonN4t.set(cid, { em: Date.now(), itens: todos });
      }
      if (!todos.length) {
        const btRec = botao('Atualizar', { classe: 'pequeno fantasma', 'data-acao': 'atualizar-itens-proton' }, () => carregarLista(true));
        limpar(caixaProtonLista, h('div.acoes', h('span', 'Nenhum item encontrado nos cofres visíveis deste token.'), btRec));
        return;
      }
      let filtroInicial = '';
      for (const t of lista(termosIniciais)) {
        if (filtrarItensProtonLista(todos, t).length > 0) {
          filtroInicial = t;
          break;
        }
      }
      let filtrados = filtrarItensProtonLista(todos, filtroInicial);
      let idxItem = 0;
      let campoSel = 'password';

      const selCampo = seletor('Campo', [['password', 'password']], 'password', {
        'data-campo': 'proton-item-campo',
        on: { change: (e) => { campoSel = e.target.value; } },
      });
      const selItem = seletor('Item no Proton Pass', [], '', {
        'data-campo': 'proton-item',
        on: {
          change: (e) => {
            idxItem = Number(e.target.value) || 0;
            atualizarCampos();
          },
        },
      });
      const contagemEl = h('span.apoio', { 'data-proton-contagem': '1' });

      const atualizarCampos = () => {
        const it = filtrados[idxItem] || null;
        const campos = it && lista(it.campos).length ? lista(it.campos) : ['password'];
        campoSel = campos.includes('password') ? 'password' : campos[0];
        limpar(selCampo, ...campos.map((c) => h('option', { value: c, selected: c === campoSel }, c)));
        selCampo.value = campoSel;
      };

      const btUsar = botao('Usar referência', { classe: 'pequeno', 'data-acao': 'aplicar-item-proton' }, () => {
        const it = filtrados[idxItem];
        if (!it) return;
        const cofreRef = txt(it.cofre) || txt(it.share_id);
        const itemRef = txt(it.titulo) || txt(it.item_id);
        aoAplicar({
          item: it,
          campo: campoSel,
          referencia: `pass://${cofreRef}/${itemRef}/${campoSel}`,
        });
      });

      const redesenhar = (q) => {
        filtrados = filtrarItensProtonLista(todos, q);
        idxItem = 0;
        const visiveis = filtrados.slice(0, MAX_OPCOES_PROTON);
        if (!visiveis.length) {
          limpar(selItem, h('option', { value: '' }, 'Nenhum item encontrado para esse filtro'));
          selItem.value = '';
          btUsar.disabled = true;
          contagemEl.textContent = `0 de ${todos.length} itens`;
        } else {
          limpar(selItem, ...visiveis.map((it, i) => (
            h('option', { value: String(i), selected: i === 0 }, `${txt(it.cofre)} / ${txt(it.titulo)} (${txt(it.tipo, 'item')})`)
          )));
          selItem.value = '0';
          btUsar.disabled = false;
          contagemEl.textContent = filtrados.length > MAX_OPCOES_PROTON
            ? `Mostrando ${MAX_OPCOES_PROTON} de ${filtrados.length} (${todos.length} no cofre) — refine o filtro`
            : `${filtrados.length} de ${todos.length} itens`;
        }
        atualizarCampos();
      };

      const inpFiltro = h('input.campo', {
        type: 'search',
        value: filtroInicial,
        placeholder: 'Filtrar por título, site ou cofre…',
        'aria-label': 'Filtrar itens no Proton Pass',
        'data-campo': 'proton-filtro',
        autocomplete: 'off',
        on: { input: (e) => redesenhar(e.target.value) },
      });

      const btRecarregar = botao('Atualizar', { classe: 'pequeno fantasma', 'data-acao': 'atualizar-itens-proton' }, () => carregarLista(true));

      redesenhar(filtroInicial);
      limpar(caixaProtonLista, h('div.form-grade', inpFiltro, h('div.acoes', contagemEl, btRecarregar), h('div.acoes', selItem, selCampo, btUsar)));
    } catch (e) {
      limpar(caixaProtonLista, textoErro(e));
    }
  };
  const btBuscarProton = botao('Buscar itens no Proton Pass', { classe: 'pequeno fantasma', 'data-acao': acaoBotao }, () => carregarLista(false));
  return { btBuscarProton, caixaProtonLista };
}
const AVISO_MODO_PROCESSO = "Com modo 'processo', o segredo vai ao comando/CLI no nó (ex.: gh auth login ou orq-chave) e um agente com shell consegue ler o valor.";
const modoAtualChave = (c) => (txt(c && c.uso) === 'processo' ? 'processo' : (txt(c && c.tipo) === 'senha' ? 'senha' : 'intermediado'));
const rotuloUsoChave = (c) => (txt(c && c.uso) === 'processo' ? 'Processo' : (txt(c && c.tipo) === 'senha' ? 'Senha' : (txt(c && c.tipo) === 'oauth' ? 'OAuth' : 'Intermediado')));
const normalizarAlvosChave = (alvos) => {
  const vistos = new Set();
  for (const a of lista(alvos)) {
    const t = txt(a);
    if (t) vistos.add(t);
  }
  return [...vistos].sort();
};
const parsearAlvosTexto = (bruto) => {
  const partes = String(bruto || '')
    .split(/[\n,;]+/)
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => {
      if (s.startsWith('conector:')) return s.toLowerCase();
      try {
        const u = new URL(s.startsWith('http://') || s.startsWith('https://') ? s : `https://${s}`);
        if (u.protocol === 'https:') return u.origin.toLowerCase();
      } catch { /* devolve texto aparado para o servidor validar */ }
      return s;
    });
  return normalizarAlvosChave(partes);
};
const sugerirNomeChave = (titulo) => {
  const limpo = String(titulo || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 64);
  return limpo.length >= 2 ? limpo : '';
};
const souAdminPessoa = () => souAdmin() && souPessoa();
const CAMINHO_PEDIDOS_CONECTOR = '/api/v1/conexoes/conectores/pedidos';
/** Ações que o servidor ainda não oferece (c7_conectores.rs ROTAS: sem criar/testar conector nem
 *  criar/editar/reconectar/remover integração). Ficam desligadas, sem fetch. */
export const MOTIVO_SEM_ROTA = 'Este servidor ainda não faz isso.';
/** c7_conexoes.rs `ponte_nao_ligada` (:723): fluxo de quadros, entrada, captura e importar cookies dão 501. */
export const MOTIVO_PONTE = 'Depende da ponte do navegador, que não está ligada neste servidor.';
/** c7_extensao.rs `abrir_sessao_nuvem` (POST …/nuvem/sessoes) confere e para em 501 (`erro_nao_ligado`). */
const MOTIVO_NUVEM_ABRIR = 'Abrir navegador na nuvem depende da ponte do navegador, que não está ligada neste servidor.';
/** `modo` da sessão da extensão (`CorpoAlterarSessao`, `ServicoChrome::mudar_modo_sessao`). */
const MODOS_EXTENSAO = [
  ['acesso_total', 'Acesso total'],
  ['todas', 'Todas as abas'],
  ['grupo', 'Só o grupo'],
  ['aprovar', 'Pedir aprovação'],
];
const BASE_EXTENSAO = '/api/v1/conexoes/navegadores/extensao';
const BASE_NUVEM = '/api/v1/conexoes/navegadores/nuvem';
/** GET de apoio: erro (403, 5xx) vira `{ erro }` e não derruba a tela; abortar continua abortando. */
async function lerApoio(caminho, sinal) {
  try { return { dados: (await ler(caminho, sinal)).dados }; } catch (e) {
    if (e && e.name === 'AbortError') throw e;
    return { erro: e };
  }
}
/** c7/repositorio.rs: perfil `persistente_site` exige `site_id`, e a tela ainda não tem o cadastro de site. */
const MOTIVO_SITE = 'Criar navegador por site pede o cadastro do site, que esta tela ainda não tem.';

/** Cabeçalho de pedido: avatar de iniciais + @agente + conversa de origem. */
function quemPediu(p) {
  return h('div.n4t-quem',
    iniciais(p.agente),
    h('span', h('strong', seguro(`@${txt(p.agente).replace(/^@/, '')}`)),
      p.conversa_titulo || p.conversa ? h('span.apoio', ' · na conversa ', seguro(p.conversa_titulo || p.conversa)) : null),
  );
}

// =====================================================================
// Contador das abas: Chaves (GET /conexoes/chaves/pedidos) e Conectores (GET /conexoes/conectores/pedidos,
// c7_conectores.rs `listar_pedidos`, só pessoa). Pedidos de Navegadores não existem no esquema nem no
// Rust (ROTAS-FALTANDO-N4T.md §3): a tela não os chama e essa aba fica sem número.
// =====================================================================
export async function lerContadores(sinal) {
  const [chaves, conectores] = await Promise.all([
    ler('/api/v1/conexoes/chaves/pedidos', sinal).then((r) => lista(r.dados.pedidos).length).catch(() => 0),
    souPessoa() ? ler(CAMINHO_PEDIDOS_CONECTOR, sinal).then((r) => lista(r.dados.pedidos).length).catch(() => 0) : 0,
  ]);
  return { chaves, conectores };
}

// =====================================================================
// W-65.1 · Conectores
// =====================================================================
const NIVEIS = [['nao', 'Não usa'], ['leitura', 'Só lê'], ['pede_aprovacao', 'Escreve com aprovação'], ['leitura_escrita', 'Lê e escreve']];

export class PainelConectores {
  constructor({ aoMudar, aoIrChaves }) {
    carregarCssN4();
    this.aoMudar = aoMudar;
    this.aoIrChaves = aoIrChaves || (() => {});
    this.rec = new Recurso(async (s) => {
      // Pedidos só para pessoa (serviço → 403 no Rust). Falha na lista de pedidos não derruba a tela:
      // a seção mostra o erro dela (`pedidosErro`) e o resto segue.
      const [c, u, p] = await Promise.all([
        ler('/api/v1/conexoes/conectores', s),
        ler('/api/v1/conexoes/conectores/usos', s).catch(() => ({ dados: { usos: [] } })),
        souPessoa() ? ler(CAMINHO_PEDIDOS_CONECTOR, s).then((r) => ({ pedidos: lista(r.dados.pedidos) }), (e) => ({ pedidos: [], erro: e })) : { pedidos: [] },
      ]);
      return { ...c.dados, usos: lista(u.dados.usos), pedidos: p.pedidos, pedidosErro: p.erro || null };
    }, { aoMudar });
    this.respondendo = new Set();
  }

  zerar() { this.rec.zerar(); }

  render() {
    this.rec.carregar();
    return this.rec.render((d) => {
      const conectores = lista(d.conectores);
      const admin = souAdminPessoa();
      const partes = [this.secaoPedidos(d)];
      partes.push(cabSecao('Conectores', 'Serviços que os agentes usam em teu nome, com o nível de cada funcionário.',
        admin ? botaoForaDeOnda('Adicionar conector', { classe: 'primario', icone: 'novo', acao: 'adicionar-conector', nome: 'conector_adicionar', motivo: MOTIVO_SEM_ROTA }) : null));
      if (!conectores.length) partes.push(vazioN4('Nenhum conector ligado', 'Ligue um serviço; a credencial vai direto para o cofre, nunca pelo chat.'));
      else {
        partes.push(tabela('Conectores e níveis', ['Conector', 'Estado', 'Escopo', 'Só lê', 'Escreve com aprovação', 'Lê e escreve', 'Ações'],
          conectores.map((c) => this.linhaConector(c, admin, lista(d.funcionarios)))));
      }
      const usos = lista(d.usos);
      partes.push(h('h2.n4t-sub', 'Últimos usos'));
      partes.push(tabela('Últimos usos de conectores', ['Horário', 'Agente', 'Conector', 'Ação', 'Resultado'],
        usos.slice(0, 50).map((u) => h('tr', h('td', quando(u.hora)), h('td', seguro(`@${txt(u.agente)}`)), h('td', seguro(u.conector)), h('td', seguro(u.acao)), h('td', seloEstado(u.resultado))))));
      return partes;
    });
  }

  /**
   * Pedidos de conector (c7_conectores.rs, A1): `GET /conexoes/conectores/pedidos` lista os pendentes da
   * pessoa; `POST …/pedidos/{id}/responder` leva `{ decisao: "permitir"|"negar", resumo, pedido_id, motivo? }`
   * com o `resumo` EXATO do GET (S-24: outro → 409 `conector.resumo_divergente`) e sem `quem`. Sem prova de
   * Nível 3 (o caderno não pede). `pode_responder` falso (área só leitura ou aparelho leitura): sem botões.
   */
  secaoPedidos(d) {
    if (!souPessoa()) return null;
    const pedidos = lista(d.pedidos);
    const cab = h('h2', pedidos.length ? `Pedidos de conector (${pedidos.length})` : 'Pedidos de conector');
    const apoio = h('p.apoio', 'Quando um agente pedir para mudar algo por um conector, o pedido aparece aqui com o resumo exato. Só uma pessoa responde.');
    let corpo;
    if (d.pedidosErro) corpo = h('p.alerta', { role: 'alert', 'data-estado': 'erro' }, 'Não deu para carregar os pedidos: ', textoErro(d.pedidosErro));
    else if (!pedidos.length) corpo = h('p.apoio', { 'data-estado': 'vazio' }, 'Nenhum pedido esperando resposta.');
    else corpo = h('div.n4t-grade', pedidos.map((p) => this.cartaoPedidoConector(p)));
    return h('section.n4t-pedidos', { 'aria-label': 'Pedidos de conector', 'data-pedidos': 'conectores' }, cab, apoio, corpo);
  }

  cartaoPedidoConector(p) {
    const id = txt(p.pedido_id);
    const params = obj(p.parametros);
    const temParams = Object.keys(params).length > 0;
    return h('article.cartao.orq-card.n4t-pedido', { 'data-pedido-conector': id },
      quemPediu(p),
      h('p', 'Quer usar ', h('code', seguro(p.acao)), ' em ', h('strong', seguro(p.conector || p.conector_slug)), '.',
        p.leitura === true ? [' ', h('span.selo', 'só lê')] : null),
      h('div.orq-card-meta', h('span', 'Pedido em ', quando(p.criado_em))),
      h('p.apoio', 'Resumo: ', h('code.mono', seguro(p.resumo))),
      temParams ? h('details', h('summary', 'Parâmetros'), preSeguro(JSON.stringify(params, null, 2), `Parâmetros do pedido ${id}`)) : null,
      p.pode_responder === false
        ? h('p.apoio', 'Neste aparelho ou nesta área você só lê: quem escreve nela é que responde.')
        : h('div.acoes',
          botao('Permitir', { classe: 'primario pequeno', 'data-acao': 'permitir-conector' }, () => this.responder(p, 'permitir')),
          botao('Negar', { classe: 'perigo pequeno', 'data-acao': 'negar-conector' }, () => this.negar(p)),
        ),
    );
  }

  negar(p) {
    const motivo = h('textarea.campo', { rows: '3', maxlength: '500', 'aria-label': 'Motivo (opcional)' });
    dialogoForm({
      titulo: `Negar ${txt(p.acao)}?`,
      rotuloOk: 'Negar',
      perigo: true,
      corpo: [h('p.apoio', 'O agente recebe a negativa na conversa dele. O motivo é opcional e vai junto.'), h('label.rotulo', 'Motivo (opcional)', motivo)],
      enviar: async () => {
        const m = motivo.value.trim();
        // c7_conectores.rs ler_corpo: até 500 caracteres, sem controle além de quebra de linha.
        if ([...m].length > 500) throw 'O motivo passa de 500 caracteres.';
        if (/[\u0000-\u0009\u000b-\u001f\u007f-\u009f]/.test(m)) throw 'O motivo tem caracteres de controle.';
        return this.responder(p, 'negar', m || undefined, true);
      },
    });
  }

  /** `lancar`: dentro do diálogo, o erro sobe para ele mostrar; fora, vira aviso. */
  async responder(p, decisao, motivo, lancar = false) {
    const id = txt(p.pedido_id);
    if (!id || this.respondendo.has(id)) return false;
    this.respondendo.add(id);
    try {
      const corpo = { decisao, resumo: txt(p.resumo), pedido_id: id };
      if (motivo) corpo.motivo = motivo;
      await mudar('POST', `${CAMINHO_PEDIDOS_CONECTOR}/${enc(id)}/responder`, corpo);
      avisar(decisao === 'permitir' ? 'Permitido. O resultado vai para a conversa do agente.' : 'Negado. O agente foi avisado.');
      this.rec.carregar(true);
      return true;
    } catch (e) {
      // 404/409 (já decidido, vencido, resumo mudou): a lista é relida para mostrar o que vale agora.
      if (e && (e.status === 404 || e.status === 409)) this.rec.carregar(true);
      const t = e && e.status === 404 ? 'Este pedido não está mais esperando resposta.' : textoErro(e);
      if (lancar) throw t;
      avisar(t, true);
      return false;
    } finally {
      this.respondendo.delete(id);
    }
  }

  linhaConector(c, admin, funcionarios) {
    const perm = obj(c.permissoes);
    const quem = (nivel) => Object.entries(perm).filter(([, v]) => v === nivel).map(([k]) => k);
    return h('tr', { 'data-conector': txt(c.id) },
      h('td', h('strong', seguro(c.nome))),
      h('td', seloEstado(txt(c.estado, 'ligado'))),
      h('td', txt(c.escopo, 'equipe')),
      h('td', pilhaAgentes(quem('leitura'))),
      h('td', pilhaAgentes(quem('pede_aprovacao'))),
      h('td', pilhaAgentes(quem('leitura_escrita'))),
      h('td', h('div.acoes',
        admin ? botao('Quem usa', { classe: 'pequeno', 'data-acao': 'quem-usa-conector' }, () => this.quemUsa(c, funcionarios)) : null,
        botaoForaDeOnda('Testar ligação', { acao: 'testar-conector', nome: 'conector_testar', motivo: MOTIVO_SEM_ROTA }),
        admin && c.estado === 'reautenticar' ? botaoForaDeOnda('Reconectar', { acao: 'reconectar-conector', nome: 'conector_reconectar', motivo: MOTIVO_SEM_ROTA }) : null,
        botao('Ver chave no cofre', { classe: 'pequeno', icone: 'cadeado', 'data-acao': 'ver-chave-conector' }, () => this.aoIrChaves(txt(c.chave_nome))),
        admin ? botao('Desligar', { classe: 'perigo pequeno', 'data-acao': 'desligar-conector' }, async () => {
          const ok = await confirmarDestrutivo({ titulo: `Desligar ${txt(c.nome)}?`, texto: 'Os agentes perdem acesso na hora. A chave continua no cofre até você apagar.', rotuloOk: 'Desligar' });
          if (!ok) return;
          try { await mudar('DELETE', `/api/v1/conexoes/conectores/${enc(c.id)}`, {}); this.rec.carregar(true); } catch (e) { avisar(textoErro(e), true); }
        }) : null,
      )),
    );
  }

  quemUsa(c, funcionarios) {
    const perm = { ...obj(c.permissoes) };
    const nivelValido = (v) => (NIVEIS.some(([k]) => k === v) ? v : 'nao');
    let nivelSemFuncionario = nivelValido(txt(c.nivel_sem_funcionario).trim());
    const linhaSemFunc = h('div.n4t-linha', { 'data-sem-funcionario': '1' },
      h('div',
        h('span', 'Conversas gerais (sem especialista)'),
        h('p.apoio', 'Conversas sem especialista escolhido (ou herdando padrão) recebem conectores liberados aqui (ex.: Bot do Afiliado).'),
      ),
      seletor('Conversas gerais (sem especialista)', NIVEIS, nivelSemFuncionario, {
        'data-nivel-sem-funcionario': '1',
        on: { change: (e) => { nivelSemFuncionario = nivelValido(e.target.value); } },
      }),
    );
    const linhas = lista(funcionarios).map((f) => {
      const slug = txt(f.slug);
      return h('div.n4t-linha', { 'data-funcionario': slug },
        h('span', iniciais(slug), ' ', seguro(`@${slug}`)),
        seletor(`Nível de @${slug}`, NIVEIS, nivelValido(txt(perm[slug]).trim()), { 'data-nivel': slug, on: { change: (e) => { perm[slug] = e.target.value; } } }),
      );
    });
    dialogoForm({
      titulo: `Quem usa ${txt(c.nome)}`,
      corpo: [
        h('p.apoio', 'Escreve com aprovação: toda escrita cai em Conectores esperando o teu ok.'),
        linhaSemFunc,
        linhas.length ? h('div.lista', linhas) : h('p.apoio', 'Nenhum funcionário cadastrado.'),
      ],
      enviar: async () => {
        await mudar('PUT', `/api/v1/conexoes/conectores/${enc(c.id)}/permissoes`, {
          permissoes: perm,
          nivel_sem_funcionario: nivelSemFuncionario || 'nao',
          etag_base: c.etag || undefined,
        });
        avisar('Níveis atualizados.');
        this.rec.carregar(true);
      },
    });
  }
}

// =====================================================================
// W-65.2 · Integrações
// =====================================================================
export class PainelIntegracoes {
  constructor({ aoMudar, aoIrChaves }) {
    carregarCssN4();
    this.aoIrChaves = aoIrChaves || (() => {});
    this.rec = new Recurso((s) => ler('/api/v1/conexoes/integracoes', s).then((r) => r.dados), { aoMudar });
    this.mcpExterno = new PainelMcpExterno({ aoMudar });
  }

  zerar() {
    this.rec.zerar();
    this.mcpExterno.zerar();
  }

  render() {
    this.rec.carregar();
    return [
      this.rec.render((d) => {
        const todas = lista(d.integracoes);
        const equipe = todas.filter((i) => i.escopo === 'equipe');
        const pessoais = todas.filter((i) => i.escopo !== 'equipe');
        return [
          cabSecao('Integrações', 'Servidores de ferramentas por endereço HTTPS ou por comando local. Segredo entra só pelo cofre.',
            botaoForaDeOnda('Adicionar integração', { classe: 'primario', icone: 'novo', acao: 'adicionar-integracao', nome: 'integracao_adicionar', motivo: MOTIVO_SEM_ROTA })),
          h('section', { 'aria-label': 'Integrações da equipe' }, h('h2.n4t-sub', 'Da equipe'),
            equipe.length ? h('div.n4t-grade', equipe.map((i) => this.cartao(i))) : h('p.apoio', 'Nenhuma integração da equipe.')),
          h('section', { 'aria-label': 'Integrações pessoais' }, h('h2.n4t-sub', 'Pessoais'),
            pessoais.length ? h('div.n4t-grade', pessoais.map((i) => this.cartao(i))) : h('p.apoio', 'Nenhuma integração pessoal.')),
        ];
      }),
      this.mcpExterno.render(),
    ];
  }

  cartao(i) {
    // Ligar, escopo, ferramentas, editar, reconectar e remover dependem de PATCH/POST/DELETE que o
    // servidor ainda não tem: a tela mostra o estado e deixa as ações desligadas com motivo.
    const ferr = lista(i.ferramentas);
    return h('article.cartao.orq-card.n4t-int', { 'data-integracao': txt(i.id) },
      h('div.orq-card-cab',
        h('strong', seguro(i.nome)),
        h('span.selo', i.tipo === 'comando' ? 'comando local' : 'endereço'),
        seloEstado(i.ligada === false ? 'desligada' : txt(i.estado, 'ligado')),
        interruptor(`Ligar ${txt(i.nome)}`, i.ligada !== false, () => false, { id: 'ligada-int', desligado: true }),
      ),
      h('div.mono.apoio.n4t-quebra', seguro(i.alvo)),
      h('div.orq-card-meta', h('span', `${ferr.filter((f) => f.ligada !== false).length} de ${ferr.length} ferramentas`), pilhaAgentes(i.usada_por)),
      h('div.acoes',
        botao('Ferramentas', { classe: 'pequeno', 'data-acao': 'ferramentas-int' }, () => this.ferramentas(i)),
        botao('Ver chave no cofre', { classe: 'pequeno', icone: 'cadeado', 'data-acao': 'ver-chave-int' }, () => this.aoIrChaves(txt(i.chave_nome))),
        botaoForaDeOnda('Reconectar', { acao: 'reconectar-int', nome: 'integracao_reconectar', motivo: MOTIVO_SEM_ROTA }),
        botaoForaDeOnda('Editar', { icone: 'editar', acao: 'editar-int', nome: 'integracao_editar', motivo: MOTIVO_SEM_ROTA }),
        botaoForaDeOnda('Remover', { classe: 'perigo pequeno', acao: 'remover-int', nome: 'integracao_remover', motivo: MOTIVO_SEM_ROTA }),
      ),
      h('p.apoio', 'Ligar, desligar e mudar o escopo: ', MOTIVO_SEM_ROTA),
    );
  }

  /** Só leitura: ligar ou desligar ferramenta depende de rota que o servidor ainda não tem. */
  ferramentas(i) {
    dialogoForm({
      titulo: `Ferramentas de ${txt(i.nome)}`,
      rotuloOk: 'Fechar',
      corpo: [
        h('p.apoio', 'Só as ligadas entram no contexto dos agentes. Nome e descrição vêm do servidor da integração: são dado, não ordem.'),
        h('p.apoio', 'Ligar ou desligar ferramenta: ', MOTIVO_SEM_ROTA),
        h('ul.lista', lista(i.ferramentas).map((f) => h('li.n4t-linha', { 'data-ferramenta': txt(f.nome) },
          h('span', h('code', seguro(f.nome)), f.descricao ? h('span.apoio', ' — ', seguro(f.descricao)) : null),
          interruptor(`Ligar ${txt(f.nome)}`, f.ligada !== false, () => false, { desligado: true }),
        ))),
      ],
      enviar: async () => true,
    });
  }
}

// =====================================================================
// W-66 · Navegadores ao vivo
// =====================================================================
const ROTULO_CHAVE_NUVEM = { ok: 'ok', invalida: 'inválida' }; // nuvem.rs: nuvem_chaves.estado
const MOTIVO_AJUDA = { login: 'tela de login', captcha: 'CAPTCHA', '2fa': 'código de dois fatores', sms: 'código por SMS', passkey: 'Passkey' };

export class PainelNavegadores {
  constructor({ aoMudar }) {
    carregarCssN4();
    this.rec = new Recurso(async (s) => {
      // Sem GET /conexoes/navegadores/pedidos (fora do contrato): os pedidos de ajuda vêm em `ajudas`
      // do próprio GET /conexoes/navegadores (c7_conexoes.rs `listar`/`ver_ajuda`: id, perfil_id,
      // motivo, host_alvo, estado, conversa_id, criado_em, expira_em). Só as que ainda esperam.
      // Extensão e nuvem têm GET próprio (c7_extensao.rs `listar_sessoes`, `listar_sessoes_nuvem` e,
      // só para administrador, `listar_chaves_nuvem`).
      const [n, ext, nuvem, chaves] = await Promise.all([
        ler('/api/v1/conexoes/navegadores', s),
        lerApoio(`${BASE_EXTENSAO}/sessoes`, s),
        lerApoio(`${BASE_NUVEM}/sessoes`, s),
        souAdminPessoa() ? lerApoio(`${BASE_NUVEM}/chaves`, s) : null,
      ]);
      const sessoesExt = ext.erro ? [] : lista(obj(ext.dados).sessoes);
      let sugerirMuse = false;
      if (
        souAdminPessoa()
        && !sugestaoMuseDispensada()
        && sessoesExt.some((ss) => ss.estado !== 'revogado' && sessaoDetectaMuse(ss))
      ) {
        const ag = await lerApoio('/api/v1/equipe/agentes', s);
        if (!ag.erro) {
          sugerirMuse = !temAgenteMuse(lista(obj(ag.dados).agentes));
        }
      }
      return {
        ...n.dados,
        pedidos: lista(n.dados.ajudas).filter((a) => !a.estado || ['aberta', 'assumida'].includes(a.estado)),
        extensao: ext.erro ? { erro: ext.erro } : { sessoes: sessoesExt },
        nuvem: nuvem.erro ? { erro: nuvem.erro } : { sessoes: lista(obj(nuvem.dados).sessoes) },
        chavesNuvem: chaves && !chaves.erro ? lista(obj(chaves.dados).chaves) : null,
        sugerirMuse,
      };
    }, { aoMudar });
  }

  zerar() { this.rec.zerar(); }

  render() {
    this.rec.carregar();
    return this.rec.render((d) => {
      const pedidos = lista(d.pedidos);
      // c7_conexoes.rs `listar` (:886-887): `perfis` (`ver_perfil` :729) e `sessoes` CDP ativas (`ver_sessao` :749).
      const perfis = lista(d.perfis);
      const sessoes = lista(d.sessoes);
      const grupos = {
        funcionario: perfis.filter((x) => x.tipo === 'persistente_funcionario'),
        site: perfis.filter((x) => x.tipo === 'persistente_site'),
        pessoa: perfis.filter((x) => x.tipo === 'persistente_pessoa' || x.tipo === 'efemero'),
      };
      const ext = obj(d.extensao);
      const nuvem = obj(d.nuvem);
      return [
        h('p.nota.n4t-faixa-segura', { role: 'note' }, 'A tela nunca pede senha, código de dois fatores nem cookie pelo chat. Quando um agente trava num login, você assume a tela aqui.'),
        pedidos.length ? h('section.n4t-pedidos', { 'aria-label': 'Pedidos de ajuda no navegador' },
          h('h2', `Precisam de você (${pedidos.length})`), ...pedidos.map((p) => this.cartaoAjuda(p))) : null,
        h('section.n4t-secao', { 'aria-label': 'Navegadores dos funcionários' }, h('h2.n4t-sub', 'Dos funcionários'),
          grupos.funcionario.length ? h('div.n4t-grade', grupos.funcionario.map((n) => this.cartaoPerfil(n, sessoes))) : h('p.apoio', 'Nenhum navegador de funcionário.')),
        h('section.n4t-secao', { 'aria-label': 'Navegadores por site' },
          cabSecao('Por site', 'Uma sessão por domínio, emprestada a um agente por vez.',
            souPessoa() ? botaoForaDeOnda('Novo navegador por site', { icone: 'novo', acao: 'novo-por-site', nome: 'navegador_novo_site', motivo: MOTIVO_SITE }) : null),
          grupos.site.length ? h('div.n4t-grade', grupos.site.map((n) => this.cartaoPerfil(n, sessoes))) : h('p.apoio', 'Nenhum navegador por site.')),
        grupos.pessoa.length ? h('section.n4t-secao', { 'aria-label': 'Teus navegadores' }, h('h2.n4t-sub', 'Teus'),
          h('div.n4t-grade', grupos.pessoa.map((n) => this.cartaoPerfil(n, sessoes)))) : null,
        this.blocoNuvem(nuvem, d.chavesNuvem),
        h('section.n4t-secao', { 'aria-label': 'Navegador local pela extensão' }, this.blocoExtensao(ext, Boolean(d.sugerirMuse))),
      ];
    });
  }

  /**
   * Pedido de ajuda (`ver_ajuda`): o navegador é o `perfil_id`, o site é o `host_alvo`. Dispensar =
   * `POST /conexoes/navegadores/ajudas/{id}/resolver {acao:"recusar"}` (c7_conexoes.rs `resolver_ajuda`,
   * `CorpoResolver` deny_unknown_fields), com confirmação de dois cliques; repetir a mesma decisão dá 200.
   */
  cartaoAjuda(p) {
    const nav = { id: txt(p.perfil_id) };
    return h('article.cartao.orq-card.n4t-pedido', { 'data-pedido-navegador': txt(p.id) },
      h('div.orq-card-cab', h('strong', seguro(p.host_alvo, 'site')), seloEstado(txt(p.estado, 'aberta'))),
      h('p', 'Um agente travou em ', h('strong', MOTIVO_AJUDA[p.motivo] || seguro(p.motivo)), p.host_alvo ? [' em ', h('span.mono', seguro(p.host_alvo))] : null, '.'),
      h('div.orq-card-meta', h('span', 'Pedido em ', quando(p.criado_em)), p.expira_em ? h('span', 'vence ', quando(p.expira_em)) : null),
      souPessoa() ? h('div.acoes',
        nav.id ? botaoForaDeOnda('Assumir a tela', { classe: 'primario pequeno', acao: 'assumir-tela', nome: 'navegador_assumir_ajuda', motivo: MOTIVO_PONTE }) : null,
        nav.id ? botaoForaDeOnda('Ver sem assumir', { acao: 'ver-tela', nome: 'navegador_ver_ajuda', motivo: MOTIVO_PONTE }) : null,
        botaoDoisCliques('Dispensar', 'Clique de novo para dispensar', () => this.dispensar(p), { classe: 'fantasma pequeno', 'data-acao': 'dispensar-ajuda' }),
      ) : null,
    );
  }

  async dispensar(p) {
    try {
      await mudar('POST', `/api/v1/conexoes/navegadores/ajudas/${enc(p.id)}/resolver`, { acao: 'recusar' });
      avisar('Pedido dispensado. O agente foi avisado.');
    } catch (e) {
      avisar(e && e.status === 404 ? 'Este pedido não está mais esperando.' : textoErro(e), true);
    }
    this.rec.carregar(true);
  }

  /**
   * Perfil como `ver_perfil` (c7_conexoes.rs :729): `id, tipo, motor, nome, area_id, no_id,
   * funcionario_id, site_id, estado (desligado|iniciando|ligado|encerrando|erro), max_abas,
   * abas_abertas_qtd, ultimo_uso_em`. A sessão ao vivo vem de `sessoes` pelo `perfil_id`.
   * Ver/assumir, capturar e importar cookies dependem da ponte (501); ligar, desligar e limpar logins
   * não têm rota. Apagar é `DELETE /conexoes/navegadores/perfis/{id}` (`remover_perfil`).
   */
  cartaoPerfil(n, sessoes = []) {
    const id = txt(n.id);
    const sessao = lista(sessoes).find((x) => txt(x.perfil_id) === id);
    const abas = Number(n.abas_abertas_qtd) || 0;
    return h('article.cartao.orq-card', { 'data-navegador': id },
      h('div.orq-card-cab', h('strong', seguro(n.nome, 'Navegador')), h('span.selo', txt(n.motor) === 'cloak' ? 'Cloak' : 'Chrome'), seloEstado(txt(n.estado, 'desligado'))),
      h('div.orq-card-meta', h('span', `${abas} de ${Number(n.max_abas) || 0} abas`), h('span', 'Último uso ', quando(n.ultimo_uso_em))),
      n.no_id ? h('div.apoio', 'Na máquina ', h('span.mono', seguro(n.no_id))) : null,
      sessao ? h('p.apoio', { 'data-sessao-ao-vivo': txt(sessao.id) }, sessao.modo_controle === 'assumido' ? 'Alguém está no controle desta tela.' : 'Tela ao vivo aberta só para ver.') : null,
      souPessoa() ? h('div.acoes',
        botaoForaDeOnda('Ver ao vivo', { icone: 'olho', acao: 'ver-ao-vivo', nome: 'navegador_ver', motivo: MOTIVO_PONTE }),
        botaoForaDeOnda('Assumir', { acao: 'assumir-nav', nome: 'navegador_assumir', motivo: MOTIVO_PONTE }),
        botaoForaDeOnda(n.estado === 'desligado' ? 'Ligar' : 'Desligar', { acao: 'ligar-nav', nome: 'navegador_ligar', motivo: MOTIVO_SEM_ROTA }),
        n.tipo === 'efemero' ? null : botaoForaDeOnda('Importar cookies', { acao: 'importar-cookies', nome: 'navegador_importar_cookies', motivo: MOTIVO_PONTE }),
        botaoForaDeOnda('Limpar logins', { classe: 'perigo pequeno', acao: 'limpar-logins', nome: 'navegador_limpar_logins', motivo: MOTIVO_SEM_ROTA }),
        botao('Apagar', { classe: 'perigo pequeno', 'data-acao': 'apagar-navegador' }, async () => {
          const ok = await confirmarDestrutivo({ titulo: `Apagar ${txt(n.nome, 'este navegador')}?`, texto: 'A tela ao vivo aberta fecha e o navegador sai da lista.', rotuloOk: 'Apagar' });
          if (!ok) return;
          try { await mudar('DELETE', `/api/v1/conexoes/navegadores/perfis/${enc(id)}`, {}); this.rec.carregar(true); } catch (e) { avisar(textoErro(e), true); }
        }),
      ) : null,
    );
  }

  /**
   * Sessões de nuvem como `ver_sessao_nuvem` (c7_extensao.rs): `id, funcionario_id, conversa_id,
   * provedor, tipo, site, estado (ativa|rodando|encerrada|concluida|cancelada|falhou), custo, vence_em,
   * ajuda_motivo, ajuda_em, criado_em, atualizado_em, encerrada_em`. Fechar = `DELETE …/nuvem/sessoes/{id}`
   * (`fechar_sessao_nuvem`). Abrir (POST) e ver ao vivo dependem da ponte (501). Chaves só para
   * administrador (`ver_chave_nuvem`, sem segredo).
   */
  blocoNuvem(nuvem, chaves) {
    const sessoes = lista(nuvem.sessoes);
    const vivas = sessoes.filter((s) => ['ativa', 'rodando'].includes(s.estado));
    return h('section.n4t-secao', { 'aria-label': 'Navegadores na nuvem' },
      cabSecao('Na nuvem', 'Navegadores que rodam num provedor externo, pagos por uso.',
        souPessoa() ? botaoForaDeOnda('Nova sessão na nuvem', { icone: 'novo', acao: 'abrir-nuvem', nome: 'navegador_nuvem_abrir', motivo: MOTIVO_NUVEM_ABRIR }) : null),
      nuvem.erro ? h('p.alerta', { role: 'alert', 'data-estado': 'erro' }, 'Não deu para carregar as sessões na nuvem: ', textoErro(nuvem.erro))
        : sessoes.length ? tabela('Sessões na nuvem', ['Sessão', 'Provedor', 'Site', 'Estado', 'Custo', 'Vence', 'Ações'], sessoes.map((s) => {
          const viva = vivas.includes(s);
          return h('tr', { 'data-sessao-nuvem': txt(s.id) },
            h('td.mono', seguro(s.id)), h('td', seguro(s.provedor)), h('td.mono', seguro(s.site, '—')), h('td', seloEstado(txt(s.estado))),
            h('td.num', seguro(s.custo, '—')), h('td', viva ? quando(s.vence_em) : '—'),
            h('td', viva && souPessoa() ? h('div.acoes',
              botaoForaDeOnda('Ver ao vivo', { acao: 'ver-nuvem', nome: 'navegador_ver_nuvem', motivo: MOTIVO_PONTE }),
              botaoDoisCliques('Fechar', 'Clique de novo para fechar', () => this.fecharNuvem(s), { classe: 'perigo pequeno', 'data-acao': 'fechar-nuvem' })) : null));
        }))
          : h('p.apoio', 'Nenhuma sessão na nuvem.'),
      chaves ? h('p.apoio', { 'data-chaves-nuvem': String(chaves.length) }, 'Chaves de provedor: ',
        chaves.length ? chaves.map((c) => `${txt(c.provedor)}${c.apelido ? ` (${txt(c.apelido)})` : ''}: ${ROTULO_CHAVE_NUVEM[c.estado] || txt(c.estado)}`).join(' · ') : 'nenhuma') : null,
    );
  }

  async fecharNuvem(s) {
    try {
      await mudar('DELETE', `${BASE_NUVEM}/sessoes/${enc(s.id)}`, {});
      avisar('Sessão na nuvem fechada.');
    } catch (e) { avisar(textoErro(e), true); }
    this.rec.carregar(true);
  }

  /**
   * Sessões da extensão como `ver_sessao` (c7_extensao.rs): `id, slug, nome, versao, navegador, modo,
   * estado (ativo|pausado|revogado), abas_total, aba_ativa_titulo, aba_ativa_url, ajuda_motivo,
   * ajuda_conversa_id, ajuda_em, total_acoes, total_erros, ultimo_visto_em, criado_em, atualizado_em,
   * allowlist_transfer, perguntar_dominio_novo`. Revogadas não aparecem.
   */
  blocoExtensao(ext, sugerirMuse = false) {
    const sessoes = lista(ext.sessoes).filter((s) => s.estado !== 'revogado');
    const bannerMuse = sugerirMuse && !sugestaoMuseDispensada()
      ? renderBannerSugestaoMuse({
        contexto: 'conexoes',
        aoCriar: async ({ chave, renovarChave }) => {
          try {
            await criarAgenteMuse({ chamarFn: (c, o) => mudar(o.metodo || 'POST', c, o.corpo, o.chave), chave });
            avisar('Agente @muse criado e pronto para operar a Meta Muse AI.');
            this.rec.carregar(true);
          } catch (e) {
            if (!e || !e.rede) renovarChave();
            avisar(textoErro(e), true);
          }
        },
        aoDispensar: () => this.rec.carregar(true),
      })
      : null;
    return [
      cabSecao('Navegador local (extensão)', 'Cookies e senhas ficam no teu navegador. A extensão só executa o que os agentes pedem aqui.',
        ...(souPessoa() ? [
          botao('Baixar extensão', { classe: 'pequeno', icone: 'baixar', 'data-acao': 'baixar-extensao' }, () => this.baixarExtensao()),
          botao('Parear extensão', { classe: 'pequeno', icone: 'novo', 'data-acao': 'parear-extensao' }, () => this.parear()),
        ] : [])),
      bannerMuse,
      ext.erro ? h('p.alerta', { role: 'alert', 'data-estado': 'erro' }, 'Não deu para carregar as extensões: ', textoErro(ext.erro))
        : sessoes.length ? h('div.n4t-ext-grade', sessoes.map((s) => this.cartaoExtensao(s)))
          : h('p.apoio', 'Nenhuma extensão pareada. Cookies e senhas do teu navegador ficam sempre na tua máquina.'),
    ];
  }

  cartaoExtensao(s) {
    const id = txt(s.id);
    const pausada = s.estado === 'pausado';
    const visto = Number(s.ultimo_visto_em);
    const online = !pausada && (typeof s.online === 'boolean'
      ? s.online
      : (Number.isFinite(visto) && visto > 0 && Math.max(0, Date.now() - visto) <= 90_000));
    const estadoVisual = pausada ? 'pausado' : (online ? 'ativo' : 'nao_conectado');
    const temMuse = sessaoDetectaMuse(s);
    return h('article.cartao.orq-card.n4t-ext-card', { 'data-sessao-extensao': id },
      h('div.orq-card-cab',
        h('strong', seguro(s.nome, 'Chrome')),
        h('div.n4t-conta-selos',
          h('span.selo', seguro(s.navegador, 'Chrome')),
          temMuse ? h('span.selo', 'Muse AI') : null,
          seloEstado(estadoVisual),
        ),
      ),
      h('div.orq-card-meta', h('span', `${Number(s.abas_total) || 0} abas`), s.versao ? h('span', `versão ${txt(s.versao)}`) : null, h('span', 'Visto ', quando(s.ultimo_visto_em))),
      !pausada && !online ? h('p.apoio', 'Sem resposta recente. Abra o Chrome ou reconecte a extensão CorpPane.') : null,
      s.aba_ativa_titulo || s.aba_ativa_url ? h('p.apoio.n4t-quebra', 'Aba ativa: ', seguro(s.aba_ativa_titulo, 'sem título'), s.aba_ativa_url ? [' ', h('span.mono', seguro(s.aba_ativa_url))] : null) : null,
      s.ajuda_motivo ? h('p.nota.n4t-quebra', { role: 'note' }, 'Um agente pediu ajuda nesta extensão: ', h('strong', MOTIVO_AJUDA[s.ajuda_motivo] || seguro(s.ajuda_motivo)), '.') : null,
      souPessoa() ? [
        h('div.n4t-ext-modo', h('span.rotulo', 'O que os agentes comandam'),
          segmentos('O que os agentes comandam', MODOS_EXTENSAO, txt(s.modo, 'todas'), (v) => this.alterarExtensao(s, { modo: v }), `modo-extensao-${id}`)),
        s.modo === 'acesso_total'
          ? h('p.apoio', 'Acesso total ativo: chats operam sem pedidos de liberação (domínios novos, mensageiros e Muse AI), mantendo domínios bloqueados.')
          : null,
        h('div.n4t-linha', h('span', 'Perguntar antes de abrir domínio novo (cai em Por ti)'),
          interruptor('Perguntar antes de abrir domínio novo', s.perguntar_dominio_novo !== false, (v) => this.alterarExtensao(s, { perguntar_dominio_novo: v }), { id: `perguntar-dominio-${id}` })),
        h('div.acoes',
          botao(pausada ? 'Retomar' : 'Pausar', { classe: 'pequeno', 'data-acao': pausada ? 'retomar-extensao' : 'pausar-extensao' }, async () => {
            if (await this.alterarExtensao(s, { estado: pausada ? 'ativo' : 'pausado' })) this.rec.carregar(true);
          }),
          botao('Revogar', { classe: 'perigo pequeno', 'data-acao': 'revogar-extensao' }, async () => {
            const ok = await confirmarDestrutivo({ titulo: `Revogar ${txt(s.nome, 'esta extensão')}?`, texto: 'A extensão para na hora e precisa ser pareada de novo. Isso não se desfaz.', rotuloOk: 'Revogar' });
            if (!ok) return;
            try { await mudar('POST', `${BASE_EXTENSAO}/sessoes/${enc(id)}/revogar`, {}); avisar('Extensão revogada.'); } catch (e) { avisar(textoErro(e), true); }
            this.rec.carregar(true);
          })),
      ] : null,
    );
  }

  /** `PATCH …/extensao/sessoes/{id}` (`CorpoAlterarSessao`, deny_unknown_fields): um campo por vez. */
  async alterarExtensao(s, corpo) {
    try { await mudar('PATCH', `${BASE_EXTENSAO}/sessoes/${enc(s.id)}`, corpo); return true; } catch (e) {
      avisar(textoErro(e), true);
      if (e && (e.status === 404 || e.status === 409)) this.rec.carregar(true);
      return false;
    }
  }

  /**
   * `GET …/extensao/pacote.zip` (Leo): o.zip limpo da extensão, pelo login da sessão (Bearer em
   * memória ou cookie), sem token na URL. `404` = o servidor não tem `[cadernos.c7_extensao] pasta_extensao`.
   */
  async baixarExtensao() {
    try {
      const r = await fetch(`${BASE_EXTENSAO}/pacote.zip`, { headers: cabecalhosAuth({}), credentials: 'same-origin', cache: 'no-store' });
      if (r.status === 404) { avisar('Este servidor ainda não tem a pasta da extensão configurada.', true); return; }
      if (!r.ok) { avisar(`Não deu para baixar a extensão (HTTP ${r.status}).`, true); return; }
      const nome = /filename="?([^";]+)"?/.exec(r.headers.get('content-disposition') || '')?.[1] || 'corppane-chrome.zip';
      const url = URL.createObjectURL(await r.blob());
      const a = h('a', { href: url, download: nome, hidden: true });
      document.body.append(a);
      a.click();
      a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 30000);
    } catch (e) { avisar(textoErro(e), true); }
  }

  /** `POST …/extensao/pareamentos` (`CorpoPareamento`): link/chave criptográfica (ou código legado) só volta nesta resposta. */
  async parear() {
    let dados;
    try { ({ dados } = await mudar('POST', `${BASE_EXTENSAO}/pareamentos`, {})); } catch (e) { avisar(textoErro(e), true); return; }
    const d = obj(dados);
    const codigo = txt(d.codigo);
    const convite = txt(d.convite);
    const link = txt(d.link_conexao);
    const principal = link || convite || codigo;
    const chaveSrv = txt(d.chave_servidor);
    if (!principal) { avisar('O servidor não devolveu o código.', true); return; }
    const ehCripto = Boolean(link || convite);
    const statusCopia = h('p.apoio', { role: 'status', 'aria-live': 'polite', 'data-copia-feedback': '', hidden: true });
    const informarCopia = (msg, err) => {
      statusCopia.hidden = false;
      statusCopia.textContent = msg;
      avisar(msg, err);
    };
    const conectarUmClique = async () => {
      if (!convite || typeof window === 'undefined') return;
      const hashAntigo = window.location.hash;
      const hashConvite = `#${convite}`;
      informarCopia('Conectando à extensão CorpPane Chrome…', false);
      let resolvido = false;
      const concluir = (msg, err) => {
        if (resolvido) return;
        resolvido = true;
        window.removeEventListener('corppane-extensao-conectada', aoEvento);
        informarCopia(msg, err);
        if (!err) this.rec.carregar(true);
      };
      const aoEvento = (ev) => {
        const det = obj(ev?.detail);
        if (det.ok) concluir('Chrome conectado com sucesso!', false);
        else concluir(txt(det.erro, 'Não foi possível conectar pela extensão.'), true);
      };
      window.addEventListener('corppane-extensao-conectada', aoEvento);
      window.location.hash = hashConvite;
      setTimeout(() => {
        if (resolvido) return;
        if (window.location.hash === hashConvite && typeof history !== 'undefined' && typeof history.replaceState === 'function') {
          history.replaceState(null, '', window.location.pathname + window.location.search + hashAntigo);
        }
        concluir('Extensão v0.4.8 não detectada neste Chrome. Recarregue a extensão ou copie o link abaixo.', true);
      }, 6000);
    };
    dialogoForm({
      titulo: 'Parear a extensão do Chrome',
      rotuloOk: 'Pronto',
      corpo: [
        h('p', ehCripto
          ? 'Clique em "Conectar este Chrome" para parear em 1 clique — ou copie o link abaixo para conectar outro Chrome. Já inclui servidor, segredo de 256 bits e assinatura Ed25519 (uso único).'
          : 'Na extensão, abra Parear e digite este código. Ele serve uma vez só.'),
        h('p.apoio', 'Ainda sem a extensão? Use Baixar extensão, descompacte o .zip e, em chrome://extensions com o Modo do desenvolvedor ligado, clique em Carregar sem compactação.'),
        h('p.n4t-codigo.mono', { 'data-codigo-pareamento': '', 'data-convite-pareamento': ehCripto ? '1' : '' }, principal),
        chaveSrv ? h('p.apoio.mono', `Chave Ed25519 do servidor: ${chaveSrv.slice(0, 12)}…`) : null,
        h('p.apoio', 'Vale até ', quando(d.expira_em), '.'),
        h('div.acoes',
          ehCripto && convite ? botao('Conectar este Chrome (1 clique)', { classe: 'primario pequeno', 'data-acao': 'conectar-extensao-1clique' }, conectarUmClique) : null,
          botao(ehCripto ? 'Copiar link de conexão' : 'Copiar código', { classe: ehCripto && convite ? 'pequeno fantasma' : 'pequeno', 'data-acao': 'copiar-codigo' }, () => copiarTexto(principal, informarCopia)),
          convite && link ? botao('Copiar só a chave', { classe: 'pequeno fantasma', 'data-acao': 'copiar-chave-convite' }, () => copiarTexto(convite, informarCopia)) : null,
        ),
        statusCopia,
      ],
      enviar: async () => { this.rec.carregar(true); return true; },
    });
  }

}

/**
 * Corpo de `POST /conexoes/navegadores/{id}/sessoes` (c7_conexoes.rs `CorpoSessao` :1146,
 * deny_unknown_fields): `modo_controle` é o `ModoControle` do C7 (navegadores/src/c7/politica_cdp.rs
 * :1101, snake_case) e só aceita "observar" ou "assumido"; "assumir" ou `modo` dão 400.
 */
export function corpoSessaoAoVivo(modo) {
  return { modo_controle: modo === 'assumir' ? 'assumido' : 'observar' };
}

/**
 * Tela ao vivo: POST .../sessoes abre (201) ou anexa à sessão viva (200), com `{ok, sessao: ver_sessao}`;
 * o id da sessão é `sessao.id`. SSE por fetch (cabeçalho, nunca token na URL) traz quadros num
 * <canvas>; assumir é `POST .../assumir`; entrada `{eventos:[…]}` só no modo assumido; devolver ao
 * agente é `{encerrar:true}`. Hoje fluxo, entrada e captura dão 501 (ponte): os botões que abrem
 * esta tela ficam desligados com MOTIVO_PONTE até a ponte existir.
 */
export async function abrirAoVivo(nav, modo) {
  let sessao;
  let assumido = false;
  try {
    const { dados } = await mudar('POST', `/api/v1/conexoes/navegadores/${enc(nav.id)}/sessoes`, corpoSessaoAoVivo(modo));
    const s = obj(dados.sessao);
    sessao = txt(s.id);
    assumido = s.modo_controle === 'assumido';
  } catch (e) { avisar(textoErro(e), true); return; }
  if (!sessao) { avisar('O servidor não abriu a sessão.', true); return; }
  const base = `/api/v1/conexoes/navegadores/${enc(nav.id)}/sessoes/${enc(sessao)}`;
  const tela = h('canvas.n4t-ao-vivo', { width: '1280', height: '800', tabindex: assumido ? '0' : '-1', 'aria-label': `Tela ao vivo de ${txt(nav.nome, 'navegador')}` });
  const situacao = h('p.apoio', { role: 'status' }, 'Conectando…');
  const ctl = typeof AbortController === 'function' ? new AbortController() : null;
  const enviarEntrada = (evento) => { if (assumido) mudar('POST', `${base}/entrada`, { eventos: [evento] }).catch(() => {}); };
  const pos = (e) => {
    const r = tela.getBoundingClientRect();
    return { x: Math.round(((e.clientX - r.left) / Math.max(1, r.width)) * tela.width), y: Math.round(((e.clientY - r.top) / Math.max(1, r.height)) * tela.height) };
  };
  // EventoEntradaCdp (politica_cdp.rs :1325, `categoria` + snake_case).
  tela.addEventListener('mousedown', (e) => enviarEntrada({ categoria: 'mouse', tipo: 'down', ...pos(e), botao: 'left', cliques: 1 }));
  tela.addEventListener('mouseup', (e) => enviarEntrada({ categoria: 'mouse', tipo: 'up', ...pos(e), botao: 'left', cliques: 1 }));
  tela.addEventListener('keydown', (e) => {
    if (!assumido) return;
    e.preventDefault();
    enviarEntrada({ categoria: 'tecla', tipo: 'down', key: e.key });
  });
  const btAssumir = botao(assumido ? 'Você está no controle' : 'Assumir', { classe: 'pequeno', 'data-acao': 'assumir-ao-vivo', disabled: assumido ? true : undefined }, async () => {
    try { await mudar('POST', `${base}/assumir`, {}); assumido = true; btAssumir.disabled = true; btAssumir.textContent = 'Você está no controle'; tela.tabIndex = 0; } catch (e) { avisar(textoErro(e), true); }
  });
  const dlg = dialogoForm({
    titulo: `Ao vivo: ${txt(nav.nome, 'navegador')}`,
    rotuloOk: 'Devolver ao agente',
    classe: 'n4t-dlg-largo',
    corpo: [situacao, tela, h('div.acoes', btAssumir, botao('Capturar imagem', { classe: 'pequeno', icone: 'imagem' }, () => mudar('POST', `${base}/captura`, {}).then(() => avisar('Imagem enviada para Mídia.'), (e) => avisar(textoErro(e), true))))],
    enviar: async () => {
      await mudar('POST', `${base}/devolver`, { encerrar: true }).catch(() => {});
      return true;
    },
  });
  dlg.addEventListener('close', () => { if (ctl) ctl.abort(); });
  lerFluxo(`${base}/fluxo`, ctl, (ev, dados) => {
    if (ev === 'quadro' && typeof dados.jpeg_b64 === 'string') {
      const img = new Image();
      img.onload = () => {
        if (dados.largura && dados.altura && (tela.width !== dados.largura || tela.height !== dados.altura)) { tela.width = dados.largura; tela.height = dados.altura; }
        const c = tela.getContext('2d');
        if (c) c.drawImage(img, 0, 0, tela.width, tela.height);
      };
      img.src = `data:image/jpeg;base64,${dados.jpeg_b64}`;
      situacao.textContent = assumido ? 'No controle: clique e digite na tela.' : 'Assistindo sem mexer.';
    } else if (ev === 'estado') {
      situacao.textContent = `Estado: ${txt(dados.estado)}`;
      if (dados.estado === 'encerrada') dlg.close();
    }
  }).catch(() => { situacao.textContent = 'A transmissão caiu. Feche e abra de novo.'; });
}

/** Leitor de SSE por fetch (cabeçalhos de autenticação; nada na URL). */
export async function lerFluxo(caminho, ctl, aoEvento) {
  const r = await fetch(caminho, { headers: cabecalhosAuth({ Accept: 'text/event-stream' }), credentials: 'same-origin', cache: 'no-store', signal: ctl ? ctl.signal : undefined });
  if (!r.ok || !r.body) throw new Error('fluxo');
  const leitor = r.body.getReader();
  const dec = new TextDecoder();
  let buf = '';
  for (;;) {
    const { value, done } = await leitor.read();
    if (done) break;
    buf += dec.decode(value, { stream: true });
    let i;
    while ((i = buf.indexOf('\n\n')) >= 0) {
      const bloco = buf.slice(0, i);
      buf = buf.slice(i + 2);
      let ev = 'message';
      let dados = '';
      for (const linha of bloco.split('\n')) {
        if (linha.startsWith('event:')) ev = linha.slice(6).trim();
        else if (linha.startsWith('data:')) dados += linha.slice(5).trim();
      }
      if (!dados) continue;
      try { aoEvento(ev, JSON.parse(dados)); } catch { /* evento malformado: ignora */ }
    }
  }
}

// =====================================================================
// W-67 · Chaves
// =====================================================================

/**
 * Nível certo para mexer em segredo: cofre pessoal pede o titular; o resto, Nível 3. O corpo do
 * desafio é `{acao_codigo, alvo}` (CorpoCriarDesafio), com o alvo que a rota do c5_cofres monta.
 */
export function desafioCofre(cofre, acao_codigo, alvo, obter = obterDesafio) {
  return obter(cofre === 'pessoal' ? 'titular_reauth' : 'admin_nivel3', { acao_codigo, alvo });
}

const PROVEDOR = {
  local_hkdf: 'Local',
  proton_pass: 'Proton Pass',
  onepassword: '1Password',
  lastpass: 'LastPass',
  bitwarden: 'Bitwarden',
};
const ESCOPO_COFRE = { pessoal: 'só você', time: 'o time', restrito: 'quem tem acesso' };

/** Quantidade de cartões por página na aba Conexões › Chaves (divisível por 1, 2, 3 e 4 colunas). */
export const CHAVES_POR_PAGINA = 12;

/**
 * Extrai o Personal Access Token (`pst_<id>::<segredo>`) quando a pessoa cola o bloco completo
 * de instruções do `pass-cli` copiado do Proton Pass (ou `PROTON_PASS_PERSONAL_ACCESS_TOKEN="..."`).
 */
export function extrairPatProtonPass(bruto) {
  const limpo = String(bruto || '').trim();
  if (!limpo) return { token: '', extraido: false, textoLongoSemToken: false };
  const mPat = limpo.match(/(?:^|[^A-Za-z0-9_-])(pst_[A-Za-z0-9_-]{8,}::[A-Za-z0-9_=-]{8,})(?=$|[^A-Za-z0-9_=-])/);
  if (mPat && mPat[1]) {
    return { token: mPat[1], extraido: mPat[1] !== limpo, textoLongoSemToken: false };
  }
  const mEnv = limpo.match(/PROTON_PASS_PERSONAL_ACCESS_TOKEN\s*=\s*["']?([^"'\s`]{8,})["']?/);
  if (mEnv && mEnv[1]) {
    return { token: mEnv[1], extraido: mEnv[1] !== limpo, textoLongoSemToken: false };
  }
  const pareceBloco = /[\r\n]/.test(limpo) || limpo.length > 260 || /\bpass-cli\b/i.test(limpo);
  return { token: pareceBloco ? '' : limpo, extraido: false, textoLongoSemToken: pareceBloco };
}

/** Liga extração automática de PAT do Proton Pass (paste + input) num campo de segredo. */
function ligarExtracaoProton(seg) {
  const patStatus = h('p.apoio.n4t-pat-status', { hidden: true, role: 'status', 'data-pat-status': '' });
  const aplicar = (bruto) => {
    const res = extrairPatProtonPass(bruto);
    if (res.token && res.extraido) {
      seg.input.value = res.token;
      patStatus.hidden = false;
      patStatus.setAttribute('data-pat-status', 'extraido');
      patStatus.textContent = `Token Proton Pass extraído automaticamente do texto colado (••••${res.token.slice(-4)}).`;
      return true;
    }
    if (res.textoLongoSemToken) {
      seg.input.value = '';
      patStatus.hidden = false;
      patStatus.setAttribute('data-pat-status', 'erro');
      patStatus.textContent = 'Texto de instruções do Proton Pass detectado, mas sem token pst_…::… dentro. Cole o bloco completo com o PAT ou o token direto.';
      return true;
    }
    if (res.token && res.token.startsWith('pst_') && res.token.includes('::')) {
      patStatus.hidden = false;
      patStatus.setAttribute('data-pat-status', 'ok');
      patStatus.textContent = `Token Proton Pass reconhecido (••••${res.token.slice(-4)}).`;
      return false;
    }
    patStatus.hidden = true;
    patStatus.setAttribute('data-pat-status', '');
    patStatus.textContent = '';
    return false;
  };
  seg.input.addEventListener('paste', (e) => {
    const colado = e && e.clipboardData && typeof e.clipboardData.getData === 'function'
      ? e.clipboardData.getData('text')
      : '';
    if (!colado) return;
    if (aplicar(colado) && typeof e.preventDefault === 'function') e.preventDefault();
  });
  seg.input.addEventListener('input', () => {
    aplicar(seg.input.value);
  });
  return patStatus;
}

/** Move o cofre preferido para o topo sem alterar a ordem relativa dos demais. */
export function ordenarCofresComPreferido(cofres, preferidoId) {
  const l = lista(cofres);
  const pid = txt(preferidoId);
  if (!pid) return l;
  const idx = l.findIndex((v) => txt(v.id) === pid);
  if (idx <= 0) return l;
  return [l[idx], ...l.slice(0, idx), ...l.slice(idx + 1)];
}

/** Cofres para onde a chave pode ir (c5_cofres.rs mover_chave): outro cofre local; quem não é
 *  administrador só move chave pessoal para outro cofre pessoal (senão 403 acesso.requer_nivel3_admin);
 *  chave de app só vai para cofre do time (chave.cofre_incompativel). */
export function destinosMover(c, cofres, admin) {
  return lista(cofres).filter((v) => txt(v.id) && txt(v.id) !== txt(c.cofre_id) && txt(v.provedor, 'local_hkdf') === 'local_hkdf'
    && (admin || (txt(c.escopo) === 'pessoal' && v.escopo === 'pessoal'))
    && (txt(c.escopo) !== 'app' || v.escopo === 'time'));
}

export class PainelChaves {
  /** `obter`: cerimônia do desafio (padrão `obterDesafio`; o teste injeta a do mundo simulado). */
  constructor({ aoMudar, obter }) {
    carregarCssN4();
    this.obter = obter || obterDesafio;
    this.destaque = '';
    this._destaqueFocado = '';
    this.filtroChaves = '';
    this.filtroCofre = '';
    this.paginaChaves = 1;
    this.avisoCofre = null;
    this.cofreRecenteId = '';
    this.testandoCofreId = '';
    this.salvandoPreferidoId = '';
    this.rec = new Recurso(async (s) => {
      const [c, p, v] = await Promise.all([
        ler('/api/v1/conexoes/chaves', s),
        ler('/api/v1/conexoes/chaves/pedidos', s).catch(() => ({ dados: { pedidos: [] } })),
        ler('/api/v1/conexoes/cofres', s).catch(() => ({ dados: { cofres: [], cofre_preferido_id: null } })),
      ]);
      return {
        chaves: lista(c.dados.chaves),
        pedidos: lista(p.dados.pedidos),
        cofres: lista(v.dados.cofres),
        cofrePreferidoId: txt(v.dados && v.dados.cofre_preferido_id),
      };
    }, { aoMudar });
  }

  zerar() {
    this.paginaChaves = 1;
    this.filtroCofre = '';
    this._destaqueFocado = '';
    this.avisoCofre = null;
    this.cofreRecenteId = '';
    this.testandoCofreId = '';
    this.salvandoPreferidoId = '';
    cacheItensProtonN4t.clear();
    this.rec.zerar();
  }

  renderChavesFiltradas(d, gradeBox) {
    const q = this.filtroChaves.trim().toLowerCase();
    const cofres = lista(d.cofres);
    const filtroCofre = this.filtroCofre && cofres.some((v) => txt(v.id) === this.filtroCofre) ? this.filtroCofre : '';
    const filtradas = d.chaves.filter((c) => {
      if (filtroCofre && txt(c.cofre_id) !== filtroCofre) return false;
      if (!q) return true;
      const cf = cofres.find((v) => txt(v.id) === txt(c.cofre_id));
      return [c.nome, c.servico, c.finalidade, c.escopo, cf && cf.nome]
        .some((v) => txt(v).toLowerCase().includes(q));
    });
    if (!d.chaves.length) {
      return vazioN4('Cofre vazio', 'Quando um agente pedir uma chave, o pedido aparece aqui para você guardar.');
    }
    if (!filtradas.length) {
      return h('p.apoio', 'Nenhuma chave encontrada para este filtro.');
    }
    if (this.destaque && this._destaqueFocado !== this.destaque) {
      const idxDestaque = filtradas.findIndex((c) => txt(c.nome) === this.destaque);
      if (idxDestaque >= 0) {
        this.paginaChaves = Math.floor(idxDestaque / CHAVES_POR_PAGINA) + 1;
        this._destaqueFocado = this.destaque;
      }
    }
    const total = filtradas.length;
    const totalPaginas = Math.max(1, Math.ceil(total / CHAVES_POR_PAGINA));
    const pagina = Math.min(totalPaginas, Math.max(1, this.paginaChaves));
    this.paginaChaves = pagina;
    const inicio = (pagina - 1) * CHAVES_POR_PAGINA;
    const fatia = filtradas.slice(inicio, inicio + CHAVES_POR_PAGINA);
    const fim = inicio + fatia.length;
    const irPagina = (nova) => {
      const alvo = Math.min(totalPaginas, Math.max(1, nova));
      if (alvo === this.paginaChaves) return;
      this.paginaChaves = alvo;
      if (gradeBox) limpar(gradeBox, this.renderChavesFiltradas(d, gradeBox));
    };
    const paginacao = totalPaginas > 1
      ? h('nav.n4t-paginacao', { 'aria-label': 'Paginação das chaves', 'data-paginacao': 'chaves' },
          h('span.apoio.n4t-contagem', { 'data-chaves-pag-info': '1' }, `Mostrando ${inicio + 1}–${fim} de ${total} · Página ${pagina} de ${totalPaginas}`),
          h('div.acoes',
            botao('Anterior', { classe: 'pequeno', disabled: pagina <= 1, 'data-acao': 'chaves-pag-ant' }, () => irPagina(pagina - 1)),
            botao('Próxima', { classe: 'pequeno', disabled: pagina >= totalPaginas, 'data-acao': 'chaves-pag-prox' }, () => irPagina(pagina + 1)),
          ),
        )
      : (q || filtroCofre
          ? h('p.apoio.n4t-contagem', { 'data-chaves-pag-info': '1' }, `${total} ${total === 1 ? 'chave encontrada' : 'chaves encontradas'}`)
          : null);
    return [
      h('div.n4t-grade', fatia.map((c) => this.cartaoChave(c, cofres))),
      paginacao,
    ];
  }

  render() {
    this.rec.carregar();
    return [
      h('p.nota.n4t-faixa-segura', { role: 'note' }, 'Segredo nunca passa pelo chat nem fica em arquivo de trabalho: entra só por este cartão, direto para o cofre. A tela mostra só o nome e os últimos 4 caracteres.'),
      this.rec.render((d) => {
        if (this.filtroCofre && !d.cofres.some((v) => txt(v.id) === this.filtroCofre)) {
          this.filtroCofre = '';
        }
        const gradeBox = h('div');
        limpar(gradeBox, this.renderChavesFiltradas(d, gradeBox));
        const buscaInp = h('input.campo', {
          type: 'search',
          value: this.filtroChaves,
          placeholder: 'Buscar chave por nome, serviço ou cofre…',
          'aria-label': 'Buscar chave',
          'data-campo': 'buscar-chave',
          on: {
            input: (e) => {
              this.filtroChaves = e.target.value;
              this.paginaChaves = 1;
              limpar(gradeBox, this.renderChavesFiltradas(d, gradeBox));
            },
          },
        });
        const filtroCofreEl = d.cofres.length > 1
          ? seletor('Filtrar por cofre', [
              ['', `Todos os cofres (${d.chaves.length})`],
              ...d.cofres.map((v) => {
                const qtd = d.chaves.filter((c) => txt(c.cofre_id) === txt(v.id)).length;
                return [txt(v.id), `${txt(v.nome, txt(v.id))} (${qtd})`];
              }),
            ], this.filtroCofre, {
              'data-campo': 'filtrar-cofre',
              on: {
                change: (e) => {
                  this.filtroCofre = e.target.value;
                  this.paginaChaves = 1;
                  limpar(gradeBox, this.renderChavesFiltradas(d, gradeBox));
                },
              },
            })
          : null;
        const cofresOrdenados = ordenarCofresComPreferido(d.cofres, d.cofrePreferidoId);
        return [
          d.pedidos.length ? h('section.n4t-pedidos', { 'aria-label': 'Pedidos de chave' }, h('h2', `Pedidos de chave (${d.pedidos.length})`), ...d.pedidos.map((p) => this.cartaoPedido(p, cofresOrdenados, d.cofrePreferidoId))) : null,
          h('section.n4t-secao', { 'aria-label': 'Cofres conectados', 'data-secao': 'cofres' },
            h('div.orq-card-cab',
              h('h2.n4t-sub', d.cofres.length ? `Cofres conectados (${d.cofres.length})` : 'Cofres conectados'),
              souAdminPessoa() ? botao('Conectar ou criar cofre', { classe: 'pequeno', icone: 'novo', 'data-acao': 'conectar-cofre' }, () => this.conectarCofre()) : null,
            ),
            this.avisoCofre
              ? h('div.n4t-aviso-cofre', { role: 'status', 'data-aviso-cofre': this.avisoCofre.tom },
                  h('span', this.avisoCofre.texto),
                  botao('Fechar', { classe: 'fantasma pequeno', 'data-acao': 'fechar-aviso-cofre' }, () => {
                    this.avisoCofre = null;
                    this.rec.aoMudar();
                  }),
                )
              : null,
            // CofreMetadados (c5/repositorio.rs): `provedor`, `escopo`, `estado`, `ultimo_teste_em`; a contagem vem da lista de chaves.
            tabela('Cofres conectados', ['Cofre', 'Tipo', 'Estado', 'Chaves', 'Último teste', 'Ações'], cofresOrdenados.map((v) => {
              const id = txt(v.id);
              const ehPreferido = !!d.cofrePreferidoId && d.cofrePreferidoId === id;
              const podeGerir = souPessoa() && (souAdminPessoa() || (txt(v.escopo) === 'pessoal' && (!v.dono_pessoa || txt(v.dono_pessoa) === txt(estado.eu && estado.eu.pessoa))));
              const testando = this.testandoCofreId === id;
              const salvandoPref = this.salvandoPreferidoId === id;
              return h('tr', {
                'data-cofre': id,
                'data-preferido': ehPreferido ? '1' : undefined,
                'data-recem-criado': this.cofreRecenteId && this.cofreRecenteId === id ? '1' : undefined,
              },
                h('td', h('span.n4t-cofre-nome',
                  seguro(v.nome),
                  ehPreferido ? h('span.selo.marca', { 'data-cofre-preferido': '1' }, 'Preferido') : null,
                )),
                h('td', PROVEDOR[txt(v.provedor)] || txt(v.provedor, '—')),
                h('td', seloEstado(txt(v.estado, 'nao_testado')),
                  v.estado === 'erro' && txt(v.ultimo_erro_sanitizado)
                    ? h('div.apoio', seguro(v.ultimo_erro_sanitizado))
                    : null),
                h('td.num', String(d.chaves.filter((c) => txt(c.cofre_id) === id).length)),
                h('td', quando(v.ultimo_teste_em)),
                h('td', souPessoa() ? h('div.n4t-cofre-acoes',
                  botao(salvandoPref ? 'Salvando…' : (ehPreferido ? 'Tirar preferido' : 'Preferido'), {
                    classe: ehPreferido ? 'fantasma pequeno' : 'pequeno',
                    disabled: salvandoPref,
                    'aria-busy': salvandoPref ? 'true' : undefined,
                    'aria-pressed': ehPreferido ? 'true' : 'false',
                    'data-acao': 'preferir-cofre',
                  }, () => this.definirPreferido(v, !ehPreferido)),
                  podeGerir ? botao('Editar', {
                    classe: 'pequeno',
                    'data-acao': 'editar-cofre',
                  }, () => this.editarCofre(v, d.cofrePreferidoId)) : null,
                  podeGerir ? botao(testando ? 'Testando…' : 'Testar', {
                    classe: 'pequeno',
                    disabled: testando,
                    'aria-busy': testando ? 'true' : undefined,
                    'data-acao': 'testar-cofre',
                  }, () => this.testarCofre(v)) : null,
                ) : null));
            })),
          ),
          h('section.n4t-secao', { 'aria-label': 'No cofre', 'data-secao': 'chaves' },
            h('div.orq-card-cab',
              h('h2.n4t-sub', d.chaves.length ? `No cofre (${d.chaves.length})` : 'No cofre'),
              souPessoa() ? botao('Adicionar chave', { classe: 'primario pequeno', icone: 'novo', 'data-acao': 'adicionar-chave' }, () => this.abrirNovaChave(cofresOrdenados, d.cofrePreferidoId)) : null,
            ),
            d.chaves.length ? h('div.n4t-chaves-filtros', buscaInp, filtroCofreEl) : null,
            gradeBox,
          ),
        ];
      }),
    ];
  }

  async definirPreferido(v, preferido) {
    const id = txt(v.id);
    this.salvandoPreferidoId = id;
    this.rec.aoMudar();
    try {
      await mudar('PUT', `/api/v1/conexoes/cofres/${enc(id)}/preferido`, { preferido: !!preferido });
      const msg = preferido
        ? `"${txt(v.nome, 'Cofre')}" marcado como cofre preferido.`
        : `"${txt(v.nome, 'Cofre')}" removido como preferido.`;
      this.cofreRecenteId = preferido ? id : '';
      this.avisoCofre = { tom: 'ok', texto: msg };
      avisar(msg);
    } catch (e) {
      const msg = textoErro(e);
      this.avisoCofre = { tom: 'erro', texto: msg };
      avisar(msg, true);
    } finally {
      this.salvandoPreferidoId = '';
      this.rec.carregar(true);
    }
  }

  editarCofre(v, cofrePreferidoId = '') {
    const id = txt(v.id);
    const etag = txt(v.etag);
    if (!id || !etag) {
      avisar('Este cofre veio incompleto; recarregue a lista.', true);
      return;
    }
    const provedor = txt(v.provedor, 'local_hkdf');
    const ehLocal = provedor === 'local_hkdf';
    const ehProton = provedor === 'proton_pass';
    const rotulo = PROVEDOR[provedor] || provedor;
    const nomeAtual = txt(v.nome);
    const visiveisAtuais = lista(v.cofres_visiveis).map((s) => txt(s)).filter(Boolean);
    const eraPreferido = !!cofrePreferidoId && cofrePreferidoId === id;

    const nomeInp = h('input.campo', {
      type: 'text',
      autocomplete: 'off',
      maxlength: '64',
      value: nomeAtual,
      'aria-label': 'Nome do cofre',
    });
    const visInp = ehProton
      ? h('input.campo', {
          type: 'text',
          autocomplete: 'off',
          maxlength: '400',
          value: visiveisAtuais.join(', '),
          placeholder: 'Opcional: nomes dos cofres separados por vírgula (ex.: Agentes, Muse)',
          'aria-label': 'Cofres visíveis no Proton Pass',
          'data-campo': 'cofres-visiveis',
        })
      : null;
    const seg = !ehLocal
      ? campoSegredo(ehProton
          ? 'Nova credencial / PAT (opcional — cole o PAT ou o texto completo do Proton Pass)'
          : `Nova credencial / token (${rotulo}, opcional — deixe em branco para manter a atual)`)
      : null;
    const patStatus = ehProton && seg ? ligarExtracaoProton(seg) : null;
    const chkPref = h('input', {
      type: 'checkbox',
      checked: eraPreferido,
      'aria-label': 'Usar como cofre preferido',
      'data-campo': 'cofre-preferido',
    });

    dialogoForm({
      titulo: `Editar cofre · ${nomeAtual}`,
      rotuloOk: 'Salvar alterações',
      rotuloEnviando: 'Salvando alterações…',
      corpo: [
        h('p.apoio', ehLocal
          ? 'Altere o nome do cofre local ou defina se ele é o seu preferido ao guardar novas chaves.'
          : (ehProton
              ? 'Altere o nome, os cofres visíveis ou cole um novo PAT (ou o texto completo do Proton Pass) para substituir a chave atual. A credencial antiga só é trocada se você preencher o campo.'
              : `Altere o nome ou cole uma nova credencial para substituir a chave atual do ${rotulo}.`)),
        h('label.rotulo', 'Nome', nomeInp),
        visInp ? h('label.rotulo', 'Cofres visíveis no Proton Pass (opcional)', visInp) : null,
        seg ? seg.el : null,
        patStatus,
        h('label.n4t-check', chkPref, ' Usar como cofre preferido'),
      ],
      enviar: async () => {
        const novoNome = String(nomeInp.value || '').trim();
        if (!novoNome) throw 'Informe o nome do cofre.';
        const novosVisiveis = visInp
          ? String(visInp.value || '').split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean)
          : null;
        const mudouNome = novoNome !== nomeAtual;
        const mudouVisiveis = !!visInp && JSON.stringify(novosVisiveis) !== JSON.stringify(visiveisAtuais);
        const segBruto = seg ? String(seg.input.value || '') : '';
        const temNovaCred = !!segBruto.trim();
        const querPreferido = !!chkPref.checked;
        const mudouPreferido = querPreferido !== eraPreferido;

        if (!mudouNome && !mudouVisiveis && !temNovaCred && !mudouPreferido) {
          throw 'Nenhuma alteração para salvar.';
        }

        if (ehProton && temNovaCred) {
          const parsed = extrairPatProtonPass(segBruto);
          if (parsed.textoLongoSemToken || !parsed.token) {
            throw 'Nenhum token Proton Pass (pst_…::…) encontrado no texto colado. Cole o bloco completo com o PAT ou o token direto.';
          }
          if (parsed.extraido) seg.input.value = parsed.token;
        }

        if (mudouNome || mudouVisiveis || temNovaCred) {
          const escopo = txt(v.escopo, 'time');
          if (temNovaCred && !mudouNome && !mudouVisiveis) {
            const desafio = await desafioCofre(escopo, 'conexoes.cofres.credencial', { cofre_id: id }, this.obter);
            if (!desafio) throw 'Confirmação cancelada. A chave do cofre não foi alterada.';
            const bruto = String(seg.lerEZerar() || '');
            const credencial = ehProton ? (extrairPatProtonPass(bruto).token || bruto.trim()) : bruto;
            try {
              await mudar('PUT', `/api/v1/conexoes/cofres/${enc(id)}/credencial`, {
                credencial,
                etag_base: etag,
                desafio_id: desafio,
              });
            } catch (e) {
              if (e && e.status === 409) this.rec.carregar(true);
              throw e;
            }
          } else {
            const alvo = {
              cofre_id: id,
              nome: mudouNome ? novoNome : null,
              cofres_visiveis: mudouVisiveis ? novosVisiveis : null,
              trocar_credencial: temNovaCred,
            };
            const desafio = await desafioCofre(escopo, 'conexoes.cofres.editar', alvo, this.obter);
            if (!desafio) throw 'Confirmação cancelada. As alterações não foram salvas.';
            const credencial = temNovaCred
              ? (() => {
                  const bruto = String(seg.lerEZerar() || '');
                  return ehProton ? (extrairPatProtonPass(bruto).token || bruto.trim()) : bruto;
                })()
              : undefined;
            try {
              await mudar('PATCH', `/api/v1/conexoes/cofres/${enc(id)}`, {
                ...(mudouNome ? { nome: novoNome } : {}),
                ...(mudouVisiveis ? { cofres_visiveis: novosVisiveis } : {}),
                ...(credencial !== undefined ? { credencial } : {}),
                etag_base: etag,
                desafio_id: desafio,
              });
            } catch (e) {
              if (e && e.status === 409) this.rec.carregar(true);
              throw e;
            }
          }
        }

        if (mudouPreferido) {
          await mudar('PUT', `/api/v1/conexoes/cofres/${enc(id)}/preferido`, { preferido: querPreferido });
        }

        const msg = temNovaCred
          ? `Cofre "${novoNome}" atualizado com nova chave. Clique em Testar para validar a autenticação.`
          : `Cofre "${novoNome}" atualizado.`;
        this.cofreRecenteId = id;
        this.avisoCofre = { tom: 'ok', texto: msg };
        avisar(msg);
        this.rec.carregar(true);
      },
    });
  }

  async testarCofre(v) {
    const id = txt(v.id);
    this.testandoCofreId = id;
    this.rec.aoMudar();
    try {
      const { dados } = await mudar('POST', `/api/v1/conexoes/cofres/${enc(id)}/testar`, {});
      const ok = dados && dados.resultado === 'ok';
      const msg = txt(dados && dados.detalhe, ok ? 'Cofre testado com sucesso.' : 'Teste do cofre concluído.');
      this.avisoCofre = { tom: ok ? 'ok' : 'erro', texto: `${txt(v.nome, 'Cofre')}: ${msg}` };
      avisar(msg, !ok);
    } catch (e) {
      const msg = textoErro(e);
      this.avisoCofre = { tom: 'erro', texto: `${txt(v.nome, 'Cofre')}: ${msg}` };
      avisar(msg, true);
    } finally {
      this.testandoCofreId = '';
      this.rec.carregar(true);
    }
  }

  abrirNovaChave(cofres = [], cofrePreferidoId = '') {
    const elegiveis = ordenarCofresComPreferido(
      lista(cofres).filter((v) => txt(v.id) && (txt(v.provedor, 'local_hkdf') === 'local_hkdf' || txt(v.provedor) === 'proton_pass')),
      cofrePreferidoId,
    );
    if (!elegiveis.length) {
      avisar('Crie primeiro um cofre local ou conecte o Proton Pass para guardar chaves.', true);
      return;
    }
    const nomeInp = h('input.campo.mono', { type: 'text', autocomplete: 'off', maxlength: '80', placeholder: 'Ex.: OPENAI_API_KEY', 'aria-label': 'Nome da chave' });
    const prefId = txt(cofrePreferidoId);
    let cofreId = (prefId && elegiveis.some((v) => txt(v.id) === prefId)) ? prefId : txt(elegiveis[0].id);
    const cofreAtual = () => elegiveis.find((v) => txt(v.id) === cofreId) || elegiveis[0];
    const ehProtonAtual = () => txt(cofreAtual().provedor) === 'proton_pass';

    const seg = campoSegredo('Valor / segredo (no Proton Pass cria o item automaticamente)');
    const refInp = h('input.campo.mono', { type: 'text', autocomplete: 'off', maxlength: '512', placeholder: 'Opcional: pass://Cofre/Item/password para vincular item já existente', 'aria-label': 'Referência Proton Pass (opcional)', 'data-campo': 'referencia-proton' });
    let modoUso = 'intermediado';
    const camposForm = criarBlocoCamposDeclarados(ehProtonAtual);
    const slotValorNova = h('div', seg.el);
    const sincronizarCamposNova = () => {
      const defs = resolverCamposFormChave(null, modoUso);
      const sobra = camposForm.renderizar(defs, seg.input.value || refInp.value);
      if (defs.length > 0) {
        limpar(slotValorNova, camposForm.caixa);
      } else {
        if (sobra && !seg.input.value) seg.input.value = sobra;
        limpar(slotValorNova, seg.el);
      }
    };
    const { btBuscarProton, caixaProtonLista } = criarSeletorProtonPass({
      obterCofreId: () => cofreId,
      acaoBotao: 'buscar-itens-proton',
      aoAplicar: ({ item: it, campo: campoSel, referencia }) => {
        if (!nomeInp.value.trim()) nomeInp.value = sugerirNomeChave(it.titulo);
        if (txt(it.tipo) === 'login' && modoUso !== 'senha') {
          modoUso = 'senha';
          selModo.value = 'senha';
          avisoProc.hidden = true;
          sincronizarCamposNova();
        }
        if (camposForm.ativo()) {
          const preenchidos = camposForm.aplicarProton(it, campoSel);
          avisar(`Campos vinculados do Proton Pass (${txt(it.titulo)}: ${preenchidos.join(', ')}).`);
        } else {
          refInp.value = referencia;
          avisar(`Referência preenchida (${txt(it.titulo)} · ${campoSel}).`);
        }
        const origens = parsearAlvosTexto(lista(it.urls).join(', ')).filter((u) => u.startsWith('https://'));
        if (origens.length && !alvosInp.value.trim()) alvosInp.value = origens.join(', ');
      },
    });
    const blocoRefProton = h('div', { hidden: !ehProtonAtual() },
      h('label.rotulo', 'Ou vincular referência Proton Pass existente (opcional)', refInp),
      h('div.acoes', btBuscarProton),
      caixaProtonLista,
    );
    const atualizarModoCofre = () => {
      const p = ehProtonAtual();
      blocoRefProton.hidden = !p;
      if (!p) caixaProtonLista.hidden = true;
    };
    atualizarModoCofre();

    const selCofre = seletor('Cofre de destino', elegiveis.map((v) => {
      const nomeC = txt(v.nome, txt(v.id));
      const prov = txt(v.provedor) === 'proton_pass' && !/proton/i.test(nomeC) ? 'Proton Pass · ' : '';
      const pref = prefId && txt(v.id) === prefId ? ' · Preferido' : '';
      return [txt(v.id), `${nomeC} (${prov}${ESCOPO_COFRE[txt(v.escopo)] || txt(v.escopo)}${pref})`];
    }), cofreId, {
      'aria-label': 'Cofre de destino',
      on: {
        change: (e) => {
          cofreId = e.target.value;
          atualizarModoCofre();
        },
      },
    });
    const servInp = h('input.campo', { type: 'text', autocomplete: 'off', maxlength: '80', placeholder: 'Ex.: openai, stripe, instagram', 'aria-label': 'Serviço (opcional)' });
    const finInp = h('input.campo', { type: 'text', autocomplete: 'off', maxlength: '240', placeholder: 'Uso da chave (opcional)', 'aria-label': 'Finalidade (opcional)' });
    const alvosInp = h('input.campo.mono', { type: 'text', autocomplete: 'off', maxlength: '600', placeholder: 'Ex.: origem https do site ou conector:slug (separados por vírgula)', 'aria-label': 'Origens / alvos permitidos (opcional)', 'data-campo': 'alvos-chave' });
    const avisoProc = h('p.alerta', { hidden: true, 'data-aviso-processo': '1' }, AVISO_MODO_PROCESSO);
    const selModo = seletor('Modo de uso', Object.entries(MODOS_CHAVE).map(([k, v]) => [k, v.rotulo]), modoUso, {
      'data-campo': 'modo-chave',
      on: {
        change: (e) => {
          modoUso = e.target.value;
          avisoProc.hidden = modoUso !== 'processo';
          sincronizarCamposNova();
        },
      },
    });
    dialogoForm({
      titulo: 'Adicionar chave no cofre',
      rotuloOk: 'Guardar chave',
      corpo: [
        h('p.apoio', 'O segredo (e usuário/2FA quando for login de site) entra cifrado por HKDF e nunca volta na tela nem no chat.'),
        h('label.rotulo', 'Nome', nomeInp),
        h('label.rotulo', 'Cofre', selCofre),
        h('label.rotulo', 'Modo de uso', selModo),
        avisoProc,
        slotValorNova,
        blocoRefProton,
        h('label.rotulo', 'Alvos permitidos (origens https:// ou conector:slug)', alvosInp),
        h('label.rotulo', 'Serviço', servInp),
        h('label.rotulo', 'Finalidade', finInp),
      ],
      enviar: async () => {
        const nome = nomeInp.value.trim().toUpperCase();
        if (!nome) throw 'Informe o nome da chave.';
        const alvoCofre = cofreAtual();
        const ehProton = txt(alvoCofre.provedor) === 'proton_pass';
        let valor = '';
        let camposEnviar = null;
        if (camposForm.ativo()) {
          const col = camposForm.coletarValidar();
          if (col.erro) throw col.erro;
          valor = col.valor;
          camposEnviar = col.campos;
        } else {
          const refVal = ehProton ? refInp.value.trim() : '';
          if (ehProton) {
            if (refVal && !refVal.startsWith('pass://')) throw 'Referência Proton Pass deve começar com pass://<Cofre>/<Item>/<Campo> (ou deixe em branco e preencha o segredo acima).';
            if (!refVal && !seg.input.value.trim()) throw 'Informe o valor secreto para criar no Proton Pass ou preencha uma referência pass://…';
          } else if (!seg.input.value) {
            throw 'Informe o valor da chave.';
          }
          valor = refVal || seg.input.value;
        }
        const escopo = txt(alvoCofre.escopo, 'time');
        const dono_ou_app_id = escopo === 'pessoal'
          ? txt(estado.eu && estado.eu.pessoa)
          : (escopo === 'restrito' ? txt(alvoCofre.id) : null);
        const alvos = parsearAlvosTexto(alvosInp.value);
        const spec = MODOS_CHAVE[modoUso] || MODOS_CHAVE.intermediado;
        const temModelo = modoUso !== 'intermediado' || alvos.length > 0;
        const alvoDesafio = temModelo
          ? { nome, escopo, cofre_id: txt(alvoCofre.id), dono_ou_app_id: dono_ou_app_id || null, tipo: spec.tipo, uso: spec.uso, alvos }
          : { nome, escopo, cofre_id: txt(alvoCofre.id), dono_ou_app_id: dono_ou_app_id || null };
        const desafio = await desafioCofre(escopo, 'conexoes.chaves.criar', alvoDesafio, this.obter);
        if (!desafio) return false;
        if (!camposForm.ativo() && (!ehProton || !refInp.value.trim())) valor = seg.lerEZerar();
        else camposForm.zerar();
        const servico = servInp.value.trim();
        const finalidade = finInp.value.trim();
        await mudar('POST', '/api/v1/conexoes/chaves', {
          nome,
          escopo,
          cofre_id: txt(alvoCofre.id),
          ...(dono_ou_app_id ? { dono_ou_app_id } : {}),
          valor,
          ...(camposEnviar ? { campos: camposEnviar } : {}),
          ...(temModelo ? { tipo: spec.tipo, uso: spec.uso, alvos } : {}),
          ...(servico ? { servico } : {}),
          ...(finalidade ? { finalidade } : {}),
          desafio_id: desafio,
        });
        avisar(modoUso === 'processo' ? `${nome} guardada no cofre em modo processo.` : `${nome} guardada no cofre.`);
        this.rec.carregar(true);
      },
    });
  }

  /**
   * Pedido de chave (c5_cofres.rs guardar_pedido): o cofre de destino é um da lista real
   * (/conexoes/cofres, pelo id opaco), o corpo leva `cofre_id`, e o tipo de desafio vem do pedido:
   * sem app, reautenticação do titular; com app, Nível 3. Aplica campos, tipo, uso e alvos em 1
   * única confirmação quando definidos.
   */
  cartaoPedido(p, cofres = [], cofrePreferidoId = '') {
    const listaCofres = lista(cofres).filter((v) => txt(v.id));
    const opcoes = listaCofres.map((v) => [txt(v.id), txt(v.nome, txt(v.id))]);
    const sugerido = opcoes.find(([id]) => id === txt(p.cofre_sugerido_id || p.cofre_sugerido));
    const preferido = !sugerido && cofrePreferidoId ? opcoes.find(([id]) => id === txt(cofrePreferidoId)) : null;
    let cofre = sugerido ? sugerido[0] : (preferido ? preferido[0] : (opcoes[0] ? opcoes[0][0] : ''));
    const cofreObj = () => listaCofres.find((v) => txt(v.id) === cofre) || null;
    const ehProtonAtual = () => Boolean(cofreObj() && txt(cofreObj().provedor) === 'proton_pass');
    const tipoDesafioAtual = () => (
      p.app_slug || (cofreObj() && txt(cofreObj().escopo) !== 'pessoal')
        ? 'admin_nivel3'
        : 'titular_reauth'
    );
    const seg = campoSegredo(`Valor de ${txt(p.nome)} (ou pass://… no Proton Pass)`);
    const alvosSug = extrairAlvosPedidoChave(p);
    let modoUso = detectarModoPedidoChave(p);
    const camposForm = criarBlocoCamposDeclarados(ehProtonAtual);
    const slotValorPedido = h('div', seg.el);
    const sincronizarCamposPedido = () => {
      const defs = resolverCamposFormChave(p, modoUso);
      const sobra = camposForm.renderizar(defs, seg.input.value);
      if (defs.length > 0) {
        limpar(slotValorPedido, camposForm.caixa);
      } else {
        if (sobra && !seg.input.value) seg.input.value = sobra;
        limpar(slotValorPedido, seg.el);
      }
    };
    const avisoProc = h('p.alerta', { hidden: modoUso !== 'processo', 'data-aviso-processo-pedido': '1' }, AVISO_MODO_PROCESSO);
    const selModo = seletor('Modo de uso', Object.entries(MODOS_CHAVE).map(([k, v]) => [k, v.rotulo]), modoUso, {
      'data-campo': 'pedido-modo-chave',
      on: {
        change: (e) => {
          modoUso = e.target.value;
          avisoProc.hidden = modoUso !== 'processo';
          sincronizarCamposPedido();
        },
      },
    });
    sincronizarCamposPedido();
    const alvosInp = h('input.campo.mono', {
      type: 'text',
      value: alvosSug.join(', '),
      autocomplete: 'off',
      maxlength: '600',
      placeholder: 'Ex.: origem https://… ou conector:slug (opcional)',
      'aria-label': 'Alvos permitidos (opcional)',
      'data-campo': 'pedido-alvos-chave',
    });
    const { btBuscarProton, caixaProtonLista } = criarSeletorProtonPass({
      obterCofreId: () => cofre,
      termosIniciais: sugerirTermosFiltroPedido(p, alvosSug),
      acaoBotao: 'buscar-itens-proton-pedido',
      aoAplicar: ({ item: it, campo: campoSel, referencia }) => {
        if (txt(it.tipo) === 'login' && modoUso !== 'senha') {
          modoUso = 'senha';
          selModo.value = 'senha';
          avisoProc.hidden = true;
          sincronizarCamposPedido();
        }
        if (camposForm.ativo()) {
          const preenchidos = camposForm.aplicarProton(it, campoSel);
          avisar(`Campos vinculados do Proton Pass (${txt(it.titulo)}: ${preenchidos.join(', ')}).`);
        } else {
          seg.input.value = referencia;
          seg.input.type = 'text';
          seg.input.setAttribute('type', 'text');
          avisar(`Referência preenchida (${txt(it.titulo)} · ${campoSel}).`);
        }
        const origens = parsearAlvosTexto(lista(it.urls).join(', ')).filter((u) => u.startsWith('https://'));
        if (origens.length && !alvosInp.value.trim()) alvosInp.value = origens.join(', ');
      },
    });
    const blocoProton = h('div', { hidden: !ehProtonAtual(), 'data-proton-pedido': '1' },
      h('div.acoes', btBuscarProton),
      caixaProtonLista);
    const obter = this.obter || obterDesafio;
    return h('article.cartao.orq-card.n4t-pedido', { 'data-pedido-chave': txt(p.id) },
      quemPediu(p),
      h('p', 'Precisa da chave ', h('code', seguro(p.nome)), p.pra ? [' para ', seguro(p.pra)] : null, '.'),
      lista(p.quem_le).length ? h('div.orq-card-meta', 'Quem vai poder ler: ', pilhaAgentes(p.quem_le)) : null,
      souPessoa() ? h('div.form-grade',
        slotValorPedido,
        blocoProton,
        opcoes.length
          ? h('label.rotulo', 'Guardar no cofre', segmentos('Cofre de destino', opcoes, cofre, (v) => {
            cofre = v;
            const ehP = ehProtonAtual();
            blocoProton.hidden = !ehP;
            if (!ehP) caixaProtonLista.hidden = true;
          }, 'cofre-destino'))
          : h('p.apoio', 'Nenhum cofre disponível. Conecte um cofre antes de guardar.'),
        h('label.rotulo', 'Modo de uso', selModo),
        avisoProc,
        h('label.rotulo', 'Alvos permitidos (origens https:// ou conector:slug)', alvosInp),
        h('div.acoes',
          botao('Guardar no cofre', { classe: 'primario pequeno', icone: 'cadeado', 'data-acao': 'guardar-chave' }, async () => {
            if (!cofre) { avisar('Escolha um cofre.', true); return; }
            let valor = '';
            let camposEnviar = null;
            if (camposForm.ativo()) {
              const col = camposForm.coletarValidar();
              if (col.erro) { avisar(col.erro, true); return; }
              valor = col.valor;
              camposEnviar = col.campos;
            } else {
              if (!seg.input.value.trim()) { avisar('Informe o valor ou selecione um item do Proton Pass.', true); return; }
              valor = seg.input.value;
            }
            const alvos = parsearAlvosTexto(alvosInp.value);
            const spec = MODOS_CHAVE[modoUso] || MODOS_CHAVE.intermediado;
            const temModelo = modoUso !== 'intermediado' || alvos.length > 0;
            const alvoDesafio = temModelo
              ? { pedido_id: txt(p.id), cofre_id: cofre, tipo: spec.tipo, uso: spec.uso, alvos }
              : { pedido_id: txt(p.id), cofre_id: cofre };
            const desafio = await obter(tipoDesafioAtual(), { acao_codigo: 'conexoes.chaves.pedidos.guardar', alvo: alvoDesafio });
            if (!desafio) return;
            if (camposForm.ativo()) camposForm.zerar();
            else valor = seg.lerEZerar();
            if (!valor) { avisar('Informe o valor ou selecione um item do Proton Pass.', true); return; }
            try {
              await mudar('POST', `/api/v1/conexoes/chaves/pedidos/${enc(p.id)}/guardar`, {
                valor,
                ...(camposEnviar ? { campos: camposEnviar } : {}),
                cofre_id: cofre,
                ...(temModelo ? { tipo: spec.tipo, uso: spec.uso, alvos } : {}),
                desafio_id: desafio,
              });
              avisar(`${txt(p.nome)} guardada. O agente recebe só a confirmação do nome.`);
              this.rec.carregar(true);
            } catch (e) { avisar(textoErro(e), true); }
          }),
          botao('Agora não', { classe: 'fantasma pequeno', 'data-acao': 'dispensar-chave' }, async () => {
            try { await mudar('POST', `/api/v1/conexoes/chaves/pedidos/${enc(p.id)}/dispensar`, {}); this.rec.carregar(true); } catch (e) { avisar(textoErro(e), true); }
          }),
        ),
      ) : null,
    );
  }

  /**
   * Cartão de chave pela projeção do servidor (ChaveMetadados, c5/repositorio.rs): `cofre_id`
   * (o nome vem da lista de cofres), `expira_em` e `rotacionado_em` em segundos. A lista de agentes
   * que usam a chave ainda não vem do servidor: sem ela, o cartão não mostra "Onde é usada".
   */
  cartaoChave(c, cofres = []) {
    const nome = txt(c.nome);
    const temAgentes = Array.isArray(c.agentes);
    const agentes = lista(c.agentes);
    const cofre = lista(cofres).find((v) => txt(v.id) === txt(c.cofre_id));
    const expira = Number(c.expira_em);
    const venceLogo = c.expira_em != null && Number.isFinite(expira) && expira * 1000 - Date.now() < 14 * 86400000;
    const textoApagar = temAgentes
      ? `${agentes.length} agente(s) dependem dela e vão parar de conseguir usá-la.`
      : 'Quem usa esta chave para de conseguir usá-la na hora.';
    return h('article.cartao.orq-card.n4t-chave', { 'data-chave': nome, 'data-destaque': this.destaque === nome ? '1' : undefined },
      h('div.orq-card-cab', h('strong.mono', seguro(nome)), h('span.mono.apoio', txt(c.sufixo_mascarado, '••••')),
        h('span.selo', { 'data-uso-chave': txt(c.uso) || 'intermediado' }, rotuloUsoChave(c)),
        c.tipo_valor === 'referencia_externa' ? h('span.selo', { 'data-ref-externa': '1' }, 'Ref. externa') : null,
        h('span.selo', { 'data-cofre-chave': txt(c.cofre_id) }, cofre ? seguro(cofre.nome) : 'Cofre não listado')),
      lista(c.campos).length ? h('p.apoio', { 'data-campos-chave': '1' }, `Campos: ${lista(c.campos).map((x) => txt(x && x.chave)).filter(Boolean).join(', ')}`) : null,
      lista(c.alvos).length ? h('p.apoio.mono', `Alvos: ${lista(c.alvos).join(', ')}`) : null,
      venceLogo ? h('p.alerta', { 'data-vence': '1' }, expira * 1000 < Date.now() ? 'Venceu em ' : 'Vence em ', quando(expira), '.') : null,
      h('div.orq-card-meta', temAgentes ? pilhaAgentes(agentes) : null, h('span', 'Trocada em ', quando(c.rotacionado_em))),
      souPessoa() ? h('div.acoes',
        this.botaoTrocar(c),
        this.botaoModelo(c),
        temAgentes ? botao('Onde é usada', { classe: 'pequeno', 'data-acao': 'onde-chave' }, () => this.onde(c)) : null,
        this.botaoMover(c, cofres),
        botao('Copiar nome', { classe: 'pequeno', icone: 'copiar', 'data-acao': 'copiar-nome-chave' }, () => copiarTexto(nome, avisar)),
        botao('Apagar', { classe: 'perigo pequeno', icone: 'lixeira', 'data-acao': 'apagar-chave' }, async () => {
          const ok = await confirmarDestrutivo({ titulo: `Apagar ${nome}?`, texto: textoApagar, rotuloOk: 'Apagar chave', digitar: nome });
          if (!ok) return;
          // api-v1.schema.json: `DELETE /conexoes/chaves/{id}` só com `desafio_id`. c5_cofres.rs
          // remover_chave: prova pelo escopo da chave (pessoal → titular, senão Nível 3), alvo `{ chave_id }`.
          const id = txt(c.id);
          if (!id) { avisar('Esta chave veio sem id; recarregue a lista.', true); return; }
          const desafio = await desafioCofre(txt(c.escopo), 'conexoes.chaves.remover', { chave_id: id }, this.obter);
          if (!desafio) return;
          try { await mudar('DELETE', `/api/v1/conexoes/chaves/${enc(id)}`, { desafio_id: desafio }); this.rec.carregar(true); } catch (e) { avisar(textoErro(e), true); }
        }),
      ) : null,
    );
  }

  /** Alterar o modo de uso da chave (`PUT /conexoes/chaves/{id}/modelo`): dono na pessoal, Nível 3 nas demais. */
  botaoModelo(c) {
    if (!souPessoa()) return null;
    if (txt(c.escopo) !== 'pessoal' && !souAdminPessoa()) return null;
    if (txt(c.tipo) === 'oauth') return null;
    return botao('Modo de uso', { classe: 'pequeno', 'data-acao': 'modelo-chave' }, () => this.editarModelo(c));
  }

  editarModelo(c) {
    const id = txt(c.id);
    const nome = txt(c.nome);
    if (!id) { avisar('Esta chave veio sem id; recarregue a lista.', true); return; }
    let modo = modoAtualChave(c);
    const avisoProc = h('p.alerta', { hidden: modo !== 'processo', 'data-aviso-processo': '1' }, AVISO_MODO_PROCESSO);
    const alvosInp = h('input.campo.mono', {
      type: 'text',
      autocomplete: 'off',
      maxlength: '600',
      value: normalizarAlvosChave(c.alvos).join(', '),
      placeholder: 'Ex.: origem https do site ou conector:slug (separados por vírgula)',
      'aria-label': 'Origens / alvos permitidos',
      'data-campo': 'alvos-chave',
    });
    const sel = seletor('Modo de uso', Object.entries(MODOS_CHAVE).map(([k, v]) => [k, v.rotulo]), modo, {
      'data-campo': 'modo-chave',
      on: {
        change: (e) => {
          modo = e.target.value;
          avisoProc.hidden = modo !== 'processo';
        },
      },
    });
    dialogoForm({
      titulo: `Modo de uso · ${nome}`,
      rotuloOk: 'Aplicar modo',
      corpo: [
        h('p.apoio', 'Define se a chave fica só no servidor (orq.http ou preenchimento de senha no navegador) ou se pode ser entregue a comandos/CLIs autorizados nos nós.'),
        h('label.rotulo', 'Modo de uso', sel),
        h('label.rotulo', 'Alvos permitidos (origens https:// ou conector:slug)', alvosInp),
        avisoProc,
      ],
      enviar: async () => {
        const spec = MODOS_CHAVE[modo] || MODOS_CHAVE.intermediado;
        const alvos = parsearAlvosTexto(alvosInp.value);
        const areaId = txt(c.area_id) || null;
        const alvo = { chave_id: id, tipo: spec.tipo, uso: spec.uso, alvos, area_id: areaId };
        const desafio = await desafioCofre(txt(c.escopo), 'conexoes.chaves.modelo', alvo, this.obter);
        if (!desafio) return false;
        await mudar('PUT', `/api/v1/conexoes/chaves/${enc(id)}/modelo`, {
          tipo: spec.tipo,
          uso: spec.uso,
          alvos,
          area_id: areaId,
          desafio_id: desafio,
        });
        avisar(`${nome}: modo atualizado para ${modo === 'processo' ? 'processo' : spec.tipo}.`);
        this.rec.carregar(true);
      },
    });
  }

  /** Sem destino possível (só um cofre, ou membro sem outro cofre pessoal), o botão nem aparece. */
  botaoMover(c, cofres) {
    if (txt(c.escopo) !== 'pessoal' && !souAdminPessoa()) return null;
    if (c.tipo_valor === 'referencia_externa') return botaoForaDeOnda('Mover de cofre', { acao: 'mover-chave', nome: 'chave_mover_externa', motivo: MOTIVO_COFRE_EXTERNO });
    const destinos = destinosMover(c, cofres, souAdminPessoa());
    if (!destinos.length) return null;
    return botao('Mover de cofre', { classe: 'pequeno', 'data-acao': 'mover-chave' }, () => this.mover(c, destinos));
  }

  /**
   * Mover (c5_cofres.rs `atualizar_chave` → `mover_chave`): `PUT /conexoes/chaves/{id}` com
   * `{ cofre_id, etag_base, ampliar_acesso, desafio_id }`. Prova: titular se a chave e o destino são
   * pessoais, senão Nível 3 de administrador; ação `conexoes.chaves.mover`, alvo
   * `{ chave_id, cofre_origem_id, cofre_destino_id, ampliar_acesso }`. Se no destino a chave fica
   * legível por quem não a lia, o servidor devolve 409 `chave.mover_amplia_acesso` até a caixa ser marcada.
   */
  mover(c, destinos) {
    const id = txt(c.id);
    const nome = txt(c.nome);
    if (!id || !txt(c.etag)) { avisar('Esta chave veio incompleta; recarregue a lista.', true); return; }
    const opcoes = destinos.map((v) => [txt(v.id), `${txt(v.nome, txt(v.id))} (${ESCOPO_COFRE[txt(v.escopo)] || txt(v.escopo)})`]);
    const sel = seletor('Cofre de destino', opcoes, opcoes[0][0], { 'data-campo': 'cofre-destino' });
    const ampliar = h('input', { type: 'checkbox', 'aria-label': 'Aceito que mais gente passe a ler esta chave', 'data-campo': 'ampliar-acesso' });
    dialogoForm({
      titulo: `Mover ${nome}`,
      rotuloOk: 'Mover',
      corpo: [
        h('p.apoio', 'O valor sai do cofre atual e vai cifrado para o outro, sem passar pela tela.'),
        h('label.rotulo', 'Cofre de destino', sel),
        h('label.n4t-check', ampliar, ' Aceito que mais gente passe a ler esta chave no cofre novo'),
      ],
      enviar: async () => {
        const destino = destinos.find((v) => txt(v.id) === sel.value);
        if (!destino) throw 'Escolha o cofre de destino.';
        const ampliarAcesso = !!ampliar.checked;
        const alvo = { chave_id: id, cofre_origem_id: txt(c.cofre_id), cofre_destino_id: txt(destino.id), ampliar_acesso: ampliarAcesso };
        const tipo = txt(c.escopo) === 'pessoal' && destino.escopo === 'pessoal' ? 'titular_reauth' : 'admin_nivel3';
        const desafio = await this.obter(tipo, { acao_codigo: 'conexoes.chaves.mover', alvo });
        if (!desafio) return false;
        try {
          await mudar('PUT', `/api/v1/conexoes/chaves/${enc(id)}`, { cofre_id: txt(destino.id), etag_base: txt(c.etag), ampliar_acesso: ampliarAcesso, desafio_id: desafio });
        } catch (e) {
          const cod = e && e.codigo;
          if (cod === 'chave.mover_amplia_acesso') throw 'No cofre escolhido, mais gente passa a ler esta chave. Marque a caixa para confirmar.';
          if (cod === 'chave.cofre_incompativel') throw 'Esse cofre não aceita esta chave.';
          if (e && e.status === 409) this.rec.carregar(true);
          throw e;
        }
        avisar(`${nome} foi para ${txt(destino.nome, 'o outro cofre')}.`);
        this.rec.carregar(true);
      },
    });
  }

  /**
   * Trocar o valor (c5_cofres.rs `atualizar_chave` → `trocar_valor_chave`): `PUT /conexoes/chaves/{id}`
   * com `{ valor, etag_base, desafio_id }`. Prova pelo escopo (pessoal → titular, senão Nível 3 de
   * administrador), ação `conexoes.chaves.trocar`, alvo `{ chave_id }` (nunca o valor). Chave do time,
   * restrita ou de app só administrador troca (403 `acesso.requer_nivel3_admin`): o botão nem aparece.
   * Chave de cofre externo (`tipo_valor: referencia_externa`) dá 501: fica desligado com o motivo.
   */
  botaoTrocar(c) {
    if (txt(c.escopo) !== 'pessoal' && !souAdminPessoa()) return null;
    if (c.tipo_valor === 'referencia_externa') return botaoForaDeOnda('Trocar', { acao: 'trocar-chave', nome: 'chave_trocar_externa', motivo: MOTIVO_COFRE_EXTERNO });
    return botao('Trocar', { classe: 'pequeno', 'data-acao': 'trocar-chave' }, () => this.trocar(c));
  }

  trocar(c) {
    const id = txt(c.id);
    const nome = txt(c.nome);
    if (!id || !txt(c.etag)) { avisar('Esta chave veio incompleta; recarregue a lista.', true); return; }
    const seg = campoSegredo(`Valor novo de ${nome}`);
    dialogoForm({
      titulo: `Trocar ${nome}`,
      rotuloOk: 'Trocar valor',
      corpo: [h('p.apoio', 'O valor novo vai direto para o cofre e substitui o atual. Quem usa a chave passa a ler o novo; o valor nunca volta para a tela.'), seg.el],
      enviar: async () => {
        if (!seg.input.value) throw 'Informe o valor novo.';
        const desafio = await desafioCofre(txt(c.escopo), 'conexoes.chaves.trocar', { chave_id: id }, this.obter);
        if (!desafio) return false;
        const valor = seg.lerEZerar();
        try {
          await mudar('PUT', `/api/v1/conexoes/chaves/${enc(id)}`, { valor, etag_base: txt(c.etag), desafio_id: desafio });
        } catch (e) {
          // 409 do CAS (etag) ou de quem depende da chave: a lista é relida para a próxima tentativa.
          if (e && e.status === 409) this.rec.carregar(true);
          throw e;
        }
        avisar(`${nome} trocada. A tela mostra só o fim do valor novo.`);
        this.rec.carregar(true);
      },
    });
  }

  onde(c) {
    const linhas = lista(c.agentes).map((a) => h('li.n4t-linha', { 'data-agente-chave': txt(a) },
      h('span', iniciais(a), ' ', seguro(`@${txt(a)}`)),
      botaoForaDeOnda('Revogar', { classe: 'perigo pequeno', acao: 'revogar-agente-chave', nome: 'chave_revogar_agente', motivo: MOTIVO_EM_BREVE })));
    dialogoForm({ titulo: `Onde ${txt(c.nome)} é usada`, rotuloOk: 'Fechar', corpo: [linhas.length ? h('ul.lista', linhas) : h('p.apoio', 'Nenhum agente usa esta chave.')], enviar: async () => true });
  }

  /**
   * `POST /conexoes/cofres` (c5_cofres.rs `CorpoCriarCofre`, deny_unknown_fields):
   * `{ nome, provedor, escopo, lista_acesso, desafio_id }`. Só `local_hkdf` grava; Proton Pass e
   * 1Password dão 501 no Rust, então ficam fora de onda. Escopo pessoal pede o titular, o resto
   * Nível 3; alvo `{ nome (aparado), provedor, escopo, lista_acesso }`. `restrito` exige escolher
   * quem acessa, que a tela ainda não tem: só pessoal e time.
   */
  conectarCofre() {
    const nome = h('input.campo', { type: 'text', autocomplete: 'off', maxlength: '64', 'aria-label': 'Nome do cofre' });
    let escopo = 'time';
    const abrirExterno = (provedor) => {
      const n = nome.value.trim();
      dlg.close();
      this.abrirCofreExterno(provedor, n);
    };
    const dlg = dialogoForm({
      titulo: 'Conectar ou criar cofre',
      rotuloOk: 'Criar cofre',
      rotuloEnviando: 'Criando cofre…',
      corpo: [h('label.rotulo', 'Nome', nome),
        h('label.rotulo', 'Quem usa', segmentos('Escopo do cofre', [['time', 'Time'], ['pessoal', 'Só eu']], escopo, (v) => { escopo = v; }, 'escopo-cofre')),
        h('p.apoio', 'Crie um cofre local HKDF ou conecte um provedor externo (a credencial vai cifrada por HKDF):'),
        h('div.acoes',
          botao('Proton Pass', { classe: 'pequeno', 'data-acao': 'cofre-proton-pass' }, () => abrirExterno('proton_pass')),
          botao('1Password', { classe: 'pequeno', 'data-acao': 'cofre-onepassword' }, () => abrirExterno('onepassword')),
          botao('LastPass', { classe: 'pequeno', 'data-acao': 'cofre-lastpass' }, () => abrirExterno('lastpass')),
          botao('Bitwarden', { classe: 'pequeno', 'data-acao': 'cofre-bitwarden' }, () => abrirExterno('bitwarden')),
        )],
      enviar: async () => {
        const n = nome.value.trim();
        if (!n) throw 'Informe o nome.';
        const corpo = { nome: n, provedor: 'local_hkdf', escopo, lista_acesso: [] };
        const desafio = await desafioCofre(escopo, 'conexoes.cofres.criar', corpo, this.obter);
        if (!desafio) throw 'Confirmação cancelada. O cofre não foi criado.';
        const res = await mudar('POST', '/api/v1/conexoes/cofres', { ...corpo, desafio_id: desafio });
        this.cofreRecenteId = txt(res && res.dados && res.dados.cofre && res.dados.cofre.id);
        this.avisoCofre = { tom: 'ok', texto: `Cofre "${n}" criado.` };
        avisar(`Cofre "${n}" criado.`);
        this.rec.carregar(true);
      },
    });
  }

  abrirCofreExterno(provedor, nomeInicial = '') {
    const rotulo = PROVEDOR[provedor] || provedor;
    const ehProton = provedor === 'proton_pass';
    const nome = h('input.campo', {
      type: 'text',
      autocomplete: 'off',
      maxlength: '64',
      value: nomeInicial,
      placeholder: `Ex.: ${rotulo} Produção`,
      'aria-label': 'Nome do cofre externo',
    });
    let escopo = 'time';
    const seg = campoSegredo(ehProton ? 'Personal Access Token (pst_…::…) ou texto completo do Proton Pass' : `Token / credencial (${rotulo})`);
    const patStatus = ehProton ? ligarExtracaoProton(seg) : null;
    const visInp = ehProton
      ? h('input.campo', { type: 'text', autocomplete: 'off', maxlength: '400', placeholder: 'Opcional: nomes dos cofres separados por vírgula (ex.: Agentes, Muse)', 'aria-label': 'Cofres visíveis (opcional)', 'data-campo': 'cofres-visiveis' })
      : null;
    dialogoForm({
      titulo: `Conectar ${rotulo}`,
      rotuloOk: 'Conectar cofre',
      rotuloEnviando: 'Conectando cofre…',
      corpo: [
        h('p.apoio', ehProton
          ? 'Cole o Personal Access Token (pst_…::…) ou o texto completo de instruções copiado do Proton Pass — o token é extraído automaticamente e cifrado em HKDF.'
          : `Guarda a credencial do CLI/token do ${rotulo} cifrada em HKDF para validar acesso deste servidor.`),
        h('label.rotulo', 'Nome', nome),
        h('label.rotulo', 'Quem usa', segmentos('Escopo do cofre externo', [['time', 'Time'], ['pessoal', 'Só eu']], escopo, (v) => { escopo = v; }, 'escopo-cofre-ext')),
        seg.el,
        patStatus,
        visInp ? h('label.rotulo', 'Cofres visíveis no Proton Pass (opcional)', visInp) : null,
      ],
      enviar: async () => {
        const n = String(nome.value || '').trim();
        if (!n) throw 'Informe o nome do cofre.';
        const segBruto = String(seg.input.value || '');
        if (!segBruto.trim()) throw 'Informe a credencial ou token.';
        if (ehProton) {
          const parsed = extrairPatProtonPass(segBruto);
          if (parsed.textoLongoSemToken || !parsed.token) {
            throw 'Nenhum token Proton Pass (pst_…::…) encontrado no texto colado. Cole o bloco completo com o PAT ou o token direto.';
          }
          if (parsed.extraido) seg.input.value = parsed.token;
        }
        const alvo = { nome: n, provedor, escopo, lista_acesso: [] };
        const desafio = await desafioCofre(escopo, 'conexoes.cofres.criar', alvo, this.obter);
        if (!desafio) throw 'Confirmação cancelada. O cofre não foi conectado.';
        const bruto = String(seg.lerEZerar() || '');
        const credencial = ehProton ? (extrairPatProtonPass(bruto).token || bruto.trim()) : bruto;
        const cofres_visiveis = visInp
          ? String(visInp.value || '').split(/[\n,;]+/).map((s) => s.trim()).filter(Boolean)
          : [];
        const res = await mudar('POST', '/api/v1/conexoes/cofres', {
          ...alvo,
          credencial,
          ...(cofres_visiveis.length ? { cofres_visiveis } : {}),
          desafio_id: desafio,
        });
        this.cofreRecenteId = txt(res && res.dados && res.dados.cofre && res.dados.cofre.id);
        this.avisoCofre = { tom: 'ok', texto: `${rotulo} "${n}" conectado. Clique em Testar para validar a autenticação real.` };
        avisar(`${rotulo} "${n}" conectado. Clique em Testar para validar a autenticação real.`);
        this.rec.carregar(true);
      },
    });
  }
}

