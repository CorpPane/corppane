// Estado em memória da aba, barramento simples, troca limpa de área (PS-C2)
// e acesso restrito a preferências não sensíveis no localStorage (PS-C4).
// Nada sensível é persistido: em 401/sair tudo da sessão é limpo (W-13, C-30, PS-C2).

const ouvintes = new Map();

export const CORES_AREA = ['neutro', 'azul', 'verde', 'ambar', 'coral', 'roxo', 'ciano', 'rosa'];
export const LARGURAS_LAT = ['240', '280', '320', '360', '420'];
export const ESTADOS_RAIL = ['aberta', 'recolhida'];
export const MODOS_LAT = ['fechado', 'arquivos', 'conversas'];
export const SPLITS_VALIDOS = ['20', '25', '30', '35', '40', '45', '50', '55', '60', '65', '70', '75', '80'];

const MAPA_COR_CLASSE = {
  'area-padrao': 'ambar',
  'area-ouro': 'ambar',
  'area-ambar': 'ambar',
  ouro: 'ambar',
  'area-azul': 'azul',
  'area-verde': 'verde',
  'area-violeta': 'roxo',
  'area-roxo': 'roxo',
  'area-laranja': 'coral',
  'area-coral': 'coral',
  laranja: 'coral',
  'area-rosa': 'rosa',
  'area-ciano': 'ciano',
  'area-cinza': 'neutro',
  'area-ardosia': 'neutro',
  'area-neutro': 'neutro',
  ardosia: 'neutro',
};

export function normalizarCorArea(valor) {
  const v = String(valor || '').trim().toLowerCase();
  if (CORES_AREA.includes(v)) return v;
  if (Object.prototype.hasOwnProperty.call(MAPA_COR_CLASSE, v)) return MAPA_COR_CLASSE[v];
  return 'ambar';
}

export function validarLista(valor, lista, padrao) {
  const s = String(valor ?? '').trim();
  return lista.includes(s) ? s : padrao;
}

const CHAVES_EXATAS = new Set([
  'portal.tema',
  'portal.aparencia',
  'portal.chatLarg',
  'nucleo.rail',
  'nucleo.lat',
  'nucleo.latW',
  'portal.vistaConversa',
  'portal.ocultarEmails',
]);
const RE_CHAVE_ABAS = /^nucleo\.abas\.v1\.[a-z0-9._-]{1,64}\.[a-z0-9-]{1,31}$/;
const RE_CHAVE_PASTAS = /^portal\.pastas\.v1\.[a-z0-9._-]{1,64}\.[a-z0-9-]{1,31}$/;
const RE_CHAVE_CONV_PREFS = /^nucleo\.conv\.v1\.[a-z0-9._-]{1,64}\.[a-z0-9-]{1,31}$/;
const RE_CHAVE_ESPACOS = /^nucleo\.espacos\.v1\.[a-z0-9._-]{1,64}\.[a-z0-9-]{1,31}$/;
/** Prefixos que o sair e o 401 apagam (a antiga `portal.pastas`, global, entra junto). */
const PREFIXOS_SESSAO = ['nucleo.abas.v1.', 'nucleo.conv.v1.', 'nucleo.espacos.v1.', 'portal.pastas'];

export function chavePrefPermitida(chave) {
  return typeof chave === 'string' && (CHAVES_EXATAS.has(chave) || RE_CHAVE_ABAS.test(chave) || RE_CHAVE_PASTAS.test(chave) || RE_CHAVE_CONV_PREFS.test(chave) || RE_CHAVE_ESPACOS.test(chave));
}

function partePessoaArea(pessoa, area) {
  const p = String(pessoa || '').toLowerCase().replace(/[^a-z0-9._-]/g, '').slice(0, 64);
  const a = String(area || '').toLowerCase().replace(/[^a-z0-9-]/g, '').slice(0, 31);
  return p && a ? `${p}.${a}` : null;
}

export function chaveAbasArea(pessoa, area) {
  const pa = partePessoaArea(pessoa, area);
  if (!pa) return null;
  const k = `nucleo.abas.v1.${pa}`;
  return RE_CHAVE_ABAS.test(k) ? k : null;
}

export function chavePastasArea(pessoa, area) {
  const pa = partePessoaArea(pessoa, area);
  if (!pa) return null;
  const k = `portal.pastas.v1.${pa}`;
  return RE_CHAVE_PASTAS.test(k) ? k : null;
}

export function chaveConvPrefsArea(pessoa, area) {
  const pa = partePessoaArea(pessoa, area);
  if (!pa) return null;
  const k = `nucleo.conv.v1.${pa}`;
  return RE_CHAVE_CONV_PREFS.test(k) ? k : null;
}

export function chaveEspacosArea(pessoa, area) {
  const pa = partePessoaArea(pessoa, area);
  if (!pa) return null;
  const k = `nucleo.espacos.v1.${pa}`;
  return RE_CHAVE_ESPACOS.test(k) ? k : null;
}

export function lerPref(chave) {
  if (!chavePrefPermitida(chave)) return null;
  try {
    return typeof localStorage !== 'undefined' ? localStorage.getItem(chave) : null;
  } catch {
    return null;
  }
}

export function salvarPref(chave, valor) {
  if (!chavePrefPermitida(chave)) return false;
  try {
    if (typeof localStorage !== 'undefined') localStorage.setItem(chave, String(valor));
    return true;
  } catch {
    return false;
  }
}

export function removerPref(chave) {
  if (!chavePrefPermitida(chave)) return;
  try {
    if (typeof localStorage !== 'undefined') localStorage.removeItem(chave);
  } catch {
  }
}

/**
 * PS-C2 / W-95: no sair ou 401 apaga o que é da pessoa (abas e pastas lembradas por área).
 * Ficam só as preferências visuais da aba (tema, largura do chat, rail e painel lateral).
 */
export function limparArmazenamentoSessao() {
  try {
    if (typeof localStorage === 'undefined') return;
    const apagar = [];
    for (let i = 0; i < localStorage.length; i++) {
      const k = localStorage.key(i);
      if (k && PREFIXOS_SESSAO.some((p) => k.startsWith(p))) apagar.push(k);
    }
    for (const k of apagar) localStorage.removeItem(k);
  } catch {
  }
}

export function ouvir(topico, fn) {
  if (!ouvintes.has(topico)) ouvintes.set(topico, new Set());
  ouvintes.get(topico).add(fn);
  return () => ouvintes.get(topico).delete(fn);
}

export function emitir(topico, dados) {
  const s = ouvintes.get(topico);
  if (!s) return;
  for (const fn of [...s]) {
    try {
      fn(dados);
    } catch (e) {
      if (typeof reportError === 'function') reportError(e);
    }
  }
}

function novoControlador() {
  return typeof AbortController === 'function' ? new AbortController() : null;
}

export const estado = {
  eu: null, // { pessoa, nome, papel, modo_auth, tipo_ator, escopo_acesso, capacidades }
  areaAtiva: 'trabalho',
  areas: [], // [{ id, nome, cor, arquivada, pendencias, somente_leitura, descricao, etag }]
  geracaoArea: 1,
  controladorArea: novoControlador(),
  blobsAtivos: new Set(),
  sessoes: new Map(), // sessao → item da projeção (C-19)
  sessoesSituacao: 'carregando', // 'carregando' | 'ok' | 'erro'
  sessoesErro: null,
  permissoes: new Map(), // pedido → registro
  permissoesSituacao: 'carregando',
  permissoesErro: null,
  nos: [],
  nosSituacao: 'carregando',
  nosErro: null,
  pareamentos: [],
  codigoPareamento: null,
  sessaoAberta: null,
  vista: 'caixa',
  subvista: {
    caixa: 'todos',
    ideias: 'empresa',
    porti: 'tudo',
    subir: 'esperando',
    conversas: 'todas',
    equipe: 'funcionarios',
    agenda: 'tarefas',
    conhecimento: 'drive',
    arquivos: 'vps',
    navegador: 'ativo',
    terminal: 'ativo',
    apps: 'apps',
    conexoes: 'servidores',
    config: 'conta',
  },
  orqEstado: null, // retorno de GET /api/orq/estado
  orqDisponivel: true,
  orqDuvidas: [],
  orqAvisos: [],
  apps: [], // catálogo dual
  appsFixados: [],
  origensAppsPermitidas: [], // lista fechada PS-C5
  telasApp: new Map(), // slug -> contexto opt-in CM-22.6
  maiorEventoGlobal: 0,
  cursorGlobal: '',
  equipesPendentes: new Map(),
  modoEquipeSessao: new Map(),
  conversasFixadas: new Set(),
  conversasNaoLidas: new Set(),
};

export function sinalAreaAtual() {
  if (!estado.controladorArea) estado.controladorArea = novoControlador();
  return estado.controladorArea ? estado.controladorArea.signal : undefined;
}

export function geracaoValida(ger, area) {
  return ger === estado.geracaoArea && (!area || area === estado.areaAtiva);
}

/** W-95: sem pessoa, nenhuma vista busca. */
export function logado() {
  return Boolean(estado.eu);
}

/** Resposta ainda vale: pessoa logada, mesma geração e (se dada) a mesma área ativa. */
export function aindaValido(ger, area) {
  return logado() && geracaoValida(ger, area);
}

/**
 * Vista montada e visível no palco (fora do #vistas-deposito, que fica [hidden]).
 * Vista escondida não busca nada (L-01): recarrega ao voltar.
 */
export function vistaVisivel(raiz) {
  if (!raiz || !raiz.isConnected) return false;
  if (raiz.hidden === true) return false;
  return !(typeof raiz.closest === 'function' && raiz.closest('[hidden]'));
}

/** Ms desde a época (backend N2) ou texto ISO → texto ISO; outro valor → ''. */
export function horaIso(v) {
  if (typeof v === 'number' && Number.isFinite(v) && v > 0) {
    const ms = v < 1e11 ? v * 1000 : v;
    const d = new Date(ms);
    return Number.isFinite(d.getTime()) ? d.toISOString() : '';
  }
  if (typeof v === 'string' && v.trim()) return v.trim();
  return '';
}

export function registrarBlob(url) {
  if (typeof url === 'string' && url.startsWith('blob:')) estado.blobsAtivos.add(url);
  return url;
}

export function revogarBlobs() {
  for (const u of estado.blobsAtivos) {
    try {
      if (typeof URL !== 'undefined' && typeof URL.revokeObjectURL === 'function') URL.revokeObjectURL(u);
    } catch {
    }
  }
  estado.blobsAtivos.clear();
}

/**
 * Normaliza a lista de áreas; sem `pendencias`, fica o de `anteriores`.
 * `caminho` só vem na resposta de admin e é mantido como veio.
 */
export function normalizarAreas(lista, areaAtiva, anteriores = []) {
  const arr = Array.isArray(lista) ? lista : [];
  const antes = new Map((Array.isArray(anteriores) ? anteriores : []).filter((a) => a && a.id).map((a) => [a.id, a]));
  const norm = arr
    .filter((a) => a && typeof a.id === 'string' && a.id.trim())
    .map((a) => {
      const id = a.id.trim();
      const temPend = a.pendencias !== undefined && a.pendencias !== null && Number.isFinite(Number(a.pendencias));
      const pendAntes = antes.has(id) ? Number(antes.get(id).pendencias) || 0 : 0;
      return {
        id,
        nome: String(a.nome || a.id).trim(),
        descricao: String(a.descricao || '').trim(),
        cor: normalizarCorArea(a.cor || a.cor_classe),
        arquivada: a.arquivada === true,
        pendencias: temPend ? Math.max(0, Number(a.pendencias)) : pendAntes,
        somente_leitura: a.somente_leitura === true,
        etag: a.etag || '',
        membros_qtd: Number.isFinite(Number(a.membros_qtd)) ? Number(a.membros_qtd) : null,
        origem: a.origem || '',
        caminho: typeof a.caminho === 'string' ? a.caminho : '',
      };
    });
  if (!norm.length) {
    const id = typeof areaAtiva === 'string' && areaAtiva.trim() ? areaAtiva.trim() : 'trabalho';
    norm.push({ id, nome: id === 'trabalho' ? 'Trabalho' : id, descricao: '', cor: 'ambar', arquivada: false, pendencias: 0, somente_leitura: false, etag: '', membros_qtd: null, origem: '', caminho: '' });
  }
  return norm;
}

export function areaAtual() {
  return estado.areas.find((a) => a.id === estado.areaAtiva) || estado.areas[0] || { id: estado.areaAtiva || 'trabalho', nome: 'Trabalho', cor: 'ambar', caminho: '', arquivada: false, pendencias: 0, somente_leitura: false };
}

function normCaminhoPasta(p) {
  const s = String(p || '').trim();
  if (!s) return '';
  if (/^[A-Za-z]:[\\/]/.test(s)) return s;
  const sem = s.replace(/\/+$/, '');
  return sem || '/';
}

function contextoAreaPastas(areaId = estado.areaAtiva, areasLista = estado.areas) {
  const lista = Array.isArray(areasLista) ? areasLista : [];
  const id = typeof areaId === 'string' && areaId.trim() ? areaId.trim() : (estado.areaAtiva || 'trabalho');
  const atual = lista.find((a) => a && a.id === id) || (id === estado.areaAtiva ? areaAtual() : null);
  const areaCam = atual && typeof atual.caminho === 'string' ? normCaminhoPasta(atual.caminho) : '';
  const outras = lista
    .filter((a) => a && a.id !== id && typeof a.caminho === 'string' && a.caminho.trim())
    .map((a) => normCaminhoPasta(a.caminho))
    .filter(Boolean);
  return { id, areaCam, outras };
}

function ehAncestralDaArea(pNorm, areaCam, areaId) {
  if (!pNorm || /^[A-Za-z]:[\\/]/.test(pNorm)) return false;
  if (areaCam) {
    if (pNorm === areaCam) return false;
    return areaCam.startsWith(pNorm === '/' ? '/' : `${pNorm}/`);
  }
  return Boolean(areaId && /^\/(?:srv|var|home|opt)\/.+\/areas$/i.test(pNorm));
}

function pertenceOutraArea(pNorm, outras) {
  return outras.some((o) => pNorm === o || pNorm.startsWith(`${o}/`));
}

/**
 * Verdadeiro quando a pasta salva/digitada cairia na regra PS-A1 (pasta-mãe de áreas
 * como `/srv/corppane/areas`, ou pasta pertencente a outra área).
 */
export function pastaInvalidaParaArea(pasta, areaId = estado.areaAtiva, areasLista = estado.areas) {
  const pNorm = normCaminhoPasta(pasta);
  if (!pNorm) return false;
  const { id, areaCam, outras } = contextoAreaPastas(areaId, areasLista);
  return pertenceOutraArea(pNorm, outras) || ehAncestralDaArea(pNorm, areaCam, id);
}

/**
 * Traduz `politica.pastas_permitidas` do nó para caminhos válidos dentro da área ativa.
 * Ex.: quando o nó libera a raiz das áreas (`/srv/corppane/areas`), substitui pelo
 * caminho real desta área (`/srv/corppane/areas/trabalho`) em vez de sugerir a raiz
 * que o servidor recusa com `PS-A1`.
 */
export function resolverPastasParaArea(pastasPermitidas, areaId = estado.areaAtiva, areasLista = estado.areas) {
  const { id, areaCam, outras } = contextoAreaPastas(areaId, areasLista);
  const brutas = Array.isArray(pastasPermitidas) ? pastasPermitidas.filter((p) => typeof p === 'string' && p.trim()) : [];
  const vistas = new Set();
  const saida = [];
  const add = (p) => {
    const k = normCaminhoPasta(p);
    if (!k || vistas.has(k)) return;
    vistas.add(k);
    saida.push(p);
  };
  for (const bruta of brutas) {
    const pNorm = normCaminhoPasta(bruta);
    if (!pNorm || pertenceOutraArea(pNorm, outras)) continue;
    if (ehAncestralDaArea(pNorm, areaCam, id)) {
      add(areaCam || `${pNorm}/${id}`);
    } else {
      add(bruta.trim());
    }
  }
  if (!saida.length && areaCam) add(areaCam);
  return saida;
}

const ROT_TIPO_PERFIL = {
  login_no_agente: 'assinatura',
  chave_api: 'chave de API',
  sem_conta: 'grátis',
};

const ROT_ESTADO_PERFIL = {
  pronto: 'pronto',
  autenticado: 'pronto',
  desconhecido: 'não conferido',
  expirado: 'login vencido',
  login_vencido: 'login vencido',
};

/** Rótulo legível de um perfil de credencial do nó (evita exibir `c10-ct_<hash>` cru). */
export function rotuloPerfilCredencial(p, incluirEstado = false) {
  if (!p || typeof p !== 'object') return '';
  const nomeCru = String(p.nome || '').trim();
  const alias = String(p.apelido || p.rotulo || p.email || '').trim();
  const m = !alias && /^c10-ct_([a-f0-9]{6})/i.exec(nomeCru);
  const nome = alias || (m ? `Conta ${m[1]}` : nomeCru);
  const tipo = ROT_TIPO_PERFIL[String(p.tipo || '').trim()] || String(p.tipo || '').trim();
  const estCru = String(p.estado || '').trim();
  const est = incluirEstado ? (ROT_ESTADO_PERFIL[estCru] || estCru) : '';
  return [nome, tipo, est].filter(Boolean).join(' · ');
}

/**
 * C-F6: escrever na área ativa. `somente_leitura` (papel da pessoa na área), área arquivada
 * ou acesso só a apps escondem os formulários de escrita. O servidor confere de novo (C-B2).
 */
export function podeEscrever() {
  if (ehSoApps()) return false;
  const a = estado.areas.find((x) => x.id === estado.areaAtiva);
  return !(a && (a.somente_leitura === true || a.arquivada === true));
}

/** C-F6 / C-B5: só administrador (pessoa) muda o que é da empresa toda. */
export function podeMudarEmpresa() {
  return souAdmin() && !!estado.eu && estado.eu.tipo_ator === 'pessoa';
}

/**
 * PS-C2 / M-1: o evento é de sessão de outra área? Olha o rótulo no evento e o da sessão já
 * conhecida. Sessão sem rótulo fica na área em que a lista a trouxe (a padrão, C-B3).
 */
export function eventoDeOutraArea(sessao, dados) {
  const d = dados && typeof dados === 'object' ? dados : {};
  if (typeof d.area === 'string' && d.area && d.area !== estado.areaAtiva) return true;
  const s = sessao ? estado.sessoes.get(sessao) : null;
  return !!(s && typeof s.area === 'string' && s.area && s.area !== estado.areaAtiva);
}

/** A sessão está na lista da área ativa (as de outra área nunca entram em `estado.sessoes`). */
export function sessaoDaAreaAtiva(sessao) {
  const s = sessao ? estado.sessoes.get(sessao) : null;
  return !!s && !(typeof s.area === 'string' && s.area && s.area !== estado.areaAtiva);
}

export function contarPendenciasOutrasAreas() {
  let n = 0;
  for (const a of estado.areas) {
    if (!a.arquivada && a.id !== estado.areaAtiva) n += a.pendencias || 0;
  }
  return n;
}

function zerarArea() {
  estado.geracaoArea += 1;
  if (estado.controladorArea) {
    try {
      estado.controladorArea.abort();
    } catch {
    }
  }
  estado.controladorArea = novoControlador();
  revogarBlobs();
  estado.sessoes.clear();
  estado.sessoesSituacao = 'carregando';
  estado.sessoesErro = null;
  estado.permissoes.clear();
  estado.permissoesSituacao = 'carregando';
  estado.permissoesErro = null;
  estado.orqEstado = null;
  estado.orqDuvidas = [];
  estado.orqAvisos = [];
  respostaDuvida.clear();
  estado.equipesPendentes.clear();
  estado.conversasFixadas.clear();
  estado.conversasNaoLidas.clear();
  estado.telasApp.clear();
}

/** PS-C2: aborta requisições em voo, limpa caches em memória e incrementa geração. */
export function iniciarTrocaArea(novaArea) {
  zerarArea();
  if (typeof novaArea === 'string' && novaArea.trim()) estado.areaAtiva = novaArea.trim();
  emitir('area-trocada', { area: estado.areaAtiva, geracao: estado.geracaoArea });
  return estado.geracaoArea;
}

export function limparEstado() {
  zerarArea();
  estado.eu = null;
  estado.areaAtiva = 'trabalho';
  estado.areas = [];
  estado.nos = [];
  estado.nosSituacao = 'carregando';
  estado.nosErro = null;
  estado.pareamentos = [];
  estado.codigoPareamento = null;
  estado.sessaoAberta = null;
  estado.orqDisponivel = true;
  estado.apps = [];
  estado.appsFixados = [];
  estado.origensAppsPermitidas = [];
  estado.maiorEventoGlobal = 0;
  estado.cursorGlobal = '';
  estado.modoEquipeSessao.clear();
  emitir('estado-limpo', { geracao: estado.geracaoArea });
}

export function registrarPermissao(p) {
  if (!p || typeof p.pedido !== 'string') return null;
  const atual = estado.permissoes.get(p.pedido);
  if (atual) {
    Object.assign(atual.p, p);
    if (atual.situacao === 'divergente') atual.situacao = 'pendente';
    emitir('permissao', atual);
    return atual;
  }
  const reg = { p: { ...p }, situacao: 'pendente', motivo: null, opcaoEscolhida: null, quem: null, aviso: null, recusadas: new Set(), decididaEm: null };
  estado.permissoes.set(p.pedido, reg);
  emitir('permissao', reg);
  emitir('contador', contarPendentes());
  return reg;
}

export function permissaoDeEvento(env) {
  const d = (env && env.dados) || {};
  return {
    ...d,
    sessao: env.sessao,
    no: env.no,
    turno: d.turno || env.turno,
    sinais_texto: env.sinais_texto || [],
    mascarado: env.mascarado === true,
  };
}

export function encerrarPermissao(pedido, motivo, extra = {}) {
  const reg = estado.permissoes.get(pedido);
  if (!reg) return null;
  if (reg.situacao === 'aceita' && motivo === 'respondida') {
    reg.quem = extra.quem || reg.quem;
  } else {
    reg.situacao = 'encerrada';
    reg.motivo = motivo;
    if (extra.opcao) reg.opcaoEscolhida = extra.opcao;
    if (extra.tipo_opcao) reg.tipoEscolhido = extra.tipo_opcao;
    if (extra.quem) reg.quem = extra.quem;
  }
  if (!reg.decididaEm) reg.decididaEm = new Date().toISOString();
  emitir('permissao', reg);
  emitir('contador', contarPendentes());
  return reg;
}

export function pendente(reg) {
  return reg.situacao === 'pendente' || reg.situacao === 'enviando' || reg.situacao === 'divergente' || reg.situacao === 'aguardando';
}

export const respostaDuvida = new Map();
export function duvidaAberta(d) {
  if (!d || d.respondida) return false;
  const r = respostaDuvida.get(String(d.id));
  if (r && r.ok && Date.now() - r.em < 6e4) return false;
  return d.estado === undefined || d.estado === null || d.estado === '' || d.estado === 'aberta';
}

export function contarDuvidasAbertas() {
  return estado.orqDuvidas.filter(duvidaAberta).length;
}

export function contarPendentes() {
  let n = 0;
  for (const r of estado.permissoes.values()) if (pendente(r)) n++;
  return n + contarDuvidasAbertas();
}

/** Entregas que pedem a pessoa no Subir: `pronta` (esperando aprovação) e `falhou` (EntregaDados.estado). */
export const ESTADOS_ENTREGA_ESPERANDO = ['pronta', 'falhou'];

/** Selo do Subir: `contagens.subir_pedem` do EstadoTela (regras.rs); sem ele, conta pelo `estado`. */
export function contarSubirEsperando() {
  const est = estado.orqEstado;
  if (!est || typeof est !== 'object') return 0;
  const c = est.contagens;
  if (c && c.subir_pedem !== undefined && c.subir_pedem !== null && Number.isFinite(Number(c.subir_pedem))) {
    return Math.max(0, Number(c.subir_pedem));
  }
  if (Array.isArray(est.entregas)) return est.entregas.filter((e) => e && ESTADOS_ENTREGA_ESPERANDO.includes(e.estado)).length;
  return 0;
}

export function pendentesDaSessao(sessao) {
  return [...estado.permissoes.values()].filter((r) => r.p.sessao === sessao && pendente(r));
}

export function sessaoParada(s) {
  return !!(s && (s.estado === 'erro' || s.estado === 'parada_no_limite' || s.interrompida === true));
}

export function contarAtencaoCaixa() {
  let n = 0;
  for (const s of estado.sessoes.values()) {
    if (s.estado === 'esperando_permissao' || sessaoParada(s) || pendentesDaSessao(s.sessao).length > 0) n++;
  }
  return n;
}

/** Leo: o nome que a pessoa deu à máquina; sem ele, o hostname. */
export const rotuloNo = (n) => (n && [n.nome, n.maquina].find((v) => typeof v === 'string' && v)) || '';
export const nomeMaquina = (id) => (id && rotuloNo(estado.nos.find((x) => x && x.no === id))) || (typeof id === 'string' ? id : '');

export function souDonoOuAutorizado(no) {
  const eu = estado.eu && estado.eu.pessoa;
  if (!eu || !no || typeof no !== 'object') return false;
  if (no.dono === eu) return true;
  if (no.autorizados !== undefined) return Array.isArray(no.autorizados) && no.autorizados.includes(eu);
  return !souAdmin();
}

export function souAdmin() {
  return !!(estado.eu && estado.eu.papel === 'administrador');
}

export function ehSoApps() {
  return !!(estado.eu && estado.eu.escopo_acesso === 'so_apps');
}

export function atualizarSessao(id, parcial) {
  if (!id) return null;
  const s = estado.sessoes.get(id) || { sessao: id };
  Object.assign(s, parcial);
  if (estado.equipesPendentes.has(id)) {
    if (!parcial || !parcial.equipe) s.equipe = estado.equipesPendentes.get(id);
    estado.equipesPendentes.delete(id);
  }
  estado.sessoes.set(id, s);
  emitir('sessao', s);
  return s;
}

export function atualizarEquipeSessao(id, equipe) {
  if (!id || !equipe || typeof equipe !== 'object') return null;
  const s = estado.sessoes.get(id);
  if (!s) {
    estado.equipesPendentes.set(id, equipe);
    return null;
  }
  s.equipe = equipe;
  emitir('sessao', s);
  return s;
}

/** Pasta lembrada para a máquina, só da pessoa logada e da área ativa (W-95, PS-C2). */
export function lerPastaSalva(no, area = estado.areaAtiva) {
  if (!no || !logado()) return '';
  const k = chavePastasArea(estado.eu.pessoa, area);
  if (!k) return '';
  try {
    const bruto = lerPref(k);
    if (!bruto) return '';
    const mapa = JSON.parse(bruto);
    return mapa && typeof mapa === 'object' && typeof mapa[no] === 'string' ? mapa[no] : '';
  } catch {
    return '';
  }
}

export function salvarPastaNo(no, pasta, area = estado.areaAtiva) {
  if (!no || typeof pasta !== 'string' || !logado()) return;
  const k = chavePastasArea(estado.eu.pessoa, area);
  if (!k) return;
  try {
    const bruto = lerPref(k);
    const mapa = bruto ? JSON.parse(bruto) : {};
    if (mapa && typeof mapa === 'object' && !Array.isArray(mapa)) {
      mapa[no] = pasta;
      salvarPref(k, JSON.stringify(mapa));
    }
  } catch {
  }
}

function salvarPrefsConversas(area = estado.areaAtiva) {
  if (!logado()) return;
  const k = chaveConvPrefsArea(estado.eu.pessoa, area);
  if (!k) return;
  const payload = {
    v: 1,
    fixadas: [...estado.conversasFixadas].slice(0, 100),
    naoLidas: [...estado.conversasNaoLidas].slice(0, 200),
  };
  salvarPref(k, JSON.stringify(payload));
}

/** Carrega conversas fixadas e não lidas da pessoa na área ativa (PS-C2 / W-95). */
export function carregarPrefsConversas(area = estado.areaAtiva) {
  estado.conversasFixadas.clear();
  estado.conversasNaoLidas.clear();
  if (!logado()) return;
  const k = chaveConvPrefsArea(estado.eu.pessoa, area);
  if (!k) return;
  try {
    const bruto = lerPref(k);
    if (!bruto) return;
    const d = JSON.parse(bruto);
    if (!d || d.v !== 1) return;
    if (Array.isArray(d.fixadas)) for (const id of d.fixadas) if (typeof id === 'string' && id) estado.conversasFixadas.add(id);
    if (Array.isArray(d.naoLidas)) for (const id of d.naoLidas) if (typeof id === 'string' && id) estado.conversasNaoLidas.add(id);
  } catch {
  }
  emitir('sessao-prefs');
}

export function sessaoFixada(id) {
  return Boolean(id && estado.conversasFixadas.has(id));
}

export function alternarFixarSessao(id) {
  if (!id) return false;
  const agora = !estado.conversasFixadas.has(id);
  if (agora) estado.conversasFixadas.add(id);
  else estado.conversasFixadas.delete(id);
  salvarPrefsConversas();
  emitir('sessao-prefs', { sessao: id, fixada: agora });
  return agora;
}

export function sessaoNaoLida(id) {
  return Boolean(id && estado.conversasNaoLidas.has(id));
}

export function marcarSessaoLida(id, naoLida = false) {
  if (!id) return false;
  const ja = estado.conversasNaoLidas.has(id);
  if (naoLida === ja) return naoLida;
  if (naoLida) estado.conversasNaoLidas.add(id);
  else estado.conversasNaoLidas.delete(id);
  salvarPrefsConversas();
  emitir('sessao-prefs', { sessao: id, naoLida });
  return naoLida;
}
