// Vista Equipe (W-43..W-47): 6 sub-vistas — Funcionários, Organograma, Setores e projetos,
// Modelos e reservas, Trocas e Memória. Leitura por GET /api/orq/equipe (EstadoEmpresa) e
// /api/orq/memorias; a escrita da empresa (ficha, setor, projeto, preferências) mora nos
// módulos n3b-equipe-* e segue o contrato do caderno (/api/v1/equipe/*, só admin, etag/409).
// Zero element.style / HTML cru; avatares 16×16 em <canvas> + .ag-ativo (W-38).

import { h, botao, limpar } from '../dom.js';
import { estado, ouvir, sinalAreaAtual, logado, aindaValido, vistaVisivel, podeEscrever } from '../estado.js';
import { api, ehIndisponivel, mensagemAmigavel } from '../api.js';
import { avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { esqueleto, estadoVazio } from '../vistas.js';
import { txt, tempoRelativo } from '../util.js';
import { comSimbolo } from './simbolos-agentes.js';
import {
  consultarDisponibilidadeMuse, criarAgenteMuse, deveSugerirAgenteMuse, renderBannerSugestaoMuse,
  sugestaoMuseDispensada, temAgenteMuse,
} from './muse-sugestao.js';
import {
  garantirCss, ler, listaDe, num, T, subAbas, segmentado, avatarDe, linkConversa, vazioN3b,
  blocoErroN3b, pode, trocarUrl, seletor, avisarOcultos, faixaOcultos, paletaDoAvatar,
} from './n3b-base.js';
import {
  reconciliarLista, sincronizarSelect, atualizarSlot, capturarDetalhesAbertos, restaurarDetalhesAbertos, esquecerContainer,
} from './dom-patch.js';

const EQUIPE_CHAVES_DELTA = new Set([
  'funcionarios', 'setores', 'startups', 'projetos', 'trocas', 'memorias', 'disputas',
  'benchmarks', 'modelos', 'equipe', 'conversas',
]);

export const SUBVISTAS_EQUIPE = [
  ['funcionarios', 'Funcionários'],
  ['organograma', 'Organograma'],
  ['setores', 'Setores e projetos'],
  ['modelos', 'Modelos e reservas'],
  ['trocas', 'Trocas'],
  ['memoria', 'Memória'],
];
const IDS = SUBVISTAS_EQUIPE.map((x) => x[0]);

// ---------- Formas (tolerantes a camelCase do Rust e snake_case do caderno) ----------

/** Estado ao vivo do funcionário: rodando (trabalhando), esperando_permissao (por ti) ou livre. */
export function estadoDoFuncionario(f, sessoes = estado.sessoes) {
  const slug = txt(ler(f, 'slug', 'identificador'));
  const direto = txt(ler(f, 'estado_sessao', 'sessao_estado', 'estado_ao_vivo'));
  let est = direto;
  let conversa = ler(f, 'conversa_atual', 'sessao_atual');
  if (sessoes && typeof sessoes.values === 'function' && slug) {
    for (const s of sessoes.values()) {
      const dono = txt((s.funcionario && typeof s.funcionario === 'object' ? (s.funcionario.slug || s.funcionario.identificador) : s.funcionario) || s.funcionario_slug || (s.equipe && s.equipe.mae && s.equipe.mae.slug));
      if (dono.replace(/^@/, '') !== slug) continue;
      if (s.estado === 'esperando_permissao' || (s.estado === 'rodando' && est !== 'esperando_permissao')) {
        est = s.estado;
        conversa = conversa || s.sessao;
      }
    }
  }
  if (est === 'trabalhando') est = 'rodando';
  if (est === 'por_ti' || est === 'esperando') est = 'esperando_permissao';
  return { estado: ['rodando', 'esperando_permissao'].includes(est) ? est : 'livre', conversa: conversa ? txt(conversa) : '' };
}

export function normalizarFuncionario(f) {
  const ap = ler(f, 'aparencia') || null;
  const ef = ler(f, 'modelo_efetivo') || {};
  return {
    bruto: f,
    id: ler(f, 'id'),
    slug: txt(ler(f, 'slug', 'identificador')).replace(/^@/, ''),
    nome: txt(ler(f, 'nome'), txt(ler(f, 'slug'))),
    cargo: txt(ler(f, 'cargo', 'descricao')),
    setorId: ler(f, 'setor_id'),
    projetoId: ler(f, 'startup_id', 'projeto_id'),
    papel: txt(ler(f, 'papel')),
    especialidade: txt(ler(f, 'especialidade')),
    motor: txt(ler(ef, 'harness') || ler(f, 'harness')),
    modelo: txt(ler(ef, 'modelo') || ler(f, 'modelo')),
    esforco: txt(ler(f, 'esforco')),
    conversas: num(ler(f, 'conversas_total', 'conversas_abertas')),
    instrucoes: txt(ler(f, 'instrucoes')),
    aparencia: ap ? { paleta: ap.cor || ap.paleta, olhos: ap.olhos, acessorio: ap.acessorio } : null,
    ativo: ler(f, 'ativo') !== false,
    versao: ler(f, 'etag', 'versao', 'atualizado_em'),
  };
}

export function normalizarEquipe(d) {
  const r = d && typeof d === 'object' ? d : {};
  return {
    bruto: r,
    funcionarios: listaDe(r, 'funcionarios').map(normalizarFuncionario).filter((f) => f.slug),
    setores: listaDe(r, 'setores').map((s) => ({ bruto: s, id: ler(s, 'id'), slug: txt(ler(s, 'slug')), nome: txt(ler(s, 'nome'), txt(ler(s, 'slug'))), descricao: txt(ler(s, 'descricao')), projetoId: ler(s, 'startup_id', 'projeto_id') })),
    projetos: listaDe(r, 'startups', 'projetos').map((p) => ({ bruto: p, id: ler(p, 'id'), slug: txt(ler(p, 'slug')), nome: txt(ler(p, 'nome'), txt(ler(p, 'slug'))), descricao: txt(ler(p, 'descricao')), pasta: txt(ler(p, 'cwd_padrao', 'pasta')), repos: listaDe(p, 'repos').map(txt), regras: txt(ler(p, 'regras', 'regra_geral')) })),
    benchmarks: listaDe(r, 'benchmarks', 'modelos'),
    memorias: listaDe(r, 'memorias'),
    disputas: listaDe(r, 'disputas'),
    trocas: listaDe(r, 'trocas'),
    config: ler(r, 'config') || {},
    versoesDisponiveis: listaDe(r, 'versoes_disponiveis', 'versoesDisponiveis'),
    propostas: num(ler(r, 'propostas_pendentes')),
    trocasEsperandoVaga: num(ler(r, 'trocas_esperando_vaga', 'trocas_na_fila_maquina')),
  };
}

/** Reserva: agentes instalados nas máquinas (ultimo_estado.agentes) e os das conversas abertas. */
export function funcionariosDeReserva(nos = estado.nos, sessoes = estado.sessoes) {
  const mapa = new Map();
  const por = (k, cargo, setor) => {
    if (!mapa.has(k)) mapa.set(k, normalizarFuncionario({ slug: k, nome: k, cargo, setor_reserva: setor, reserva: true }));
    return mapa.get(k);
  };
  for (const n of Array.isArray(nos) ? nos : []) {
    const ags = n && n.ultimo_estado && Array.isArray(n.ultimo_estado.agentes) ? n.ultimo_estado.agentes : [];
    for (const a of ags) if (a && a.agente) por(txt(a.agente), a.versao ? `agente ${txt(a.versao)}` : 'agente local', 'Máquinas');
  }
  if (sessoes && typeof sessoes.values === 'function') {
    for (const s of sessoes.values()) {
      if (!s || !s.agente) continue;
      const f = por(txt(s.agente), 'em conversa', 'Conversas');
      if (s.estado === 'rodando') f.bruto.estado_ao_vivo = 'rodando';
    }
  }
  return [...mapa.values()].sort((a, b) => a.nome.localeCompare(b.nome));
}

// Leo: símbolo do motor (harness) ao lado do texto; reserva sem ficha é o próprio agente.
const motorComSimbolo = (f, el) => {
  const ag = f.motor || (f.bruto && f.bruto.reserva ? f.slug : '');
  return ag ? comSimbolo(ag, el) : el;
};

const SITUACOES = [['todos', 'Todos'], ['trabalhando', 'Trabalhando'], ['porti', 'Por ti'], ['livres', 'Livres']];

export function filtrarFuncionarios(lista, { busca = '', setor = '', projeto = '', situacao = 'todos' } = {}, nomes = {}) {
  const q = busca.trim().toLowerCase();
  return lista.filter((f) => {
    const st = estadoDoFuncionario(f.bruto).estado;
    if (situacao === 'trabalhando' && st !== 'rodando') return false;
    if (situacao === 'porti' && st !== 'esperando_permissao') return false;
    if (situacao === 'livres' && st !== 'livre') return false;
    if (setor && String(f.setorId) !== setor) return false;
    if (projeto && String(f.projetoId) !== projeto) return false;
    if (!q) return true;
    const alvo = [f.nome, f.slug, `@${f.slug}`, f.cargo, nomes.setor && nomes.setor(f.setorId), nomes.projeto && nomes.projeto(f.projetoId)].join(' ').toLowerCase();
    return alvo.includes(q);
  });
}

export class VistaEquipe {
  constructor(raiz) {
    garantirCss('base');
    garantirCss('equipe');
    this.raiz = raiz;
    this.subvista = IDS.includes(estado.subvista.equipe) ? estado.subvista.equipe : 'funcionarios';
    this.equipe = null;
    this.equipeSituacao = 'inicial';
    this.equipeErro = null;
    this.museDisp = null;
    this.museBuscando = false;
    this.memorias = [];
    this.memoriasSituacao = 'inicial';
    this.memoriasErro = null;
    this.filtroMem = ''; // preenchido pela busca da Memória em n3b-equipe-mais.js (renderMemoria)
    this.filtros = { busca: '', setor: '', projeto: '', situacao: 'todos' };
    this.modoFunc = 'grade';
    this.agrupar = 'setor';
    this.mais = null; // módulo n3b-equipe-mais.js (Modelos, Trocas, Memória)
    this._espAberta = null;
    this._funcCasca = null;
    this.corpo = h('div.n3b-corpo');
    this.abas = subAbas('Sub-vistas de Equipe', SUBVISTAS_EQUIPE, this.subvista, (id) => this.definirSubvista(id));

    limpar(raiz,
      h('div.n3b-vista.equipe-n3b',
        h('div.vista-cab',
          h('h1', 'Equipe'),
          botao('Atualizar', { classe: 'pequeno', icone: 'recarregar' }, () => this.carregarTudo(true)),
        ),
        this.abas.el,
        this.corpo,
      ),
    );

    ouvir('area-trocada', () => {
      if (this.tmr) { clearTimeout(this.tmr); this.tmr = null; }
      this.equipe = null;
      this.equipeSituacao = 'inicial';
      this.museDisp = null;
      this.museBuscando = false;
      this.memorias = [];
      this.memoriasSituacao = 'inicial';
      this._resetarCascaFunc();
      if (vistaVisivel(this.raiz)) this.render();
      else limpar(this.corpo);
    });
    ouvir('estado-limpo', () => {
      if (this.tmr) { clearTimeout(this.tmr); this.tmr = null; }
      this.equipe = null;
      this.equipeSituacao = 'inicial';
      this.museDisp = null;
      this.museBuscando = false;
      this.memorias = [];
      this.memoriasSituacao = 'inicial';
      this.filtroMem = '';
      this._resetarCascaFunc();
      limpar(this.corpo);
    });
    // L-01: escondida, a vista não redesenha; volta a redesenhar quando a lista de máquinas,
    // conversas, áreas ou o estado do orquestrador mudam (a reserva das máquinas depende disso).
    const seVisivel = () => { if (vistaVisivel(this.raiz)) this.agendarRender(); };
    for (const ev of ['nos-lista', 'sessoes-lista', 'areas-lista']) ouvir(ev, seVisivel);
    ouvir('orq-estado', (dados) => {
      if (!vistaVisivel(this.raiz)) return;
      if (dados && dados.mudou instanceof Set) {
        if (!dados.mudou.size) return;
        let relevante = false;
        for (const k of dados.mudou) if (EQUIPE_CHAVES_DELTA.has(k)) { relevante = true; break; }
        if (!relevante) return;
      }
      this.agendarRender();
    });
    // Estado ao vivo das sessões (LED .ag-ativo) sem refazer pedido.
    ouvir('sessao', () => { if (vistaVisivel(this.raiz) && ['funcionarios', 'organograma'].includes(this.subvista)) this.agendarRender(); });
  }

  agendarRender() {
    if (this.tmr) return;
    this.tmr = setTimeout(() => { this.tmr = null; if (vistaVisivel(this.raiz)) this.render(); }, 250);
  }

  definirSubvista(id) {
    if (!IDS.includes(id)) id = 'funcionarios';
    this.subvista = id;
    estado.subvista.equipe = id;
    this.abas.marcar(id);
    trocarUrl('equipe', `/equipe/${id}`);
    this.render();
  }

  async carregarTudo(forcar = false, silencioso = false) {
    await Promise.all([this.carregarEquipe(forcar, silencioso), this.subvista === 'memoria' ? this.carregarMemorias(forcar) : null]);
  }

  async carregarEquipe(forcar = false, silencioso = false) {
    if (!logado()) return;
    if (!forcar && ['carregando', 'ok', 'indisponivel'].includes(this.equipeSituacao)) return;
    const ger = estado.geracaoArea;
    const area = estado.areaAtiva;
    if (!silencioso || !this.equipe) this.equipeSituacao = 'carregando';
    this.render();
    try {
      const { dados } = await api.orqEquipe(sinalAreaAtual());
      if (!aindaValido(ger, area)) return;
      this.equipe = normalizarEquipe(dados);
      this.equipeSituacao = 'ok';
      this.equipeErro = null;
      this.atualizarContadores();
      if (pode('equipe_editar') && !temAgenteMuse(this.equipe.funcionarios) && !sugestaoMuseDispensada() && !this.museDisp && !this.museBuscando) {
        this.museBuscando = true;
        consultarDisponibilidadeMuse({ sinal: sinalAreaAtual() }).then((disp) => {
          this.museBuscando = false;
          if (!aindaValido(ger, area)) return;
          this.museDisp = disp;
          if (disp.museDetectado) this.agendarRender();
        }, () => { this.museBuscando = false; });
      }
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!aindaValido(ger, area)) return;
      this.equipeErro = e;
      this.equipeSituacao = ehIndisponivel(e) ? 'indisponivel' : 'erro';
    }
    this.render();
  }

  async carregarMemorias(forcar = false) {
    if (!logado()) return;
    if (!forcar && ['carregando', 'ok'].includes(this.memoriasSituacao)) return;
    const ger = estado.geracaoArea;
    const area = estado.areaAtiva;
    // Só a última busca vale: resposta de uma consulta antiga não sobrescreve a nova.
    const seq = (this.seqMem = (this.seqMem || 0) + 1);
    this.memoriasSituacao = 'carregando';
    this.render();
    try {
      // M-4: o backend lê ?consulta= (nunca ?q=); disputas vêm junto pra a seção do topo.
      const { dados } = await api.orqMemorias(this.filtroMem, sinalAreaAtual());
      if (!aindaValido(ger, area) || this.seqMem !== seq) return;
      this.memorias = listaDe(dados, 'memorias');
      this.memoriasSituacao = 'ok';
      this.memoriasErro = null;
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!aindaValido(ger, area) || this.seqMem !== seq) return;
      this.memoriasErro = e;
      this.memoriasSituacao = ehIndisponivel(e) ? 'indisponivel' : 'erro';
    }
    this.render();
  }

  atualizarContadores() {
    const eq = this.equipe;
    if (!eq) return;
    const ativas = eq.trocas.filter((t) => ['trabalhando', 'na_fila', 'fila', 'pendente'].includes(txt(ler(t, 'estado')))).length;
    this.abas.contar('trocas', ativas);
    this.abas.contar('memoria', eq.disputas.length);
    this.abas.contar('modelos', eq.propostas);
  }

  // ---------- Render ----------

  render() {
    if (!vistaVisivel(this.raiz)) return;
    this.abas.marcar(this.subvista);
    if (!logado()) { limpar(this.corpo); return; }
    if (this.equipeSituacao === 'inicial') { this.carregarEquipe(); return; }
    if (this.subvista === 'memoria' && this.memoriasSituacao === 'inicial') { this.carregarMemorias(); return; }
    const sv = this.subvista;
    if (['modelos', 'trocas', 'memoria'].includes(sv)) {
      this.renderMais(sv);
      return;
    }
    if (sv === 'funcionarios' && !(this.equipeSituacao === 'carregando' && !this.equipe) && this.equipeSituacao !== 'indisponivel' && !(this.equipeSituacao === 'erro' && !this.equipe)) {
      this.renderFuncionarios();
      return;
    }
    limpar(this.corpo, this.estadoOuConteudo(() => {
      if (sv === 'organograma') return this.renderOrganograma();
      if (sv === 'setores') return this.renderSetores();
      return this.renderFuncionarios();
    }));
  }

  _resetarCascaFunc() {
    if (this._funcCasca && this._funcCasca.gradeEl) esquecerContainer(this._funcCasca.gradeEl);
    this._funcCasca = null;
    this.gradeEl = null;
  }

  estadoOuConteudo(montar) {
    if (this.equipeSituacao === 'carregando' && !this.equipe) return h('div.func-grade', { 'aria-busy': 'true' }, esqueleto(6, true));
    if (this.equipeSituacao === 'indisponivel') return h('div.nota', 'Equipe aguardando integração neste servidor.');
    if (this.equipeSituacao === 'erro' && !this.equipe) return blocoErroN3b(this.equipeErro, () => this.carregarEquipe(true), 'ver a equipe');
    return montar();
  }

  renderMais(sv) {
    const abertos = capturarDetalhesAbertos(this.corpo);
    if (this.mais) {
      limpar(this.corpo, this.mais.renderSub(this, sv));
      restaurarDetalhesAbertos(this.corpo, abertos);
      return;
    }
    // Memória lida aqui mesmo enquanto o módulo chega (o teste C-F6 lê o texto sem esperar import).
    limpar(this.corpo, sv === 'memoria' ? this.renderMemoriaSimples() : esqueleto(3));
    restaurarDetalhesAbertos(this.corpo, abertos);
    import('./n3b-equipe-mais.js').then((m) => {
      this.mais = m;
      if (this.subvista === sv && vistaVisivel(this.raiz)) {
        const ab = capturarDetalhesAbertos(this.corpo);
        limpar(this.corpo, m.renderSub(this, sv));
        restaurarDetalhesAbertos(this.corpo, ab);
      }
    }).catch((e) => avisar(mensagemAmigavel(e), true));
  }

  renderMemoriaSimples() {
    if (this.memoriasSituacao === 'carregando') return esqueleto(3);
    if (this.memoriasSituacao === 'erro') return blocoErroN3b(this.memoriasErro, () => this.carregarMemorias(true));
    if (!this.memorias.length) return estadoVazio('mem-vazio', 'Nenhuma memória', 'O que a equipe aprende e o que tu verificas aparece aqui.');
    return h('div.n3b-lista', this.memorias.map((m) => h('article.cartao.n3b-cartao', h('strong', T(ler(m, 'titulo'), 'Memória')), h('p.n3b-trecho', T(ler(m, 'conteudo'))))));
  }

  nomeSetor(id) {
    const s = this.equipe && this.equipe.setores.find((x) => String(x.id) === String(id));
    return s ? s.nome : '';
  }

  nomeProjeto(id) {
    const p = this.equipe && this.equipe.projetos.find((x) => String(x.id) === String(id));
    return p ? p.nome : '';
  }

  async abrirFicha(f, opcoes = {}) {
    if (f && f.bruto && f.bruto.reserva) { avisar('Agente visto nas máquinas e conversas, ainda sem cadastro. Use "Novo funcionário" para cadastrar.'); return; }
    try {
      const m = await import('./n3b-equipe-ficha.js');
      m.abrirFicha(this, f, opcoes);
    } catch (e) {
      avisar(mensagemAmigavel(e), true);
    }
  }

  async abrirNovo(opcoes = {}) {
    try {
      const m = await import('./n3b-equipe-ficha.js');
      m.abrirFicha(this, null, opcoes);
    } catch (e) {
      avisar(mensagemAmigavel(e), true);
    }
  }

  // ---------- Funcionários (W-43) ----------

  _garantirCascaFunc() {
    if (this._funcCasca) return this._funcCasca;
    const busca = h('input.campo.func-busca', { type: 'search', placeholder: 'Nome, @, cargo, setor ou projeto', 'aria-label': 'Buscar funcionário', value: this.filtros.busca, autocomplete: 'off' });
    busca.addEventListener('input', () => { this.filtros.busca = busca.value; this.refazerGrade(); });
    const selSetor = seletor([['', 'Todos os setores']], this.filtros.setor, { 'aria-label': 'Filtrar por setor' });
    selSetor.addEventListener('change', () => { this.filtros.setor = selSetor.value; this.render(); });
    const selProj = seletor([['', 'Todos os projetos']], this.filtros.projeto, { 'aria-label': 'Filtrar por projeto' });
    selProj.addEventListener('change', () => { this.filtros.projeto = selProj.value; this.render(); });
    const segSlot = h('div.func-seg');
    const toggleModo = h('div.func-modo', { role: 'group', 'aria-label': 'Modo de exibição' },
      [['grade', 'Grade'], ['lista', 'Lista']].map(([m, rot]) => {
        const bt = h('button.n3b-seg-op', {
          type: 'button',
          'data-modo-func': m,
          'aria-pressed': this.modoFunc === m ? 'true' : 'false',
        }, rot);
        bt.addEventListener('click', () => {
          this.modoFunc = m;
          this.renderFuncionarios();
        });
        return bt;
      }),
    );
    const btModelos = botao('Modelos prontos', { classe: 'pequeno', 'data-acao': 'modelos-prontos' }, () => this.abrirNovo({ modelos: true }));
    const btNovo = botao('Novo funcionário', { classe: 'primario pequeno', icone: 'novo', 'data-acao': 'novo-funcionario' }, () => this.abrirNovo());
    const filtrosDet = h('details.func-filtros-det',
      h('summary.botao.pequeno.fantasma', 'Filtros'),
      h('div.func-filtros-corpo', selSetor, selProj, btModelos),
    );
    const barra = h('div.n3b-barra.func-barra', busca, segSlot, toggleModo, filtrosDet, btNovo);
    const ocultosSlot = h('div.func-ocultos-slot', { hidden: true });
    const bannerSlot = h('div.func-banner-slot', { hidden: true });
    const resumo = h('p.n3b-resumo', { 'aria-live': 'polite' });
    const gradeEl = h('div.func-grade', { role: 'list', 'data-modo': this.modoFunc });
    const sec = h('div.n3b-sec', ocultosSlot, barra, bannerSlot, resumo, gradeEl);
    this._funcCasca = { sec, ocultosSlot, busca, selSetor, selProj, segSlot, toggleModo, filtrosDet, btModelos, btNovo, bannerSlot, resumo, gradeEl };
    return this._funcCasca;
  }

  renderFuncionarios() {
    const eq = this.equipe || normalizarEquipe({});
    const casca = this._garantirCascaFunc();
    this.gradeEl = casca.gradeEl;
    const nomes = { setor: (id) => this.nomeSetor(id), projeto: (id) => this.nomeProjeto(id) };
    const reserva = !eq.funcionarios.length;
    const todos = this.funcionarios();
    const contar = (sit) => filtrarFuncionarios(todos, { ...this.filtros, situacao: sit }, nomes).length;
    const vis = filtrarFuncionarios(todos, this.filtros, nomes);
    const trab = todos.filter((f) => estadoDoFuncionario(f.bruto).estado === 'rodando').length;
    const porTi = todos.filter((f) => estadoDoFuncionario(f.bruto).estado === 'esperando_permissao').length;

    const focadoBusca = typeof document !== 'undefined' && document.activeElement === casca.busca;
    if (!focadoBusca && casca.busca.value !== this.filtros.busca) casca.busca.value = this.filtros.busca;

    sincronizarSelect(casca.selSetor, [['', 'Todos os setores'], ...eq.setores.map((s) => [String(s.id), s.nome])], this.filtros.setor);
    sincronizarSelect(casca.selProj, [['', 'Todos os projetos'], ...eq.projetos.map((p) => [String(p.id), p.nome])], this.filtros.projeto);

    const contsSeg = SITUACOES.map(([id, rot]) => [id, rot, contar(id)]);
    const assinSeg = `${this.filtros.situacao}|${contsSeg.map(([, , n]) => n).join(',')}`;
    atualizarSlot(casca.segSlot, assinSeg, () => {
      limpar(casca.segSlot, segmentado('Situação', contsSeg, this.filtros.situacao, (id) => { this.filtros.situacao = id; this.render(); }));
    });

    const podeCriar = pode('equipe_editar');
    casca.btModelos.hidden = !podeCriar;
    casca.btNovo.hidden = !podeCriar;
    casca.gradeEl.setAttribute('data-modo', this.modoFunc);
    casca.gradeEl.classList.toggle('func-lista', this.modoFunc === 'lista');
    if (casca.toggleModo) {
      for (const b of casca.toggleModo.querySelectorAll('button[data-modo-func]')) {
        b.setAttribute('aria-pressed', b.getAttribute('data-modo-func') === this.modoFunc ? 'true' : 'false');
      }
    }

    this._atualizarResumoFunc(casca, todos, vis, reserva);

    const mostrarMuse = deveSugerirAgenteMuse({
      museDetectado: Boolean(this.museDisp && this.museDisp.museDetectado),
      temMuse: temAgenteMuse(eq.funcionarios),
      dispensado: sugestaoMuseDispensada(),
      podeCriar,
    });
    casca.bannerSlot.hidden = !mostrarMuse;
    atualizarSlot(casca.bannerSlot, mostrarMuse ? '1' : '0', () => {
      if (!mostrarMuse) {
        limpar(casca.bannerSlot);
        return;
      }
      limpar(casca.bannerSlot, renderBannerSugestaoMuse({
        contexto: 'equipe',
        aoCriar: async ({ chave, renovarChave }) => {
          try {
            await criarAgenteMuse({ chave });
            avisar('Agente @muse criado e pronto para receber tarefas no chat.');
            await this.carregarEquipe(true, true);
          } catch (e) {
            if (!e || !e.rede) renovarChave();
            avisar(mensagemAmigavel(e), true);
          }
        },
        aoDispensar: () => this.render(),
      }));
    });

    this.preencherGrade(vis);

    const faixaOc = faixaOcultos(casca.gradeEl, 'nos nomes ou cargos');
    const assinOc = faixaOc ? faixaOc.textContent : '';
    casca.ocultosSlot.hidden = !faixaOc;
    atualizarSlot(casca.ocultosSlot, assinOc, () => limpar(casca.ocultosSlot, faixaOc));

    if (casca.sec.parentNode !== this.corpo) {
      limpar(this.corpo, casca.sec);
    }
    return casca.sec;
  }

  /** Cadastrados; se /api/orq/equipe vier vazio, a reserva com os agentes das máquinas e conversas. */
  funcionarios() {
    const eq = this.equipe || normalizarEquipe({});
    return eq.funcionarios.length ? eq.funcionarios : funcionariosDeReserva();
  }

  _atualizarResumoFunc(casca, todos, vis, reserva = false) {
    if (!casca || !casca.resumo) return;
    const filtrado = !!(this.filtros.busca || this.filtros.setor || this.filtros.projeto || this.filtros.situacao !== 'todos');
    const base = filtrado ? vis : todos;
    const trab = base.filter((f) => estadoDoFuncionario(f.bruto).estado === 'rodando').length;
    const porTi = base.filter((f) => estadoDoFuncionario(f.bruto).estado === 'esperando_permissao').length;
    const resumoTxt = filtrado
      ? `Mostrando ${vis.length} de ${todos.length} funcionário${todos.length === 1 ? '' : 's'} · ${trab} trabalhando · ${porTi} esperando por ti`
      : reserva && todos.length
        ? `Nenhum funcionário cadastrado: ${todos.length} agente${todos.length === 1 ? '' : 's'} visto${todos.length === 1 ? '' : 's'} nas máquinas e conversas · ${trab} trabalhando`
        : `${todos.length} funcionário${todos.length === 1 ? '' : 's'} · ${trab} trabalhando · ${porTi} esperando por ti`;
    if (casca.resumo.textContent !== resumoTxt) casca.resumo.textContent = resumoTxt;
  }

  refazerGrade() {
    if (!this.gradeEl || !this.equipe) return;
    const nomes = { setor: (id) => this.nomeSetor(id), projeto: (id) => this.nomeProjeto(id) };
    const todos = this.funcionarios();
    const vis = filtrarFuncionarios(todos, this.filtros, nomes);
    const reserva = !this.equipe.funcionarios.length;
    this.preencherGrade(vis);
    if (this._funcCasca) {
      const contar = (sit) => filtrarFuncionarios(todos, { ...this.filtros, situacao: sit }, nomes).length;
      const contsSeg = SITUACOES.map(([id, rot]) => [id, rot, contar(id)]);
      const assinSeg = `${this.filtros.situacao}|${contsSeg.map(([, , n]) => n).join(',')}`;
      atualizarSlot(this._funcCasca.segSlot, assinSeg, () => {
        limpar(this._funcCasca.segSlot, segmentado('Situação', contsSeg, this.filtros.situacao, (id) => { this.filtros.situacao = id; this.render(); }));
      });
      this._atualizarResumoFunc(this._funcCasca, todos, vis, reserva);
    }
  }

  _assinaturaFunc(f) {
    const vivo = estadoDoFuncionario(f.bruto);
    const onde = [this.nomeSetor(f.setorId), this.nomeProjeto(f.projetoId)].filter(Boolean).join(' · ');
    const pal = (f.aparencia && f.aparencia.paleta) || '';
    const olh = (f.aparencia && f.aparencia.olhos) || '';
    const acc = (f.aparencia && f.aparencia.acessorio) || '';
    return `${f.nome}\0${f.cargo}\0${onde}\0${vivo.estado}\0${vivo.conversa}\0${f.motor}\0${f.modelo}\0${f.conversas}\0${pal}\0${olh}\0${acc}`;
  }

  preencherGrade(vis) {
    const filtrado = !!(this.filtros.busca || this.filtros.setor || this.filtros.projeto || this.filtros.situacao !== 'todos');
    if (!vis.length) {
      esquecerContainer(this.gradeEl);
      limpar(this.gradeEl, vazioN3b(
        filtrado ? 'Ninguém com esse filtro' : 'Nenhum funcionário ainda',
        filtrado ? 'Mude a busca, o setor, o projeto ou a situação.' : 'Funcionários são agentes com cargo, setor e regras próprias. Comece por um modelo pronto.',
        pode('equipe_editar') && !filtrado ? botao('Novo funcionário', { classe: 'primario pequeno' }, () => this.abrirNovo()) : null,
        filtrado,
        () => { this.filtros = { busca: '', setor: '', projeto: '', situacao: 'todos' }; this.render(); },
      ));
      return;
    }
    reconciliarLista(
      this.gradeEl,
      vis,
      (f) => f.slug,
      (f) => {
        const card = this.cartaoFuncionario(f);
        card._assinFunc = this._assinaturaFunc(f);
        return card;
      },
      (card, f) => {
        const assin = this._assinaturaFunc(f);
        if (card._assinFunc === assin) return card;
        const novo = this.cartaoFuncionario(f);
        novo._assinFunc = assin;
        if (typeof card.replaceWith === 'function') card.replaceWith(novo);
        return novo;
      },
    );
  }

  cartaoFuncionario(f) {
    const vivo = estadoDoFuncionario(f.bruto);
    const pal = (f.aparencia && f.aparencia.paleta) || null;
    const av = avatarDe(f.slug, vivo.estado, 'm', f.aparencia, `${f.nome} (@${f.slug})`);
    const ceu = h(`div.func-ceu.${pal ? `pal-${pal}` : paletaDoAvatar(av)}`, { 'aria-hidden': 'true' });
    const nome = h('button.func-nome', { type: 'button', 'data-acao': 'abrir-ficha', 'data-func': f.slug }, T(f.nome));
    nome.addEventListener('click', () => this.abrirFicha(f));
    const onde = [this.nomeSetor(f.setorId), this.nomeProjeto(f.projetoId)].filter(Boolean).join(' · ');
    const card = h('article.cartao.func', { role: 'listitem', 'data-func': f.slug, 'data-estado': vivo.estado },
      ceu,
      h('div.func-corpo',
        h('span.func-av', av),
        nome,
        h('span.func-id.mono', `@${f.slug}`),
        onde ? h('span.func-onde', T(onde)) : null,
        h('p.func-cargo', T(f.cargo, 'Sem descrição de cargo.')),
        vivo.estado !== 'livre' ? h('div.func-agora',
          h('span.selo', { classe: vivo.estado === 'rodando' ? 'ok' : 'vez' }, vivo.estado === 'rodando' ? 'trabalhando' : 'esperando por ti'),
          vivo.conversa ? linkConversa(vivo.conversa, `abrir conversa #${vivo.conversa}`) : null,
        ) : null,
        h('div.func-pe',
          motorComSimbolo(f, h('span.corta', [f.motor, f.modelo].filter(Boolean).join(' · ') || 'modelo do roteador')),
          h('span.num', `${f.conversas} conversa${f.conversas === 1 ? '' : 's'}`),
        ),
      ),
    );
    card.addEventListener('click', (e) => {
      if (e && e.target && typeof e.target.closest === 'function' && e.target.closest('button')) return;
      this.abrirFicha(f);
    });
    return card;
  }

  // ---------- Organograma (W-44) ----------

  renderOrganograma() {
    const eq = this.equipe || normalizarEquipe({});
    const eu = estado.eu || {};
    const iniciais = txt(eu.nome || eu.pessoa, '?').split(/\s+/).map((p) => p[0] || '').join('').slice(0, 2).toUpperCase();
    const grupos = this.agrupar === 'projeto' ? eq.projetos.map((p) => ({ id: p.id, nome: p.nome })) : eq.setores.map((s) => ({ id: s.id, nome: s.nome }));
    const chave = this.agrupar === 'projeto' ? 'projetoId' : 'setorId';
    const coord = eq.funcionarios.find((f) => /coorden|chefe|centraliz/i.test(`${f.papel} ${f.especialidade} ${f.slug}`));
    const membros = eq.funcionarios.filter((f) => f !== coord);
    const ramos = grupos.map((g) => ({ ...g, gente: membros.filter((f) => String(f[chave]) === String(g.id)) }));
    const soltos = membros.filter((f) => !grupos.some((g) => String(g.id) === String(f[chave])));
    if (soltos.length) ramos.push({ id: '', nome: this.agrupar === 'projeto' ? 'Sem projeto' : 'Sem setor', gente: soltos });
    const usados = ramos.filter((r) => r.gente.length);

    const seg = segmentado('Agrupar por', [['setor', 'Por setor'], ['projeto', 'Por projeto']], this.agrupar, (v) => { this.agrupar = v; this.render(); });
    const membro = (f) => {
      const vivo = estadoDoFuncionario(f.bruto);
      const b = h('button.org-membro', { type: 'button', 'data-func': f.slug },
        avatarDe(f.slug, vivo.estado, 'p', f.aparencia),
        h('span.org-membro-txt', h('strong', T(f.nome)), h('span.apoio.mono', `@${f.slug}`), f.cargo ? h('span.apoio.org-papel', T(f.cargo)) : null));
      b.addEventListener('click', () => this.abrirFicha(f));
      return b;
    };
    if (!eq.funcionarios.length) return vazioN3b('Organograma vazio', 'Quando houver funcionários, eles aparecem aqui agrupados por setor ou projeto.');
    return h('div.n3b-sec',
      h('div.n3b-barra', seg, h('p.n3b-resumo', `${eq.funcionarios.length} funcionários em ${usados.length} grupo${usados.length === 1 ? '' : 's'}`)),
      h('div.org', { role: 'tree', 'aria-label': 'Organograma da equipe' },
        h('div.org-no.org-raiz', { role: 'treeitem', 'aria-level': '1' },
          h('span.org-pessoa', { 'aria-hidden': 'true' }, iniciais),
          h('span.org-membro-txt', h('strong', T(eu.nome || eu.pessoa, 'Tu')), h('span.apoio', 'Aprova, promove entregas e responde dúvidas'))),
        h('div.org-fio', { 'aria-hidden': 'true' }),
        coord ? h('div.org-no', { role: 'treeitem', 'aria-level': '2' }, membro(coord)) : null,
        coord ? h('div.org-fio', { 'aria-hidden': 'true' }) : null,
        h('div.org-ramos', { role: 'group' }, usados.map((r) => h('section.org-ramo', { 'data-grupo': txt(r.id), 'aria-label': r.nome },
          h('div.org-ramo-cab', h('strong', T(r.nome)), h('span.selo', String(r.gente.length))),
          h('div.org-gente', r.gente.map(membro)),
        ))),
      ),
    );
  }

  // ---------- Setores e projetos (W-45) ----------

  renderSetores() {
    const eq = this.equipe || normalizarEquipe({});
    const admin = pode('equipe_editar');
    const pilha = (lista) => h('span.set-pilha', lista.slice(0, 6).map((f) => avatarDe(f.slug, estadoDoFuncionario(f.bruto).estado, 'pp', f.aparencia)), lista.length > 6 ? h('span.apoio', `+${lista.length - 6}`) : null);
    const editar = async (tipo, item) => {
      try {
        const m = await import('./n3b-equipe-ficha.js');
        m.abrirGrupo(this, tipo, item);
      } catch (e) {
        avisar(mensagemAmigavel(e), true);
      }
    };
    const projetos = h('section.n3b-sec', { 'aria-label': 'Projetos' },
      h('div.n3b-sec-cab', h('h2', 'Projetos'), admin ? botao('Novo projeto', { classe: 'pequeno', icone: 'novo', 'data-acao': 'novo-projeto' }, () => editar('projeto', null)) : null),
      eq.projetos.length ? h('div.n3b-grade', eq.projetos.map((p) => {
        const gente = eq.funcionarios.filter((f) => String(f.projetoId) === String(p.id));
        return h('article.cartao.n3b-cartao.set-card', { 'data-projeto': txt(p.slug || p.id) },
          h('div.n3b-cartao-cab', h('strong', T(p.nome)), admin ? botao('Editar', { classe: 'fantasma pequeno' }, () => editar('projeto', p)) : null),
          p.descricao ? h('p.n3b-trecho', T(p.descricao)) : null,
          p.pasta ? h('p.apoio.mono', T(p.pasta)) : null,
          p.regras ? h('p.n3b-trecho.set-regra-prev', T(p.regras)) : null,
          (p.repos.length || p.regras) ? h('details.n3b-det-leve',
            h('summary', `Ver regra e repos${p.repos.length ? ` (${p.repos.length})` : ''}`),
            p.repos.length ? h('ul.set-repos', p.repos.map((r) => h('li.mono', T(r)))) : null,
            p.regras ? h('aside.set-regra', h('strong', 'Regra geral do projeto'), h('p', T(p.regras)), h('span.apoio', 'Entra no contexto de todo funcionário vinculado.')) : null,
          ) : null,
          h('div.func-pe', pilha(gente), h('span.num', `${gente.length} integrante${gente.length === 1 ? '' : 's'}`)),
        );
      })) : vazioN3b('Nenhum projeto', 'Projetos agrupam código e regras que valem pra todo funcionário vinculado.'),
    );
    const setores = h('section.n3b-sec', { 'aria-label': 'Setores' },
      h('div.n3b-sec-cab', h('h2', 'Setores'), admin ? botao('Novo setor', { classe: 'pequeno', icone: 'novo', 'data-acao': 'novo-setor' }, () => editar('setor', null)) : null),
      eq.setores.length ? h('div.n3b-grade', eq.setores.map((s) => {
        const gente = eq.funcionarios.filter((f) => String(f.setorId) === String(s.id));
        return h('article.cartao.n3b-cartao.set-card', { 'data-setor': txt(s.slug || s.id) },
          h('div.n3b-cartao-cab', h('strong', T(s.nome)), admin ? botao('Editar', { classe: 'fantasma pequeno' }, () => editar('setor', s)) : null),
          h('p.n3b-trecho', T(s.descricao, 'Sem descrição.')),
          h('div.func-pe', pilha(gente), h('span.num', `${gente.length} integrante${gente.length === 1 ? '' : 's'}`)),
        );
      })) : vazioN3b('Nenhum setor', 'Setores são especialidades (frontend, revisão, conteúdo) que agrupam funcionários.'),
    );
    return avisarOcultos(h('div.n3b-corpo', projetos, setores), 'nos nomes ou regras');
  }
}

export { revelarEm, tempoRelativo, podeEscrever };
