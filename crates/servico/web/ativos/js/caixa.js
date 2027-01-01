// Área Caixa (W-33, W-34, W-35, W-38): compositor inline de novo pedido,
// faixa "Trabalhando agora" e lista filtrável de pedidos reais.

import { h, botao, limpar, icone } from './dom.js';
import { criarAvatar, definirEstadoAvatar, reviverAvataresEm } from './avatar.js';
import {
  normalizarEquipe, temEquipe, assinaturaEquipe, participantePrincipal, criarPilhaAvatares, criarFaixaPedidoCaixa,
  substituirPreservandoFoco, ehFilhaAgrupada, resumoGrupoSessao, ativasPorRaiz, casaGrupo,
} from './multiAgente.js';
import {
  estado, ouvir, emitir, souDonoOuAutorizado, atualizarSessao, pendentesDaSessao, sessaoParada,
  sessaoFixada, sessaoNaoLida, lerPastaSalva, salvarPastaNo, logado, aindaValido, podeEscrever, nomeMaquina, rotuloNo,
  resolverPastasParaArea, pastaInvalidaParaArea, rotuloPerfilCredencial,
} from './estado.js';
import { api, Intencao, ErroApi, mensagemAmigavel, resultadoDe, noEstadoDe } from './api.js';
import { avisar } from './dialogos.js';
import { blocoErro, sincronizarPonteComp } from './conversa.js';
import { esqueleto, textoBusca, normalizarBusca, ordenarSessoes, mesmosFilhos, rotularAgente, rotularEspecialista } from './vistas.js';
import {
  ROTULO_ESTADO, ROTULO_CONEXAO, ROTULO_CLASSE_MODO, txt, tempoRelativo, resumoPasta, bytesUtf8, LIMITE_TEXTO,
  textoGastoCurto, dicaGasto,
} from './util.js';

const CLASSES_OFERECIDAS = ['pergunta_sempre', 'aceita_edicoes', 'planejamento', 'automatico', 'sem_permissao'];

const sessaoConcluida = (s) => Boolean(
  s && (
    s.estado === 'fechada'
    || (s.orq && s.orq.situacao === 'concluida' && s.estado !== 'rodando' && !sessaoParada(s))
  ),
);

const pendCount = (id) => pendentesDaSessao(id).length;
const grupoInfo = (s) => resumoGrupoSessao(s, estado.sessoes, pendCount);
const abrirNoGrupo = (raizId, id, origem) => emitir('abrir-sessao', id === raizId ? { sessao: raizId, origem } : { sessao: raizId, filha: id, origem });

const SUBVISTAS_CAIXA = [
  ['todos', 'Todos', () => true],
  ['aberto', 'Em aberto', (s, g) => (g.ativo || ['rodando', 'livre', 'esperando_permissao', 'dormindo'].includes(s.estado)) && !(sessaoConcluida(s) && !g.ativo)],
  ['rodando', 'Rodando', (s, g) => g.rodando],
  ['porti', 'Por ti', (s, g) => g.esperandoPermissao],
  ['parou', 'Parou ou erro', (s) => sessaoParada(s)],
  ['concluidos', 'Concluídos', (s, g) => !g.ativo && sessaoConcluida(s)],
];

const chaveAgente = (s) => txt((s && s.funcionario && s.funcionario.slug) || (s && s.agente)) || txt(s && s.sessao) || 'agente';

export class VistaCaixa {
  constructor(raiz, { aoRecarregar, aoIrMaquinas, aoParear, aoVerConversas }) {
    this.raiz = raiz;
    this.aoRecarregar = aoRecarregar;
    this.aoIrMaquinas = aoIrMaquinas;
    this.aoParear = aoParear;
    this.aoVerConversas = aoVerConversas;
    this.filtro = 'todos';
    this.busca = '';
    this.quem = '';
    this.cartoes = new Map();
    this.equipesExpandidas = new Set();
    this.estadoNo = null;
    this.noCarregado = null;
    this.sonda = null; // { no, ag } das Opções; n3a-caixa.js guarda nela até quando vale
    this.intencao = new Intencao();
    this.assinatura = '';
    this.opcoesAbertas = false;
    this.rascunhoApp = null;
    this.contextoTelaAnexado = null;

    this.montar();

    ouvir('sessao', () => this.agendar());
    ouvir('sessoes-lista', () => this.renderLista());
    ouvir('sessao-aberta', () => this.marcarAberta());
    ouvir('nos-lista', () => {
      this.sincronizarNos();
      this.renderLista();
    });
    ouvir('contador', () => this.agendar());
    ouvir('sessao-prefs', () => this.renderLista());
    ouvir('areas-lista', () => this.aplicarPapel());
    ouvir('app-tela-atualizada', () => this.atualizarPonteApps());
    ouvir('area-trocada', () => {
      this.campoPasta.value = '';
      this.rascunhoApp = null;
      this.contextoTelaAnexado = null;
      this.atualizarPonteApps();
      this.noCarregado = null;
      this.estadoNo = null;
      this.sonda = null;
      this.cartoes.clear();
      this.equipesExpandidas.clear();
      this.erroComp('');
      this.lista.replaceChildren();
      this.aplicarPapel();
    });
    ouvir('estado-limpo', () => this.zerar());
  }

  
  zerar() {
    clearTimeout(this.ag);
    this.ag = null;
    this.campoTexto.value = '';
    this.rascunhoApp = null;
    this.contextoTelaAnexado = null;
    if (this.elRascunhoApp) { this.elRascunhoApp.hidden = true; this.elRascunhoApp.replaceChildren(); }
    if (this.elTelasApp) { this.elTelasApp.hidden = true; this.elTelasApp.replaceChildren(); }
    this.campoPasta.value = '';
    this.campoBusca.value = '';
    this.busca = '';
    this.quem = '';
    this.filtro = 'todos';
    for (const [k, obj] of this.chips) {
      obj.bt.setAttribute('aria-selected', k === 'todos' ? 'true' : 'false');
      obj.cont.textContent = '0';
    }
    this.cartoes.clear();
    this.equipesExpandidas.clear();
    this.estadoNo = null;
    this.noCarregado = null;
    this.sonda = null;
    this.intencao = new Intencao();
    this.assinatura = '';
    this.opcoesAbertas = false;
    this.painelOpcoes.hidden = true;
    this.btOpcoes.setAttribute('aria-expanded', 'false');
    this.erroComp('');
    for (const sel of [this.selNo, this.selAgente, this.selPerfil, this.selModo, this.selModelo, this.selEsforco, this.selQuemFiltro]) sel.replaceChildren();
    this.listaPastas.replaceChildren();
    this.sugestoesPasta.replaceChildren();
    this.avQuem.replaceChildren();
    this.lista.replaceChildren();
    this.corpoLista.replaceChildren();
    this.agoraFaixa.replaceChildren();
    this.agoraCont.textContent = '0';
  }

  
  aplicarPapel() {
    const pode = podeEscrever();
    this.elCompor.hidden = !pode;
    this.avisoLeitura.hidden = pode || !logado();
  }

  montar() {
    this.campoTexto = h('textarea.compor-texto.campo', {
      id: 'compor-texto',
      rows: '2',
      placeholder: 'Manda qualquer coisa...',
      'aria-label': 'Novo pedido',
    });
    this.campoTexto.addEventListener('keydown', (e) => {
      if (e.key === 'Enter' && !e.shiftKey && !e.isComposing) {
        const fino = typeof matchMedia === 'function' ? matchMedia('(pointer: fine)').matches : true;
        if (fino) {
          e.preventDefault();
          this.mandar();
        }
      }
    });

    this.alertaComp = h('div.alerta', { role: 'alert', hidden: true });
    this.avisoSemMaquina = h('div.compor-sem-maq', { role: 'status', hidden: true },
      h('span', 'Nenhuma máquina autorizada conectada para abrir um pedido.'),
      h('div.acoes',
        botao('Abrir Máquinas', { classe: 'pequeno' }, () => this.aoIrMaquinas && this.aoIrMaquinas()),
        botao('Parear máquina', { classe: 'primario pequeno' }, () => this.aoParear && this.aoParear()),
      ),
    );

    this.avQuem = h('span.compor-quem-av');
    this.selAgente = h('select.campo.compor-sel', { name: 'agente', 'aria-label': 'Agente' });
    this.selPerfil = h('select.campo.compor-sel', { name: 'perfil', 'aria-label': 'Perfil de credencial' });
    this.selNo = h('select.campo.compor-sel', { name: 'no', 'aria-label': 'Máquina' });
    this.listaPastas = h('datalist', { id: 'caixa-pastas' });
    this.campoPasta = h('input.campo.compor-pasta', {
      name: 'pasta',
      type: 'text',
      list: 'caixa-pastas',
      placeholder: '/pasta/do/projeto',
      'aria-label': 'Pasta de trabalho',
      autocomplete: 'off',
      spellcheck: 'false',
    });
    this.campoPasta.addEventListener('change', () => {
      const no = this.selNo.value;
      const p = this.campoPasta.value.trim();
      if (no && p) salvarPastaNo(no, p);
    });
    this.sugestoesPasta = h('div.compor-sugestoes', { 'aria-label': 'Pastas sugeridas' });

    this.selModo = h('select.campo.compor-sel', { name: 'modo', 'aria-label': 'Modo de permissão' });
    this.selModelo = h('select.campo.compor-sel', { name: 'modelo', 'aria-label': 'Modelo' });
    this.selEsforco = h('select.campo.compor-sel', { name: 'esforco', 'aria-label': 'Esforço' });

    this.painelOpcoes = h('div.compor-opcoes', { hidden: true },
      h('label.compor-par', h('span.compor-lbl', 'Perfil'), this.selPerfil),
      h('label.compor-par', h('span.compor-lbl', 'Modo'), this.selModo),
      h('label.compor-par', h('span.compor-lbl', 'Modelo'), this.selModelo),
      h('label.compor-par', h('span.compor-lbl', 'Esforço'), this.selEsforco),
      this.sugestoesPasta,
    );

    this.btOpcoes = botao('Opções', { classe: 'fantasma pequeno', 'aria-expanded': 'false', 'data-acao': 'compor-opcoes' }, () => {
      this.opcoesAbertas = !this.opcoesAbertas;
      this.painelOpcoes.hidden = !this.opcoesAbertas;
      this.btOpcoes.setAttribute('aria-expanded', this.opcoesAbertas ? 'true' : 'false');
      if (this.opcoesAbertas) this.aoTrocarAgente();
    });

    this.btAnexar = botao('Anexar', { classe: 'fantasma pequeno', icone: 'anexar', 'data-acao': 'anexar' }, () => this.n3aFaz((m) => m.escolherArquivos(this)));
    this.btAgendar = botao('Agendar', { classe: 'fantasma pequeno', icone: 'relogio', 'data-acao': 'agendar' }, () => this.n3aFaz((m) => m.agendar(this)));
    this.campoTexto.addEventListener('focus', () => this.n3aFaz(() => {}), { once: true });
    this.btMandar = botao('Mandar', {
      classe: 'primario',
      icone: 'enviar',
      'data-acao': 'mandar-pedido',
    }, () => this.mandar());

    this.selNo.addEventListener('change', () => this.aoTrocarNo());
    this.selAgente.addEventListener('change', () => this.aoTrocarAgente());

    this.elRascunhoApp = h('div.comp-rascunho-app', { hidden: true });
    this.elTelasApp = h('div.comp-telas-barra', { hidden: true });
    this.elCompor = h('section.compor.cartao', { 'aria-label': 'Novo pedido' },
      this.elRascunhoApp,
      this.elTelasApp,
      this.campoTexto,
      this.avisoSemMaquina,
      this.alertaComp,
      h('div.compor-barra',
        h('div.compor-controles',
          h('div.compor-grupo', this.avQuem, this.selAgente),
          h('div.compor-grupo', this.selNo, this.campoPasta, this.listaPastas),
          this.btOpcoes,
          this.btAnexar,
          this.btAgendar,
        ),
        h('div.compor-enviar',
          h('span.compor-dica.so-fino', 'Enter manda'),
          this.btMandar,
        ),
      ),
      this.painelOpcoes,
    );

    this.agoraCont = h('span.contador-aba', '0');
    this.agoraFaixa = h('div.agora-faixa', { 'aria-label': 'Conversas ativas agora' });
    this.secAgora = h('section.agora-sec', { 'aria-label': 'Trabalhando agora' },
      h('div.sec-cab',
        h('div.sec-tit', h('h2', 'Trabalhando agora'), this.agoraCont),
        botao('Ver conversas', { classe: 'fantasma pequeno', 'data-acao': 'ver-conversas' }, () => this.aoVerConversas && this.aoVerConversas()),
      ),
      this.agoraFaixa,
    );

    this.chips = new Map();
    const barraAbas = h('div.sub-abas', { role: 'tablist', 'aria-label': 'Filtrar pedidos da caixa' },
      SUBVISTAS_CAIXA.map(([id, rot]) => {
        const cont = h('span.sub-cont', '0');
        const b = h('button.sub-aba', {
          type: 'button',
          role: 'tab',
          'aria-selected': id === this.filtro ? 'true' : 'false',
          'data-subvista': id,
        }, rot, ' ', cont);
        b.addEventListener('click', () => {
          this.filtro = id;
          estado.subvista.caixa = id;
          for (const [k, obj] of this.chips) obj.bt.setAttribute('aria-selected', k === id ? 'true' : 'false');
          this.renderLista();
        });
        this.chips.set(id, { bt: b, cont });
        return b;
      }),
    );

    this.campoBusca = h('input.campo.caixa-busca', {
      type: 'search',
      placeholder: 'Buscar na caixa',
      'aria-label': 'Buscar na caixa',
    });
    const aoBuscar = () => {
      this.busca = normalizarBusca(this.campoBusca.value.trim());
      this.renderLista();
    };
    this.campoBusca.addEventListener('input', aoBuscar);
    this.campoBusca.addEventListener('search', aoBuscar);

    this.selQuemFiltro = h('select.campo.caixa-quem', { 'aria-label': 'Filtrar por agente' });
    this.selQuemFiltro.addEventListener('change', () => {
      this.quem = this.selQuemFiltro.value;
      this.renderLista();
    });

    this.lista = h('ul.lista.caixa-lista', { 'aria-label': 'Pedidos da caixa' });
    this.corpoLista = h('div.caixa-corpo');
    this.avisoLeitura = h('div.nota.leitura-area', { role: 'status', hidden: true, 'data-somente-leitura': '1' },
      'Somente leitura nesta área: você acompanha os pedidos, mas não abre conversa nova aqui.');

    limpar(this.raiz,
      h('div.vista-cab.caixa-cab', h('h1', 'Caixa')),
      this.elCompor,
      this.avisoLeitura,
      this.secAgora,
      h('section.caixa-sec', { 'aria-label': 'Pedidos' },
        h('div.caixa-barra', barraAbas, h('div.caixa-filtros', this.selQuemFiltro, this.campoBusca)),
        this.corpoLista,
      ),
    );
    this.compartilhado = typeof location !== 'undefined' && (/[?&]compartilhado=(\w{1,16})/.exec(location.search) || [])[1];
    if (this.compartilhado) this.n3aFaz(() => {});
  }

  focarCompositor() {
    if (this.campoTexto) this.campoTexto.focus();
  }

  
  n3aFaz(fn) {
    this.n3aP ||= import('./lazy/n3a-caixa.js').then((m) => (m.ligar(this), m), (e) => {
      this.n3aP = null;
      throw e;
    });
    return this.n3aP.then(fn, () => false);
  }

  filtrarPorAgente(agente) {
    this.quem = agente || '';
    this.selQuemFiltro.value = this.quem;
    this.renderLista();
  }

  destruir() {
    clearTimeout(this.ag);
    this.ag = null;
  }

  agendar() {
    if (this.ag) return;
    this.ag = setTimeout(() => {
      this.ag = null;
      if (this.raiz && this.raiz.isConnected) this.renderLista();
    }, 50);
    if (this.ag && typeof this.ag.unref === 'function') this.ag.unref();
  }

  nosAutorizados() {
    return estado.nos.filter((n) => souDonoOuAutorizado(n));
  }

  sincronizarNos() {
    const nos = this.nosAutorizados();
    const conectado = nos.some((n) => n.estado_conexao === 'conectado');
    this.avisoSemMaquina.hidden = nos.length > 0 && conectado;
    const atual = this.selNo.value;
    limpar(this.selNo,
      nos.length
        ? nos.map((n) => h('option', { value: n.no }, `${rotuloNo(n) || n.no} · ${ROTULO_CONEXAO[n.estado_conexao] || txt(n.estado_conexao)}`))
        : h('option', { value: '' }, 'Sem máquina'),
    );
    const esc = nos.find((n) => n.no === atual) || nos.find((n) => n.estado_conexao === 'conectado') || nos[0];
    if (esc) {
      this.selNo.value = esc.no;
      if (this.noCarregado !== esc.no || !this.estadoNo) this.aoTrocarNo();
      else this.preencherNo();
    } else {
      this.estadoNo = null;
      this.noCarregado = null;
      this.preencherNo();
    }
    this.btMandar.disabled = !nos.length || !conectado;
  }

  async aoTrocarNo() {
    const nos = this.nosAutorizados();
    const n = nos.find((x) => x.no === this.selNo.value);
    this.noCarregado = n ? n.no : null;
    this.estadoNo = n && n.ultimo_estado && typeof n.ultimo_estado === 'object' ? n.ultimo_estado : null;
    if (n) {
      const salva = lerPastaSalva(n.no);
      if (salva && !pastaInvalidaParaArea(salva)) this.campoPasta.value = salva;
      else if (pastaInvalidaParaArea(this.campoPasta.value)) this.campoPasta.value = '';
    }
    this.preencherNo();
    if (n && n.estado_conexao === 'conectado' && logado()) {
      const ger = estado.geracaoArea;
      try {
        const { dados } = await api.noEstado(n.no);
        if (!aindaValido(ger)) return; // W-95: retrato que chega depois do sair/troca não entra
        const e = noEstadoDe(dados);
        if (this.selNo.value === n.no && e && typeof e === 'object' && (e.agentes || e.perfis || e.politica)) {
          this.estadoNo = e;
          this.preencherNo();
        }
      } catch {
      }
    }
  }

  preencherNo() {
    const e = this.estadoNo || {};
    const pol = e.politica && typeof e.politica === 'object' ? e.politica : {};
    const permitidos = Array.isArray(pol.agentes_permitidos) ? pol.agentes_permitidos : null;
    const agentes = (Array.isArray(e.agentes) ? e.agentes : []).filter((a) => a && a.instalado && (!permitidos || permitidos.includes(a.agente)));
    const agAnt = this.selAgente.value;
    limpar(this.selAgente,
      agentes.length
        ? agentes.map((a) => h('option', { value: a.agente }, txt(a.agente)))
        : h('option', { value: '' }, 'Agente'),
    );
    if (agentes.some((a) => a.agente === agAnt)) this.selAgente.value = agAnt;

    const pastas = resolverPastasParaArea(pol.pastas_permitidas);
    limpar(this.listaPastas, pastas.map((p) => h('option', { value: p })));
    limpar(this.sugestoesPasta, pastas.map((p) => botao(resumoPasta(p) || p, { classe: 'pequeno', title: p, 'data-pasta': p }, () => {
      this.campoPasta.value = p;
      if (this.selNo.value) salvarPastaNo(this.selNo.value, p);
      this.campoPasta.focus();
    })));
    if ((!this.campoPasta.value || pastaInvalidaParaArea(this.campoPasta.value)) && pastas.length) {
      this.campoPasta.value = pastas[0];
    }

    const modPerm = Array.isArray(pol.modos_permitidos) ? pol.modos_permitidos : null;
    const classes = CLASSES_OFERECIDAS.filter((c) => c === 'pergunta_sempre' || !modPerm || modPerm.includes(c));
    const modoAnt = this.selModo.value;
    limpar(this.selModo, classes.map((c) => h('option', { value: c }, ROTULO_CLASSE_MODO[c])));
    this.selModo.value = (modoAnt && modoAnt !== 'sem_permissao' && classes.includes(modoAnt)) ? modoAnt : 'pergunta_sempre';

    this.aoTrocarAgente();
  }

  aoTrocarAgente() {
    const ag = this.selAgente.value;
    limpar(this.avQuem, criarAvatar(ag || 'agente', 'livre', 'p'));
    const e = this.estadoNo || {};
    const perfis = (Array.isArray(e.perfis) ? e.perfis : []).filter((p) => p && (!p.agente || p.agente === ag));
    const ant = this.selPerfil.value;
    limpar(this.selPerfil,
      perfis.length
        ? perfis.map((p) => h('option', { value: p.nome }, rotuloPerfilCredencial(p, false)))
        : h('option', { value: '' }, 'Sem perfil'),
    );
    if (perfis.some((p) => p.nome === ant)) this.selPerfil.value = ant;

    const n = this.nosAutorizados().find((x) => x.no === this.selNo.value);
    const no = n && n.estado_conexao === 'conectado' ? n.no : '';
    if (!this.sonda || this.sonda.no !== no || this.sonda.ag !== ag) {
      this.sonda = { no, ag };
      for (const sel of [this.selModelo, this.selEsforco]) limpar(sel, h('option', { value: '' }, 'Padrão do agente'));
    }
    if (this.opcoesAbertas) this.n3aFaz((m) => m.sondarOpcoes(this));
  }

  erroComp(msg) {
    this.alertaComp.hidden = !msg;
    this.alertaComp.textContent = msg || '';
  }

  async mandar() {
    this.erroComp('');
    if (!logado()) return;
    if (!podeEscrever()) return this.erroComp('Somente leitura nesta área: não dá para abrir conversa aqui.');
    const texto = this.campoTexto.value.trim();
    const no = this.selNo.value;
    const agente = this.selAgente.value;
    const perfil = this.selPerfil.value;
    const pasta = this.campoPasta.value.trim();
    if (!no || !agente || !perfil) return this.erroComp('Escolha uma máquina conectada, agente e perfil em Opções.');
    if (!/^(\/|[A-Za-z]:[\\/])/.test(pasta)) return this.erroComp('Informe o caminho absoluto da pasta de trabalho.');
    if (texto && bytesUtf8(texto) > LIMITE_TEXTO) return this.erroComp('O pedido passa do limite de 200.000 bytes.');

    const area = estado.areaAtiva;
    const ger = estado.geracaoArea;
    let corpo = {
      no,
      agente,
      perfil,
      pasta,
      area,
      modo: { classe: this.selModo.value || 'pergunta_sempre' },
    };
    if (this.selModelo.value) corpo.modelo = this.selModelo.value;
    if (this.selEsforco.value) corpo.esforco = this.selEsforco.value;
    if (texto) {
      corpo.primeiro_pedido = { texto };
      if (this.rascunhoApp) corpo.primeiro_pedido.origem_entrada = 'compartilhar';
      if (this.contextoTelaAnexado) corpo.primeiro_pedido.contexto_tela = this.contextoTelaAnexado;
    }
    const prep = await this.n3aFaz(async () => ({ c: await this.n3a.preparar(this, corpo) }));
    if (!prep) return this.erroComp('Recarregue a página para enviar.');
    if (!(corpo = prep.c)) return;

    const ass = JSON.stringify(corpo);
    if (ass !== this.assinatura || this.intencao.concluida) {
      this.intencao = new Intencao();
      this.assinatura = ass;
    }

    salvarPastaNo(no, pasta, area);
    this.btMandar.disabled = true;
    try {
      const r = await this.intencao.executar('/api/v1/sessoes', { metodo: 'POST', corpo });
      if (!r) return;
      if (!aindaValido(ger, area)) {
        if (logado()) avisar('O pedido foi aberto na área em que você clicou; ele aparece lá.');
        return;
      }
      if (this.n3a) this.n3a.enviado(this);
      if (r.status === 202 || r.dados.em_andamento) {
        this.campoTexto.value = '';
        avisar('Pedido aceito pela máquina; a conversa aparece assim que abrir.');
        return;
      }
      const res = resultadoDe(r.dados);
      const id = typeof r.dados.sessao === 'string' ? r.dados.sessao : res.sessao;
      this.campoTexto.value = '';
      this.rascunhoApp = null;
      this.contextoTelaAnexado = null;
      this.atualizarPonteApps();
      if (typeof id === 'string') {
        atualizarSessao(id, {
          sessao: id,
          no: corpo.no,
          agente: corpo.agente,
          pasta: corpo.pasta,
          perfil: corpo.perfil,
          area,
          estado: texto ? 'rodando' : 'livre',
          modo: res.modo,
          modelo: res.modelo,
          titulo: texto ? texto.slice(0, 80) : undefined,
          ultima_atividade: new Date().toISOString(),
        });
        emitir('abrir-sessao', { sessao: id, origem: this.btMandar });
      }
    } catch (e) {
      if (e instanceof ErroApi && e.status === 401) return;
      if (!aindaValido(ger, area)) return;
      this.erroComp(`${mensagemAmigavel(e)}${e.codigo ? ` (código ${e.codigo})` : ''}${e.rede ? ' Tente de novo com a mesma chave.' : ''}`);
    } finally {
      this.btMandar.disabled = !this.nosAutorizados().some((n) => n.estado_conexao === 'conectado');
    }
  }

  atualizarPonteApps() { sincronizarPonteComp(this); }

  render() {
    this.aplicarPapel();
    this.sincronizarNos();
    this.renderLista();
  }

  renderLista() {
    const todas = ordenarSessoes([...estado.sessoes.values()]);
    const raizes = todas.filter((s) => !ehFilhaAgrupada(s, estado.sessoes));
    const grupos = new Map(raizes.map((s) => [s.sessao, grupoInfo(s)]));
    raizes.sort((a, b) => (sessaoFixada(b.sessao) - sessaoFixada(a.sessao)) || (grupos.get(b.sessao).ultimaAtividade - grupos.get(a.sessao).ultimaAtividade));
    const filtro = { quem: this.quem, busca: this.busca, textoBuscaFn: textoBusca };
    const ativasBase = ativasPorRaiz(estado.sessoes, pendCount);
    const filtroAtivo = Boolean(this.busca || this.quem);
    const ativas = filtroAtivo ? ativasBase.filter(([s]) => casaGrupo(s, estado.sessoes, filtro)) : ativasBase;
    this.agoraCont.textContent = filtroAtivo && ativas.length !== ativasBase.length
      ? `${ativas.length}/${ativasBase.length}`
      : String(ativas.length);
    if (this.secAgora) {
      if (!ativas.length) this.secAgora.setAttribute('data-vazia', '1');
      else this.secAgora.removeAttribute('data-vazia');
    }
    if (!ativas.length) {
      const msgVazioAgora = filtroAtivo && ativasBase.length
        ? 'Nenhuma conversa ativa combina com a busca.'
        : 'Nenhuma conversa rodando agora — use o campo acima para iniciar um pedido.';
      substituirPreservandoFoco(this.agoraFaixa, h('p.agora-vazio', msgVazioAgora), this.campoTexto);
    } else {
      substituirPreservandoFoco(this.agoraFaixa, ativas.map(([s, g]) => this.cartaoAgora(s, g)), this.campoTexto);
    }

    for (const [id, , pred] of SUBVISTAS_CAIXA) {
      const obj = this.chips.get(id);
      if (obj) obj.cont.textContent = String(raizes.filter((s) => pred(s, grupos.get(s.sessao))).length);
    }

    const agentes = new Set();
    for (const s of todas) if (s.agente) agentes.add(txt(s.agente));
    for (const n of estado.nos) {
      const ags = n && n.ultimo_estado && Array.isArray(n.ultimo_estado.agentes) ? n.ultimo_estado.agentes : [];
      for (const a of ags) if (a && a.agente) agentes.add(txt(a.agente));
    }
    const qAtual = this.quem;
    const agentesOrd = [...agentes].sort();
    const assinaturaQuem = agentesOrd.join('\u0000');
    if (this._quemAssinatura !== assinaturaQuem) {
      this._quemAssinatura = assinaturaQuem;
      limpar(this.selQuemFiltro,
        h('option', { value: '' }, 'Quem: todos'),
        agentesOrd.map((a) => h('option', { value: a }, a)),
      );
    }
    const alvoQuem = agentes.has(qAtual) ? qAtual : '';
    if (this.selQuemFiltro.value !== alvoQuem) this.selQuemFiltro.value = alvoQuem;

    if (estado.sessoesSituacao === 'carregando' && !todas.length) {
      limpar(this.corpoLista, esqueleto(3));
      return;
    }
    if (estado.sessoesSituacao === 'erro' && !todas.length) {
      limpar(this.corpoLista, blocoErro(estado.sessoesErro, () => this.aoRecarregar()));
      return;
    }
    if (!todas.length) {
      limpar(this.corpoLista, h('div.vazio',
        criarAvatar('caixa-vazio', 'dormindo', 'g'),
        h('h2', 'Nenhum pedido ainda'),
        h('p', 'Escreva acima para iniciar uma conversa em uma máquina conectada.'),
      ));
      return;
    }

    const pred = SUBVISTAS_CAIXA.find((x) => x[0] === this.filtro)[2];
    const vis = raizes.filter((s) => pred(s, grupos.get(s.sessao)) && casaGrupo(s, estado.sessoes, filtro));
    if (!vis.length) {
      const temOrq = Boolean(this.caixaOrq && typeof this.caixaOrq.temItensVisiveis === 'function' && this.caixaOrq.temItensVisiveis());
      const titVazio = temOrq ? 'Nenhuma conversa na lista' : 'Nada encontrado';
      const descVazio = temOrq
        ? 'Os pedidos que combinam com a busca estão na fila do roteador acima.'
        : 'Nenhum pedido combina com os filtros atuais.';
      limpar(this.corpoLista, h('div.vazio', h('h2', titVazio), h('p', descVazio)));
      return;
    }

    const ids = new Set(vis.map((s) => s.sessao));
    for (const [id] of this.cartoes) if (!estado.sessoes.has(id)) this.cartoes.delete(id);
    const itens = vis.map((s) => this.cartaoPedido(s).li);
    if (this.lista.parentNode !== this.corpoLista) limpar(this.corpoLista, this.lista);
    if (!mesmosFilhos(this.lista, itens)) this.lista.replaceChildren(...itens);
    for (const [id, c] of this.cartoes) if (!ids.has(id)) c.li.remove();
    this.marcarAberta();
  }

  cartaoAgora(s, g = grupoInfo(s)) {
    const st = g.ativo ? g.estado : s.estado || 'rodando';
    const ep = st === 'esperando_permissao';
    const animar = g.rodando || st === 'rodando';
    const ag = chaveAgente(s);
    const espEl = h('span.esp-id');
    const esp = rotularEspecialista(espEl, s);
    const agEl = rotularAgente(h('span.agente-nome'), s);
    const rot = ep ? 'Por ti' : ROTULO_ESTADO[st] || txt(st);
    const seloCls = `selo${ep ? ' vez' : st === 'rodando' ? ' ok' : ''}`;
    const eq = normalizarEquipe(s.equipe);
    const gastoTxt = textoGastoCurto(s.gasto);
    const chipGasto = gastoTxt ? h('span.gasto-chip.mono.num', { title: dicaGasto(s.gasto), 'data-gasto-sessao': s.sessao }, gastoTxt) : null;
    if (!eq.delegados.length) {
      const bt = h('button.cartao.agora-cartao', {
        type: 'button',
        'data-sessao': s.sessao,
        classe: ep ? 'vez' : '',
      },
        h('div.agora-topo',
          h('span.agente-chip', criarAvatar(ag, st, 'p', undefined, { animar }), esp ? espEl : agEl),
          h('span', { classe: seloCls }, rot),
        ),
        h('div.agora-titulo', txt(s.titulo) || resumoPasta(s.pasta) || s.sessao),
        h('div.agora-meta',
          esp ? h('span.agora-motor', agEl) : null,
          s.no ? h('span', nomeMaquina(s.no)) : null,
          s.pasta ? h('span.mono', resumoPasta(s.pasta)) : null,
          chipGasto,
        ),
      );
      bt.addEventListener('click', () => emitir('abrir-sessao', { sessao: s.sessao, origem: bt }));
      return bt;
    }

    const totalAgentes = Math.max(1 + eq.resumo.total, g.totalAgentes);
    const principal = participantePrincipal(s);
    const abrir = (id, origem) => abrirNoGrupo(s.sessao, id, origem);
    const pilha = criarPilhaAvatares(principal, eq.delegados, {
      max: 4,
      tamanho: 'p',
      animar,
      clicavel: true,
      aoAbrir: abrir,
      sessaoOverflow: s.sessao,
      totalReal: totalAgentes,
    });
    const titTexto = txt(s.titulo) || resumoPasta(s.pasta) || s.sessao;
    const corpoBt = h('button.agora-corpo-bt', {
      type: 'button',
      'data-abrir-sessao': s.sessao,
      'aria-label': `${titTexto}${esp ? ` · ${esp}` : ''} · ${totalAgentes} agentes · ${rot}${gastoTxt ? ` · ${gastoTxt}` : ''}`,
    },
      h('div.agora-titulo', titTexto),
      h('div.agora-meta',
        esp ? espEl : null,
        h('span.agora-ag-cont', `${totalAgentes} agentes`),
        s.no ? h('span', nomeMaquina(s.no)) : null,
        s.pasta ? h('span.mono', resumoPasta(s.pasta)) : null,
        chipGasto,
      ),
    );
    corpoBt.addEventListener('click', () => abrir(s.sessao, corpoBt));
    return h('article.cartao.agora-cartao.agora-multi', {
      'data-sessao': s.sessao,
      classe: ep ? 'vez' : '',
    },
      h('div.agora-topo.agora-topo-multi',
        pilha,
        h('span', { classe: seloCls }, rot),
      ),
      corpoBt,
    );
  }

  cartaoPedido(s) {
    let c = this.cartoes.get(s.sessao);
    if (!c) {
      const av = criarAvatar(chaveAgente(s), s.estado, 'p', undefined, { animar: s.estado === 'rodando' });
      const espEl = h('span.esp-id', { hidden: true });
      const agNome = h('span.agente-nome');
      const tit = h('span.pedido-titulo');
      const hora = h('time.cs-hora');
      const led = h('span.led', { 'aria-hidden': 'true' });
      const est = h('span.cs-estado');
      const maq = h('span.pedido-maq');
      const pasta = h('span.mono.pedido-pasta');
      const gasto = h('span.gasto-chip.mono.num', { hidden: true, 'data-gasto-sessao': s.sessao });
      const pend = h('span.selo.vez.pedido-pend', { hidden: true });
      const bt = h('button.cartao.cartao-sessao.pedido', { type: 'button', 'data-sessao': s.sessao },
        h('div.pedido-topo',
          h('span.agente-chip', av, espEl, agNome),
          h('div.pedido-dir', pend, h('span.pedido-est', led, est), hora),
        ),
        tit,
        h('div.pedido-meta', maq, pasta, gasto),
      );
      bt.addEventListener('click', () => emitir('abrir-sessao', { sessao: s.sessao, origem: bt }));
      const faixaSlot = h('div.pedido-equipe-slot', { hidden: true });
      const li = h('li.pedido-env', bt, faixaSlot);
      c = { li, env: li, bt, faixaSlot, eqAssin: '', av, espEl, agNome, tit, hora, led, est, maq, pasta, gasto, pend };
      this.cartoes.set(s.sessao, c);
    }
    const g = grupoInfo(s);
    const st = g.ativo ? g.estado : (s.estado || 'livre');
    const animar = g.rodando || st === 'rodando';
    c.tit.textContent = txt(s.titulo) || resumoPasta(s.pasta) || s.sessao;
    const esp = rotularEspecialista(c.espEl, s);
    rotularAgente(c.agNome, s);
    c.hora.textContent = tempoRelativo(s.ultima_atividade);
    if (s.ultima_atividade) c.hora.setAttribute('datetime', s.ultima_atividade);
    c.led.className = `led estado-${st}`;
    c.est.textContent = ROTULO_ESTADO[st] || txt(st);
    c.maq.textContent = nomeMaquina(s.no);
    c.pasta.textContent = resumoPasta(s.pasta);
    const gastoTxt = textoGastoCurto(s.gasto);
    c.gasto.hidden = !gastoTxt;
    c.gasto.textContent = gastoTxt;
    if (gastoTxt) c.gasto.setAttribute('title', dicaGasto(s.gasto));
    else c.gasto.removeAttribute('title');
    const np = g.pendentes;
    c.pend.hidden = !np;
    c.pend.textContent = `Por ti (${np})`;
    const vez = st === 'esperando_permissao' || s.estado === 'parada_no_limite' || np > 0;
    const err = s.estado === 'erro';
    c.bt.classList.toggle('vez', vez);
    c.bt.classList.toggle('erro', err);
    c.bt.classList.toggle('fixada', sessaoFixada(s.sessao));
    c.bt.classList.toggle('nao-lida', sessaoNaoLida(s.sessao));
    c.bt.setAttribute('aria-label', `${c.tit.textContent}${esp ? ` · ${esp}` : ''} · ${c.est.textContent}${s.no ? ` · ${nomeMaquina(s.no)}` : ''}${gastoTxt ? ` · ${gastoTxt}` : ''}`);
    definirEstadoAvatar(c.av, st, { animar });

    const eq = normalizarEquipe(s.equipe);
    if (temEquipe(eq)) {
      c.env.classList.add('cartao', 'pedido-com-equipe');
      c.env.classList.toggle('vez', vez);
      c.env.classList.toggle('erro', err);
      c.bt.classList.remove('cartao');
      c.bt.classList.add('pedido-principal');
      c.faixaSlot.hidden = false;
      const expandido = this.equipesExpandidas.has(s.sessao);
      const assin = `${assinaturaEquipe(s.equipe)}|${animar ? 1 : 0}|${expandido ? 1 : 0}`;
      if (assin !== c.eqAssin) {
        c.eqAssin = assin;
        substituirPreservandoFoco(c.faixaSlot, criarFaixaPedidoCaixa(eq, {
          expandido,
          animar,
          aoAlternarExpandir: (novo) => {
            if (novo) this.equipesExpandidas.add(s.sessao);
            else this.equipesExpandidas.delete(s.sessao);
            this.cartaoPedido(s);
          },
          aoAbrir: (id, origem) => abrirNoGrupo(s.sessao, id, origem),
        }), c.bt);
      } else {
        reviverAvataresEm(c.faixaSlot);
      }
    } else {
      c.env.classList.remove('cartao', 'pedido-com-equipe', 'vez', 'erro');
      c.bt.classList.add('cartao');
      c.bt.classList.remove('pedido-principal');
      if (c.eqAssin) {
        c.eqAssin = '';
        substituirPreservandoFoco(c.faixaSlot, null, c.bt);
      }
      c.faixaSlot.hidden = true;
    }
    return c;
  }

  marcarAberta() {
    for (const [id, c] of this.cartoes) {
      const ab = id === estado.sessaoAberta;
      c.bt.classList.toggle('aberta', ab);
      c.env.classList.toggle('aberta', ab && c.env.classList.contains('pedido-com-equipe'));
      if (ab) c.bt.setAttribute('aria-current', 'true');
      else c.bt.removeAttribute('aria-current');
    }
  }
}
