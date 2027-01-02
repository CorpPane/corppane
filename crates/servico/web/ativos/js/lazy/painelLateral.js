// Painel lateral retrátil (Ctrl+\) — módulo lazy (Faixa 2, C-33 / PS-C4).
// Alterna Conversas e Arquivos da VPS. Casca de busca montada 1× + lista reconciliada keyed
// via dom-patch.js para nunca perder foco em <input.lat-busca> durante eventos SSE.
// Largura em degraus fechados data-lat-w="240|280|320|360|420" (zero element.style, PS-C4).
import { h, botao, limpar } from '../dom.js';
import {
  estado, ouvir, validarLista, LARGURAS_LAT, MODOS_LAT,
  lerPref, salvarPref, pendentesDaSessao, sessaoParada, sessaoFixada, sessaoNaoLida, logado, aindaValido, podeEscrever,
} from '../estado.js';
import { ehIndisponivel, mensagemAmigavel } from '../api.js';
import { criarAvatar, definirEstadoAvatar } from '../avatar.js';
import { ordenarSessoes, textoBusca } from '../vistas.js';
import { ehFilhaAgrupada, resumoGrupoSessao, casaGrupo } from '../multiAgente.js';
import { revelarEm } from '../revelar.js';
import { ROTULO_ESTADO, txt, tempoRelativo, resumoPasta } from '../util.js';
import { reconciliarLista, esquecerContainer } from './dom-patch.js';

const $ = (id) => document.getElementById(id);

export class PainelLateral {
  constructor(opcoes = {}) {
    this.aoAbrirSessao = opcoes.aoAbrirSessao || (() => {});
    this.aoAbrirArquivo = opcoes.aoAbrirArquivo || (() => {});
    this.aoCitarArquivo = opcoes.aoCitarArquivo || (() => {});
    this.aoMudarModo = opcoes.aoMudarModo || (() => {});

    this.casca = $('casca');
    this.el = $('painel-lat');
    this.div = $('divisor-lat');
    this.corpo = $('lat-corpo');
    this.btArq = $('bt-lat-arquivos');
    this.btConv = $('bt-lat-conversas');
    this.btFechar = $('bt-lat-fechar');

    this.modo = validarLista(lerPref('nucleo.lat'), MODOS_LAT, 'fechado');
    this.largura = validarLista(lerPref('nucleo.latW'), LARGURAS_LAT, '280');
    this.buscaConv = '';
    this.campoBuscaConv = null;
    this.listaConvEl = null;
    this.arvoreEstado = 'ocioso'; // 'ocioso' | 'carregando' | 'ok' | 'indisponivel' | 'erro'
    this.arvoreItens = [];
    this.arvoreErro = null;
    this.arvoreInst = null;
    this.arvoreHost = null;
    this.promArvore = null;

    this.preparar();
  }

  preparar() {
    this.aplicarAtributos(false);
    if (this.btArq) this.btArq.addEventListener('click', () => this.definirModo('arquivos'));
    if (this.btConv) this.btConv.addEventListener('click', () => this.definirModo('conversas'));
    if (this.btFechar) this.btFechar.addEventListener('click', () => this.definirModo('fechado'));

    this.prepararDivisoria();

    ouvir('sessao', () => { if (this.modo === 'conversas') this.render(); });
    ouvir('sessoes-lista', () => { if (this.modo === 'conversas') this.render(); });
    ouvir('sessao-aberta', () => { if (this.modo === 'conversas') this.render(); });
    ouvir('contador', () => { if (this.modo === 'conversas') this.render(); });
    ouvir('sessao-prefs', () => { if (this.modo === 'conversas') this.render(); });
    ouvir('area-trocada', () => {
      this.arvoreItens = [];
      this.arvoreErro = null;
      if (this.listaConvEl) esquecerContainer(this.listaConvEl);
      if (this.modo === 'arquivos') {
        if (this.arvoreInst) {
          this.arvoreEstado = 'ok';
          this.render();
        } else {
          this.arvoreEstado = 'ocioso';
          this.carregarArvore();
        }
      } else {
        this.arvoreEstado = 'ocioso';
        if (this.modo === 'conversas') this.render();
      }
    });

    ouvir('estado-limpo', () => {
      if (this._tBuscaConv) {
        clearTimeout(this._tBuscaConv);
        this._tBuscaConv = null;
      }
      this.buscaConv = '';
      if (this.campoBuscaConv) this.campoBuscaConv.value = '';
      if (this.listaConvEl) {
        esquecerContainer(this.listaConvEl);
        this.listaConvEl.replaceChildren();
      }
      this.arvoreEstado = 'ocioso';
      this.arvoreItens = [];
      this.arvoreErro = null;
      if (this.arvoreInst) {
        this.arvoreInst.destruir();
        this.arvoreInst = null;
      }
      this.arvoreHost = null;
      if (this.corpo) this.corpo.replaceChildren();
    });
  }

  prepararDivisoria() {
    if (!this.div) return;
    const degraus = LARGURAS_LAT.map(Number);
    const escolherDegrau = (px) => {
      let melhor = degraus[0];
      let dMin = Infinity;
      for (const d of degraus) {
        const dist = Math.abs(px - d);
        if (dist < dMin) { dMin = dist; melhor = d; }
      }
      return String(melhor);
    };
    const aplicarW = (w) => {
      const v = validarLista(w, LARGURAS_LAT, '280');
      if (v === this.largura) return;
      this.largura = v;
      this.aplicarAtributos(true);
    };

    let arr = false;
    this.div.addEventListener('pointerdown', (e) => {
      if (e.pointerType === 'mouse' && e.button !== 0) return;
      if (this.modo === 'fechado') return;
      e.preventDefault();
      arr = true;
      this.div.classList.add('arrastando');
      if (typeof this.div.setPointerCapture === 'function' && e.pointerId !== undefined) {
        try { this.div.setPointerCapture(e.pointerId); } catch { /* noop */ }
      }
    });
    this.div.addEventListener('pointermove', (e) => {
      if (!arr || !this.el) return;
      const r = this.el.getBoundingClientRect();
      aplicarW(escolherDegrau(e.clientX - r.left));
    });
    const soltar = () => {
      if (!arr) return;
      arr = false;
      this.div.classList.remove('arrastando');
    };
    this.div.addEventListener('pointerup', soltar);
    this.div.addEventListener('pointercancel', soltar);
    this.div.addEventListener('lostpointercapture', soltar);
    this.div.addEventListener('dblclick', () => aplicarW('280'));
    this.div.addEventListener('keydown', (e) => {
      const i = LARGURAS_LAT.indexOf(this.largura);
      if (e.key === 'ArrowRight' && i < LARGURAS_LAT.length - 1) {
        e.preventDefault(); aplicarW(LARGURAS_LAT[i + 1]);
      } else if (e.key === 'ArrowLeft' && i > 0) {
        e.preventDefault(); aplicarW(LARGURAS_LAT[i - 1]);
      } else if (e.key === 'Home') {
        e.preventDefault(); aplicarW(LARGURAS_LAT[0]);
      } else if (e.key === 'End') {
        e.preventDefault(); aplicarW(LARGURAS_LAT[LARGURAS_LAT.length - 1]);
      } else if (e.key === 'Enter' || e.key === '0') {
        e.preventDefault(); aplicarW('280');
      }
    });
  }

  aplicarAtributos(salvar = true) {
    const aberto = this.modo !== 'fechado';
    if (this.casca) {
      this.casca.setAttribute('data-lat', this.modo);
      this.casca.setAttribute('data-lat-w', this.largura);
    }
    if (this.el) this.el.hidden = !aberto;
    if (this.div) {
      this.div.hidden = !aberto;
      this.div.setAttribute('aria-valuenow', this.largura);
    }
    if (this.btArq) this.btArq.setAttribute('aria-pressed', this.modo === 'arquivos' ? 'true' : 'false');
    if (this.btConv) this.btConv.setAttribute('aria-pressed', this.modo === 'conversas' ? 'true' : 'false');
    if (salvar) {
      salvarPref('nucleo.lat', this.modo);
      salvarPref('nucleo.latW', this.largura);
    }
  }

  definirModo(novo) {
    const m = validarLista(novo, MODOS_LAT, 'fechado');
    this.modo = m;
    this.aplicarAtributos(true);
    this.aoMudarModo(m);
    if (m === 'arquivos' && this.arvoreEstado === 'ocioso') this.carregarArvore();
    this.render();
  }

  alternar(preferido = 'conversas') {
    this.definirModo(this.modo === 'fechado' ? preferido : 'fechado');
  }

  async garantirArvoreLazy() {
    if (this.arvoreInst) return this.arvoreInst;
    if (this.promArvore) return this.promArvore;
    this.promArvore = (async () => {
      const m = await import('./arvore-vps.js');
      if (!logado()) return null;
      this.arvoreHost = h('div.lat-arvore-host');
      this.arvoreInst = new m.ArvoreVps(this.arvoreHost, {
        aoAbrirArquivo: (it, opc) => this.aoAbrirArquivo(it, opc),
        aoCitar: (cam) => this.aoCitarArquivo(cam),
        aoIndisponivel: () => {
          this.arvoreEstado = 'indisponivel';
          this.render();
        },
      });
      return this.arvoreInst;
    })();
    try {
      return await this.promArvore;
    } finally {
      this.promArvore = null;
    }
  }

  async expandirPasta(caminho) {
    if (!logado() || (estado.eu && estado.eu.capacidades && estado.eu.capacidades.arquivos_vps === false)) return;
    const inst = await this.garantirArvoreLazy();
    if (inst) await inst.expandirPasta(caminho);
  }

  async carregarArvore(caminho = '') {
    if (!logado()) return; // W-95

    if (estado.eu && estado.eu.capacidades && estado.eu.capacidades.arquivos_vps === false) {
      this.arvoreEstado = 'indisponivel';
      this.render();
      return;
    }
    const ger = estado.geracaoArea;
    const area = estado.areaAtiva;
    this.arvoreEstado = 'carregando';
    this.arvoreErro = null;
    this.render();
    try {
      const inst = await this.garantirArvoreLazy();
      if (!inst || !aindaValido(ger, area)) return;
      this.arvoreEstado = 'ok';
      this.render();
      await inst.carregarPasta(caminho, true);
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!aindaValido(ger, area)) return;
      if (ehIndisponivel(e)) {
        this.arvoreEstado = 'indisponivel';
      } else {
        this.arvoreEstado = 'erro';
        this.arvoreErro = e;
      }
      this.render();
    }
  }

  garantirCascaConversas() {
    if (!this.campoBuscaConv) {
      this.campoBuscaConv = h('input.campo.lat-busca', {
        type: 'search',
        placeholder: 'Filtrar conversas…',
        'aria-label': 'Filtrar conversas no painel lateral',
        value: this.buscaConv,
        on: {
          input: (e) => {
            const v = e.target.value.trim().toLowerCase();
            this.buscaConv = v;
            if (this._tBuscaConv) clearTimeout(this._tBuscaConv);
            this._tBuscaConv = setTimeout(() => {
              this._tBuscaConv = null;
              if (this.listaConvEl) this.renderListaConversas(this.listaConvEl);
            }, 120);
          },
        },
      });
    }
    if (!this.listaConvEl) this.listaConvEl = h('div.lat-conv-lista');
    if (this.campoBuscaConv.parentNode !== this.corpo || this.listaConvEl.parentNode !== this.corpo) {
      limpar(this.corpo, this.campoBuscaConv, this.listaConvEl);
    }
  }

  renderConversas() {
    this.garantirCascaConversas();
    const focado = typeof document !== 'undefined' && document.activeElement === this.campoBuscaConv;
    if (!focado && this.campoBuscaConv.value !== this.buscaConv) {
      this.campoBuscaConv.value = this.buscaConv;
    }
    this.renderListaConversas(this.listaConvEl);
  }

  renderListaConversas(alvo) {
    const todas = ordenarSessoes([...estado.sessoes.values()])
      .filter((s) => !ehFilhaAgrupada(s, estado.sessoes) && (!this.buscaConv || casaGrupo(s, estado.sessoes, { busca: this.buscaConv, textoBuscaFn: textoBusca })));
    if (!todas.length) {
      esquecerContainer(alvo);
      limpar(alvo, h('p.apoio.lat-vazio', 'Nenhuma conversa nesta área.'));
      return;
    }
    const grupos = new Map(todas.map((s) => [s.sessao, resumoGrupoSessao(s, estado.sessoes, (id) => pendentesDaSessao(id).length)]));
    const esperando = [], fixadas = [], rodando = [], recentes = [];
    for (const s of todas) {
      const g = grupos.get(s.sessao);
      if (g.esperandoPermissao || sessaoParada(s)) esperando.push(s);
      else if (sessaoFixada(s.sessao)) fixadas.push(s);
      else if (g.rodando) rodando.push(s);
      else if (recentes.length < 30) recentes.push(s);
    }

    const secoes = [
      { id: 'esperando', titulo: 'Esperando por ti', lista: esperando, destaque: true },
      { id: 'fixadas', titulo: 'Fixadas', lista: fixadas, destaque: false },
      { id: 'rodando', titulo: 'Rodando agora', lista: rodando, destaque: false },
      { id: 'recentes', titulo: 'Recentes', lista: recentes, destaque: false },
    ].filter((x) => x.lista.length > 0);

    reconciliarLista(
      alvo,
      secoes,
      (sec) => sec.id,
      (sec) => {
        const titTxt = document.createTextNode('');
        const h3 = h('h3.lat-grupo-tit', sec.destaque ? h('span.aba-ponto.vez', { 'aria-hidden': 'true' }) : null, titTxt);
        const ul = h('ul.lat-lista');
        const el = h('section.lat-grupo', { 'data-grupo': sec.id }, h3, ul);
        el._titTxt = titTxt;
        el._ul = ul;
        return el;
      },
      (secEl, sec) => {
        const rot = `${sec.titulo} (${sec.lista.length})`;
        if (secEl._titTxt.data !== rot) secEl._titTxt.data = rot;
        reconciliarLista(
          secEl._ul,
          sec.lista,
          (s) => s.sessao,
          (s) => {
            const g = grupos.get(s.sessao);
            const stEf = g.ativo ? g.estado : s.estado;
            const av = criarAvatar(txt(s.agente) || s.sessao, stEf, 'pp', undefined, { animar: g.rodando });
            const sp = h('span.lat-item-tit');
            const sub = h('span.apoio');
            const ponto = h('span.conv-nao-lida', { title: 'Não lida', 'aria-label': 'Não lida', hidden: true });
            const bt = h('button.lat-item', {
              type: 'button',
              'data-sessao': s.sessao,
              on: { click: (e) => this.aoAbrirSessao(bt._sessaoId, e.currentTarget) },
            }, av, h('span.lat-item-txt', sp, sub), ponto);
            bt._sessaoId = s.sessao;
            const li = h('li', bt);
            li._bt = bt;
            li._av = av;
            li._sp = sp;
            li._sub = sub;
            li._ponto = ponto;
            li._titAnt = null;
            return li;
          },
          (li, s) => {
            const g = grupos.get(s.sessao);
            const stEf = g.ativo ? g.estado : s.estado;
            const ativa = s.sessao === estado.sessaoAberta;
            const naoLida = sessaoNaoLida(s.sessao);
            const fix = sessaoFixada(s.sessao);
            const titTexto = txt(s.titulo) || resumoPasta(s.pasta) || s.sessao;
            if (li._titAnt !== titTexto) {
              li._titAnt = titTexto;
              li._sp.replaceChildren();
              revelarEm(li._sp, titTexto);
            }
            const agSuf = g.totalAgentes > 1 ? ` · ${g.totalAgentes} agentes` : '';
            const subTxt = `${ROTULO_ESTADO[stEf] || txt(stEf)}${agSuf} · ${tempoRelativo(s.ultima_atividade)}`;
            if (li._sub.textContent !== subTxt) li._sub.textContent = subTxt;
            li._bt._sessaoId = s.sessao;
            li._bt.className = `lat-item${ativa ? ' ativa' : ''}${sec.destaque ? ' vez' : ''}${naoLida ? ' nao-lida' : ''}${fix ? ' fixada' : ''}`;
            li._ponto.hidden = !naoLida;
            definirEstadoAvatar(li._av, stEf, { animar: g.rodando });
          },
        );
      },
    );
  }

  renderArquivos() {
    if (this.arvoreEstado === 'ok' && this.arvoreHost && this.arvoreInst && this.arvoreInst.estadoRaiz !== 'indisponivel') {
      if (this.arvoreHost.parentNode !== this.corpo) limpar(this.corpo, this.arvoreHost);
      this.arvoreInst.render();
      return;
    }
    const areaAtual = estado.areas.find((a) => a.id === estado.areaAtiva);
    const nomeArea = areaAtual ? areaAtual.nome : estado.areaAtiva;
    const cab = h('div.lat-arq-cab',
      h('span.mono.apoio', `/areas/${estado.areaAtiva}`),
      botao('', { classe: 'fantasma pequeno icone', icone: 'recarregar', rotuloAria: 'Atualizar árvore' }, () => this.carregarArvore()),
    );

    if (this.arvoreEstado === 'carregando') {
      limpar(this.corpo, cab, h('p.apoio.lat-vazio', `Lendo arquivos de ${nomeArea}…`));
      return;
    }
    if (this.arvoreEstado === 'erro') {
      const msgErro = mensagemAmigavel(this.arvoreErro);
      const btIa = podeEscrever()
        ? botao('Pedir pra IA', { classe: 'pequeno', icone: 'conversas', 'data-acao': 'pedir-ia', 'data-pedir-ia': 'painel-arquivos-erro' }, () => {
          import('./pedir-ia.js').then((m) => m.pedirPraIa(m.pedidoCorrigirErro({ onde: 'Arquivos da área', mensagem: msgErro, codigo: this.arvoreErro && this.arvoreErro.codigo, status: this.arvoreErro && this.arvoreErro.status })));
        })
        : null;
      limpar(this.corpo, cab,
        h('div.nota',
          h('p', msgErro),
          h('div.acoes',
            botao('Tentar novamente', { classe: 'pequeno' }, () => this.carregarArvore()),
            btIa,
          ),
        ),
      );
      return;
    }

    const btIaDesl = podeEscrever()
      ? botao('Pedir pra IA', { classe: 'primario pequeno', icone: 'conversas', 'data-acao': 'pedir-ia', 'data-pedir-ia': 'painel-arquivos-desligado' }, () => {
        import('./pedir-ia.js').then((m) => m.pedirPraIa(m.pedidoLigarRecurso({ titulo: 'Arquivos da área', detalhe: 'Desligados neste servidor.', secaoConfig: 'servico.toml, domínio do núcleo' })));
      })
      : null;
    limpar(this.corpo, cab,
      h('div.cartao.lat-molde',
        h('h3', 'Arquivos'),
        h('p.apoio', 'Desligados neste servidor.'),
        btIaDesl ? h('div.acoes', btIaDesl) : null,
      ),
    );
  }

  render() {
    if (!this.corpo || this.modo === 'fechado') return;
    if (!logado()) {
      this.corpo.replaceChildren();
      return;
    }
    if (this.modo === 'conversas') this.renderConversas();
    else this.renderArquivos();
  }
}
