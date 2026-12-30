// Painel lateral retrátil (Ctrl+\) alternando Conversas (vivo na Onda 1) e
// Arquivos da VPS (molde canônico /api/v1/areas/{area}/arquivos/arvore?caminho= pronto para Onda 2).
// Largura em degraus fechados data-lat-w="240|280|320|360|420" (zero element.style, PS-C4).
import { h, botao, limpar, icone } from './dom.js';
import {
  estado, ouvir, emitir, validarLista, LARGURAS_LAT, MODOS_LAT,
  lerPref, salvarPref, sinalAreaAtual, pendentesDaSessao, sessaoParada, sessaoFixada, sessaoNaoLida, logado, aindaValido, podeEscrever,
} from './estado.js';
import { api, ehIndisponivel, mensagemAmigavel } from './api.js';
import { criarAvatar } from './avatar.js';
import { ordenarSessoes, textoBusca, normalizarBusca } from './vistas.js';
import { ehFilhaAgrupada, resumoGrupoSessao, casaGrupo } from './multiAgente.js';
import { revelarEm } from './revelar.js';
import { ROTULO_ESTADO, txt, tempoRelativo, resumoPasta } from './util.js';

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
      this.buscaConv = '';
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
        try { this.div.setPointerCapture(e.pointerId); } catch {  }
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
      const m = await import('./lazy/arvore-vps.js');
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

  renderConversas() {
    const campo = h('input.campo.lat-busca', {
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
            this.renderListaConversas(listaEl);
          }, 120);
        },
      },
    });
    const listaEl = h('div.lat-conv-lista');
    this.renderListaConversas(listaEl);
    limpar(this.corpo, campo, listaEl);
  }

  renderListaConversas(alvo) {
    const todas = ordenarSessoes([...estado.sessoes.values()])
      .filter((s) => !(s.substituida_por && estado.sessoes.has(s.substituida_por)) && !ehFilhaAgrupada(s, estado.sessoes))
      .filter((s) => !this.buscaConv || casaGrupo(s, estado.sessoes, { busca: this.buscaConv, textoBuscaFn: textoBusca }));
    if (!todas.length) {
      limpar(alvo, h('p.apoio.lat-vazio', 'Nenhuma conversa nesta área.'));
      return;
    }
    const grupos = new Map(todas.map((s) => [s.sessao, resumoGrupoSessao(s, estado.sessoes, (id) => pendentesDaSessao(id).length)]));
    const esperando = todas.filter((s) => grupos.get(s.sessao).esperandoPermissao || sessaoParada(s));
    const espSet = new Set(esperando);
    const fixadas = todas.filter((s) => !espSet.has(s) && sessaoFixada(s.sessao));
    const fixSet = new Set(fixadas);
    const rodando = todas.filter((s) => !espSet.has(s) && !fixSet.has(s) && grupos.get(s.sessao).rodando);
    const rodSet = new Set(rodando);
    const recentes = todas.filter((s) => !espSet.has(s) && !fixSet.has(s) && !rodSet.has(s)).slice(0, 30);

    const bloco = (titulo, lista, destaque) => {
      if (!lista.length) return null;
      return h('section.lat-grupo',
        h('h3.lat-grupo-tit', destaque ? h('span.aba-ponto.vez', { 'aria-hidden': 'true' }) : null, `${titulo} (${lista.length})`),
        h('ul.lat-lista', lista.map((s) => {
          const g = grupos.get(s.sessao);
          const stEf = g.ativo ? g.estado : s.estado;
          const ativa = s.sessao === estado.sessaoAberta;
          const naoLida = sessaoNaoLida(s.sessao);
          const fix = sessaoFixada(s.sessao);
          const sp = h('span.lat-item-tit');
          revelarEm(sp, txt(s.titulo) || resumoPasta(s.pasta) || s.sessao);
          const agSuf = g.totalAgentes > 1 ? ` · ${g.totalAgentes} agentes` : '';
          return h('li',
            h('button.lat-item', {
              type: 'button',
              classe: `${ativa ? 'ativa' : ''}${destaque ? ' vez' : ''}${naoLida ? ' nao-lida' : ''}${fix ? ' fixada' : ''}`.trim(),
              'data-sessao': s.sessao,
              on: { click: (e) => this.aoAbrirSessao(s.sessao, e.currentTarget) },
            },
              criarAvatar(txt(s.agente) || s.sessao, stEf, 'pp', undefined, { animar: g.rodando }),
              h('span.lat-item-txt',
                sp,
                h('span.apoio', `${ROTULO_ESTADO[stEf] || txt(stEf)}${agSuf} · ${tempoRelativo(s.ultima_atividade)}`),
              ),
              naoLida ? h('span.conv-nao-lida', { title: 'Não lida', 'aria-label': 'Não lida' }) : null,
            ),
          );
        })),
      );
    };

    limpar(alvo,
      bloco('Esperando por ti', esperando, true),
      bloco('Fixadas', fixadas, false),
      bloco('Rodando agora', rodando, false),
      bloco('Recentes', recentes, false),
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
          import('./lazy/pedir-ia.js').then((m) => m.pedirPraIa(m.pedidoCorrigirErro({ onde: 'Arquivos da área', mensagem: msgErro, codigo: this.arvoreErro && this.arvoreErro.codigo, status: this.arvoreErro && this.arvoreErro.status })));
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
        import('./lazy/pedir-ia.js').then((m) => m.pedirPraIa(m.pedidoLigarRecurso({ titulo: 'Arquivos da área', detalhe: 'Desligados neste servidor.', secaoConfig: 'servico.toml, domínio do núcleo' })));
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
