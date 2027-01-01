// Conversa ao vivo (W-20..W-24, C-29, C-30).

import { h, botao, limpar, icone } from './dom.js';
import { criarAvatar, definirEstadoAvatar, pausarAvataresPor } from './avatar.js';
import {
  normalizarEquipe, indicadorCabecalhoEquipe, assinaturaEquipe, criarChipMae, criarFaixaEquipePainel,
  substituirPreservandoFoco,
} from './multiAgente.js';
import { api, chamar, Intencao, ErroApi, mensagemAmigavel, enc, resultadoDe, retratoDe } from './api.js';
import { Fluxo } from './sse.js';
import {
  estado, emitir, ouvir, registrarPermissao, permissaoDeEvento, encerrarPermissao, pendentesDaSessao, atualizarSessao,
  podeEscrever, nomeMaquina,
} from './estado.js';
import { criarCartaoPermissao } from './permissao.js';
import { confirmar, avisar, abrirDialogo } from './dialogos.js';

let ferMod = null;
let promFer = null;
function garantirFer() {
  if (ferMod) return Promise.resolve(ferMod);
  if (!promFer) {
    promFer = import('./lazy/ferramenta.js').then((m) => (ferMod = m), (e) => {
      promFer = null;
      throw e;
    });
  }
  return promFer;
}
const renderFerramenta = (el, it, op) => (ferMod ? ferMod.renderFerramenta(el, it, op) : null);

let fmtMod = null;
let promFmt = null;
function garantirFmt() {
  if (fmtMod) return Promise.resolve(fmtMod);
  if (!promFmt) {
    promFmt = import('./lazy/formatar.js').then((m) => (fmtMod = m), (e) => {
      promFmt = null;
      throw e;
    });
  }
  return promFmt;
}
import {
  ROTULO_ESTADO, ROTULO_FIM, ROTULO_CLASSE_MODO, txt, horaCurta, dataHora, milhar, tokensCurto, bytesUtf8,
  LIMITE_TEXTO, LIMITE_CORPO, resumoPasta, dolar, dolarTurno, tokensResumo, pctSemana, custoAproximado, gastoEfetivo, textoGastoCurto, dicaGasto,
} from './util.js';

export const LOTE_RENDER = 24;
export const LIMITE_PAGINA = 2500;
const EVENTOS_CONHECIDOS = new Set([
  'sessao.aberta', 'sessao.estado', 'sessao.info', 'sessao.perfil_trocado', 'sessao.segundo_plano', 'turno.inicio',
  'mensagem.pedaco', 'ferramenta', 'plano', 'permissao.pedida', 'permissao.encerrada', 'pergunta.pedida',
  'pergunta.respondida', 'uso', 'turno.fim', 'limite', 'conta.estado', 'perfil.login', 'troca', 'fila.mudou',
  'aviso', 'lacuna', 'erro', 'no.estado',
]);

const raf = typeof requestAnimationFrame === 'function' ? requestAnimationFrame : (fn) => setTimeout(fn, 16);
export const PAUSA_AVATARES_ROLAGEM_MS = 180;
export const FLUXO_RESERVA_MS = 500;
const DIVISOR_ESPECIAL = new Set(['recusa', 'limite_de_tokens', 'limite_de_passos']);

export function textoDivisor(motivo, tokens, custoTurno = null) {
  const rotulo = (typeof motivo === 'string' && Object.hasOwn(ROTULO_FIM, motivo) && ROTULO_FIM[motivo]) || 'Fim do turno';
  const partes = [rotulo];
  const ct = custoTurno && typeof custoTurno === 'object' ? custoTurno : null;
  if (Number.isFinite(tokens)) {
    partes.push(`${tokensResumo(tokens)} tokens`);
  } else if (ct && Number.isFinite(Number(ct.tokens_total)) && Number(ct.tokens_total) > 0) {
    partes.push(`${tokensResumo(Number(ct.tokens_total))} tokens`);
  }
  if (ct) {
    const orig = txt(ct.origem_custo);
    const usd = Number.isFinite(Number(ct.custo_usd))
      ? Number(ct.custo_usd)
      : Number.isFinite(Number(ct.custo_micros))
        ? Number(ct.custo_micros) / 1e6
        : NaN;
    if (orig === 'indisponivel') {
      partes.push('sem preço');
    } else if (Number.isFinite(usd) && (usd > 0 || orig === 'informado' || orig === 'estimado' || orig === 'misto' || orig === 'parcial')) {
      partes.push(dolarTurno(usd, { aproximado: custoAproximado(orig) }));
      const pct = pctSemana(ct.pct_semana_20x);
      if (pct) partes.push(`${pct} da semana (20x)`);
    }
  }
  return partes.join(' · ');
}

export class Conversa {
  constructor(sessao, raiz, opcoes = {}) {
    this.sessao = sessao;
    this.raiz = raiz;
    this.o = opcoes;
    this.itens = [];
    this.porChave = new Map();
    this.inicioRender = 0;
    this.ultimoId = 0;
    this.ultimoCursor = '';
    this.info = { ...(estado.sessoes.get(sessao) || { sessao }) };
    this.fila = { parada: false, itens: [] };
    this.plano = null;
    this.uso = null;
    this.comandos = [];
    this.turnoAtivo = null;
    this.sujos = new Set();
    this.agendado = false;
    this.noFim = true;
    this.autoEm = 0;
    this.fluxo = null;
    this.destruida = false;
    this.filaSuja = false;
    this.filaAssin = null;
    this.filaAssinEd = '';
    this.edicao = null;
    this.grudando = 0;
    this.rolagemAgendada = false;
    this.anexos = [];
    this.rascunhoApp = null;
    this.contextoTelaAnexado = null;
    this.envio = null;
    this.subvista = 'conversa';
    this.subvistaTipo = '';
    this.subvistaCtl = null;
    this._mudAssin = '';
    this._mudLista = null;
    this._mudNos = new Map();
    this._assinPlano = '';
    this.usoSujo = false;
    this.planoSujo = false;
    this.modoEquipe = estado.modoEquipeSessao.get(sessao) || 'recolhida';
    this.equipeAssin = '';
    this.equipeModoDesenhado = '';
    this.desligar = [];
    this.montarCasca();
  }

  montarCasca() {
    const s = this.sessao;
    this.avatar = criarAvatar(txt(this.info.agente) || s, this.info.estado || 'livre', 'm', undefined, { animar: this.info.estado !== 'fechada' });
    this.elTitulo = h('div.conv-titulo', { id: `conv-tit-${s}` }, this.tituloTexto());
    this.elEquipeBadge = h('button.selo.ma-cab-badge', {
      type: 'button',
      hidden: true,
      'data-acao': 'equipe-alternar',
      'aria-expanded': 'false',
      on: { click: () => this.alternarEquipe() },
    });
    this.elLed = h('span.led', { 'aria-hidden': 'true' });
    this.elEstado = h('span.estado-txt');
    this.elMeta = h('span.conv-meta');
    this.elUsoProg = h('progress.uso-normal', { max: '100', value: '0' });
    this.elUsoNum = h('span.num', '—');
    this.elUsoGasto = h('span.uso-gasto.mono.tabular', { hidden: true });
    this.btUso = botao('', { classe: 'fantasma pequeno uso-botao', rotuloAria: 'Contexto e gasto', hidden: true }, () => this.dialogoContexto());
    this.btUso.append(this.elUsoProg, this.elUsoNum, this.elUsoGasto);
    this.btMenu = botao('', { classe: 'fantasma icone', icone: 'mais', rotuloAria: 'Ações da conversa', 'aria-haspopup': 'menu', 'aria-expanded': 'false' }, () => this.alternarMenu());
    this.btMenuParar = botao('Cancelar turno', { classe: 'fantasma perigo', role: 'menuitem', hidden: true }, () => { this.fecharMenu(); this.parar(); });
    this.menu = h('div.menu', { role: 'menu', hidden: true },
      botao('Ver plano inteiro', { classe: 'fantasma', role: 'menuitem' }, () => { this.fecharMenu(); this.dialogoPlano(); }),
      botao('Ver contexto e gasto', { classe: 'fantasma', role: 'menuitem' }, () => { this.fecharMenu(); this.dialogoContexto(); }),
      this.btMenuParar,
      this.btMenuEncerrar = botao('Encerrar conversa', { classe: 'fantasma perigo', role: 'menuitem', 'data-acao': 'fechar-sessao' }, () => { this.fecharMenu(); this.encerrarSessao(); }),
    );
    this.menu.addEventListener('keydown', (e) => {
      if (e.key === 'Escape') {
        e.stopPropagation();
        this.fecharMenu(true);
      }
    });
    this.subAbas = new Map();
    this.elPlano = botao('', { classe: 'plano-faixa', hidden: true, 'aria-label': 'Ver plano' }, () => this.dialogoPlano());
    this.elVistasExtra = h('div.cvp-vistas-extra', this.elPlano);
    const barraSub = h('div.cvp-vistas', { role: 'tablist', 'aria-label': 'Sub-vistas da conversa' },
      [['conversa', 'Conversa'], ['mudancas', 'Mudanças'], ['pasta', 'Pasta'], ['terminal', 'Terminal']].map(([id, rot]) => {
        const b = h('button.cvp-aba', {
          type: 'button',
          role: 'tab',
          'aria-selected': id === 'conversa' ? 'true' : 'false',
          'data-cvp-vista': id,
        }, rot);
        b.addEventListener('click', () => this.trocarSubvista(id));
        this.subAbas.set(id, b);
        return b;
      }),
      this.elVistasExtra,
    );
    this.btVoltar = botao('', { classe: 'fantasma icone so-estreito', icone: 'voltar', rotuloAria: 'Voltar', 'data-acao': 'voltar' }, () => this.o.aoFechar && this.o.aoFechar());
    this.btFechar = botao('', { classe: 'fantasma icone so-largo', icone: 'fechar', rotuloAria: 'Fechar conversa', 'data-acao': 'fechar' }, () => this.o.aoFechar && this.o.aoFechar());
    const topo = h('header.conv-topo',
      h('div.conv-linha',
        this.btVoltar,
        this.avatar,
        h('div.conv-id', h('div.conv-tit-linha', this.elTitulo, this.elEquipeBadge), h('div.conv-sub', h('span.estado-rot', this.elLed, this.elEstado), this.elMeta)),
        h('div.conv-acoes',
          this.btUso,
          botao('', { classe: 'fantasma icone so-largo', icone: 'foco', rotuloAria: 'Modo Foco', 'aria-pressed': 'false', 'data-acao': 'foco' }, (e) => {
            const ligado = this.o.aoFoco ? this.o.aoFoco() : false;
            e.currentTarget.setAttribute('aria-pressed', ligado ? 'true' : 'false');
          }),
          this.btMenu,
          this.menu,
          this.btFechar,
        ),
      ),
      barraSub,
    );
    this.elChipMae = h('div.conv-mae-slot', { hidden: true });
    this.elFaixaEquipe = h('div.conv-equipe-slot', { hidden: true });
    this.faixas = h('div.conv-faixas');
    this.faixaReconexao = h('div.faixa', { hidden: true, role: 'status' }, 'Reconectando ao fluxo ao vivo…');
    this.faixaConfig = h('div.faixa.marca', { hidden: true }, 'Esta máquina tem política gerenciada ativa (configuração imposta) para o agente.');
    this.faixas.append(this.faixaReconexao, this.faixaConfig);

    this.lt = h('div.linha-tempo', { role: 'log', 'aria-label': 'Linha do tempo da conversa', 'aria-live': 'off', tabindex: '0' });
    this.btAnteriores = botao('Carregar mensagens anteriores', { classe: 'pequeno lt-anteriores', hidden: true }, () => this.renderAnteriores());
    this.btNovas = botao('Novas mensagens', { classe: 'primario pequeno novas-mensagens', hidden: true }, () => this.rolarAoFim(true));
    this.lt.addEventListener('scroll', () => this.aoRolar());
    this.caixaLt = h('div.linha-tempo-caixa', this.lt, this.btNovas);
    this.painelSub = h('div.cvp-sub', { hidden: true });

    this.faixaPerm = h('div.faixa-permissao', { hidden: true, role: 'status' }, h('span.txt'), botao('Ver', { classe: 'pequeno' }, () => this.irParaPermissao()));
    this.elFila = h('div.fila', { hidden: true, 'aria-label': 'Fila de pedidos' });
    this.compositor = this.montarCompositor();
    this.leitura = h('div.leitura', { hidden: true }, 'Conversa encerrada · o histórico fica em modo leitura.');
    this.rodape = h('footer.rodape', this.faixaPerm, this.elFila, this.compositor, this.leitura);

    limpar(this.raiz, topo, this.elChipMae, this.elFaixaEquipe, this.faixas, this.caixaLt, this.painelSub, this.rodape);
    this.raiz.setAttribute('aria-labelledby', `conv-tit-${s}`);
    this.atualizarCabecalho();

    this.desligar.push(ouvir('permissao', (reg) => {
      if (reg.p.sessao === this.sessao) this.atualizarFaixaPermissao();
    }));
    this.desligar.push(ouvir('sessao', (ses) => {
      if (!ses || ses.sessao !== this.sessao || this.destruida) return;
      if (ses.equipe && typeof ses.equipe === 'object') {
        this.info.equipe = ses.equipe;
        this.atualizarEquipe();
      }
      if (ses.gasto && typeof ses.gasto === 'object') {
        this.info.gasto = this.info.gasto && typeof this.info.gasto === 'object'
          ? { ...this.info.gasto, ...ses.gasto }
          : { ...ses.gasto };
        this.atualizarUso();
      }
    }));
    this.desligar.push(ouvir('conta-estado', (d) => this.n3aFaz((m) => m.contaEstado(this, d, 1))));
    this.desligar.push(ouvir('app-tela-atualizada', () => this.atualizarPonteApps()));
    if (estado.telasApp && estado.telasApp.size) this.atualizarPonteApps();
    if (typeof IntersectionObserver === 'function') {
      this.io = new IntersectionObserver((ents) => {
        for (const e of ents) e.target._visivel = e.isIntersecting;
        this.atualizarFaixaPermissao();
      }, { root: this.lt });
    }
  }

  trocarSubvista(id) {
    this.subvista = id;
    for (const [k, b] of this.subAbas) b.setAttribute('aria-selected', k === id ? 'true' : 'false');
    const ehConv = id === 'conversa';
    this.caixaLt.hidden = !ehConv;
    this.rodape.hidden = !ehConv;
    this.painelSub.hidden = ehConv;
    if (ehConv) this.desmontarSubvista();
    else this.renderSubvista();
  }

  desmontarSubvista() {
    if (this.subvistaCtl && typeof this.subvistaCtl.destruir === 'function') this.subvistaCtl.destruir();
    this.subvistaCtl = null;
    this.subvistaTipo = '';
    this._mudAssin = '';
    this._mudLista = null;
    this._mudNos.clear();
  }

  renderSubvista() {
    const fers = this.itens.filter((it) => it && it.tipo === 'ferramenta' && it.dados);
    if (this.subvista === 'mudancas') {
      if (this.subvistaCtl) this.desmontarSubvista();
      const mud = fers.filter((it) => it.dados.tipo === 'editar' || (Array.isArray(it.dados.conteudo) && it.dados.conteudo.some((c) => c && (c.tipo === 'mudanca' || c.tipo === 'dif'))));
      if (!mud.length) {
        if (this._mudAssin !== 'vazio') {
          this._mudAssin = 'vazio';
          this._mudLista = null;
          this._mudNos.clear();
          limpar(this.painelSub, h('div.em-breve.cartao', h('h2', 'Nenhuma mudança registrada'), h('p', 'Edições e diffs executados nesta conversa aparecem aqui conforme o agente altera arquivos.')));
        }
        return;
      }
      if (!ferMod) {
        garantirFer().then(() => { if (!this.destruida && this.subvista === 'mudancas') this.renderSubvista(); }, () => {});
        return;
      }
      const assin = mud.map((it) => `${it.chave || it.dados.chamada}:${it.dados.estado || ''}:${(it.dados.conteudo || []).length}`).join('|');
      if (this._mudAssin === assin && this._mudLista && this._mudLista.parentNode === this.painelSub) return;
      this._mudAssin = assin;
      if (!this._mudLista || this._mudLista.parentNode !== this.painelSub) {
        this._mudLista = h('div.lista');
        this._mudNos.clear();
        limpar(this.painelSub, this._mudLista);
      }
      const desejados = [];
      const vistos = new Set();
      for (const it of mud) {
        const k = it.chave || it.dados.chamada;
        vistos.add(k);
        const ant = this._mudNos.get(k) || null;
        const no = ant ? renderFerramenta(ant, it, { sessao: this.sessao }) : renderFerramenta(null, it, { sessao: this.sessao });
        if (ant && no !== ant && typeof ant.replaceWith === 'function') ant.replaceWith(no);
        this._mudNos.set(k, no);
        desejados.push(no);
      }
      for (const [k, no] of this._mudNos) {
        if (!vistos.has(k)) {
          no.remove();
          this._mudNos.delete(k);
        }
      }
      const pai = this._mudLista;
      if (typeof pai.insertBefore === 'function') {
        let cur = pai.firstChild;
        for (const no of desejados) {
          if (no === cur) cur = cur.nextSibling;
          else pai.insertBefore(no, cur);
        }
      } else {
        const iguais = pai.childNodes.length === desejados.length && desejados.every((n, i) => pai.childNodes[i] === n);
        if (!iguais) limpar(pai, desejados);
      }
      return;
    }
    if (this.subvista === 'terminal' || this.subvista === 'pasta') {
      if (this.subvistaTipo === this.subvista && this.subvistaCtl) {
        if (typeof this.subvistaCtl.atualizar === 'function') this.subvistaCtl.atualizar(this);
        return;
      }
      this.desmontarSubvista();
      const alvo = this.subvista;
      import('./lazy/conversa-subabas.js').then((m) => {
        if (this.destruida || this.subvista !== alvo) return;
        this.subvistaTipo = alvo;
        this.subvistaCtl = m.montarSubvistaConversa(alvo, this, this.painelSub);
      });
    }
  }

  tituloTexto() {
    return txt(this.info.titulo) || resumoPasta(this.info.pasta) || txt(this.sessao);
  }

  atualizarCabecalho() {
    const st = this.info.estado || 'livre';
    this.elTitulo.textContent = this.tituloTexto();
    this.elLed.className = `led estado-${st}`;
    this.elEstado.textContent = ROTULO_ESTADO[st] || txt(st);
    const maqNome = nomeMaquina(this.info.no);
    const meta = [txt(this.info.agente), resumoPasta(this.info.pasta), maqNome].filter(Boolean).join(' · ');
    this.elMeta.textContent = meta;
    definirEstadoAvatar(this.avatar, st, { animar: st !== 'fechada' });
    const fechada = st === 'fechada';
    const soLeitura = !podeEscrever();
    this.compositor.hidden = fechada || soLeitura;
    this.leitura.hidden = !fechada && !soLeitura;
    const subst = txt(this.info.substituida_por);
    if (fechada && subst) {
      const novaInfo = estado.sessoes.get(subst);
      const rotuloNova = novaInfo && (txt(novaInfo.modelo) || txt(novaInfo.agente))
        ? ` (${txt(novaInfo.modelo) || txt(novaInfo.agente)})`
        : '';
      limpar(
        this.leitura,
        h('span', `Limite atingido — esta conversa continuou automaticamente em outro modelo${rotuloNova}. `),
        botao('Abrir continuação', () => emitir('abrir-sessao', { sessao: subst, emAba: !!this.aoFecharAba }), { classe: 'primario pequeno' }),
      );
    } else {
      this.leitura.textContent = fechada
        ? 'Conversa encerrada · o histórico fica em modo leitura.'
        : 'Somente leitura nesta área: você acompanha a conversa, mas não manda mensagens nem comandos.';
    }
    const ocupada = st === 'rodando' || st === 'esperando_permissao';
    this.btParar.hidden = !ocupada || soLeitura;
    if (this.btMenuParar) this.btMenuParar.hidden = !ocupada || soLeitura;
    if (this.btMenuEncerrar) this.btMenuEncerrar.hidden = fechada || soLeitura;
    this.btEnviar.setAttribute('aria-label', ocupada ? 'Pôr na fila' : 'Enviar');
    this.btEnviar.lastChild.textContent = ocupada ? 'Pôr na fila' : 'Enviar';
    this.faixaConfig.hidden = !(this.info.config_imposta && this.info.config_imposta.ativa === true);
    this.atualizarUso();
    this.atualizarPlano();
    this.atualizarAjustes();
    this.atualizarEquipe();
    if (this.subvista !== 'conversa') this.renderSubvista();
    if (this.n3a) this.n3a.cabecalho(this);
  }

  alternarEquipe() {
    this.modoEquipe = this.modoEquipe === 'recolhida' ? 'padrao' : 'recolhida';
    estado.modoEquipeSessao.set(this.sessao, this.modoEquipe);
    this.atualizarEquipe(true);
  }

  atualizarEquipe(forcar = false) {
    const eq = normalizarEquipe(this.info.equipe);
    const animar = (this.info.estado || 'livre') !== 'fechada';
    const assin = `${assinaturaEquipe(this.info.equipe)}|${animar ? 1 : 0}`;
    if (!forcar && assin === this.equipeAssin && this.modoEquipe === this.equipeModoDesenhado) return;
    this.equipeAssin = assin;
    this.equipeModoDesenhado = this.modoEquipe;

    const ind = indicadorCabecalhoEquipe(eq.resumo);
    const temDel = eq.delegados.length > 0 || eq.superadas.length > 0;
    if (ind || temDel) {
      this.elEquipeBadge.hidden = false;
      this.elEquipeBadge.className = `selo ma-cab-badge${ind ? ` ${ind.tom}` : ''}`;
      this.elEquipeBadge.textContent = ind ? ind.texto : String(eq.resumo.total || eq.superadas.length);
      const rot = ind ? `${ind.rotulo}. Abrir ou recolher equipe` : `${eq.resumo.total || eq.superadas.length} delegados. Abrir ou recolher equipe`;
      this.elEquipeBadge.setAttribute('aria-label', rot);
      this.elEquipeBadge.setAttribute('title', rot);
      this.elEquipeBadge.setAttribute('aria-expanded', this.modoEquipe !== 'recolhida' ? 'true' : 'false');
    } else {
      this.elEquipeBadge.hidden = true;
      this.elEquipeBadge.textContent = '';
    }

    const focoReserva = [this.btFechar, this.btVoltar, this.btMenu, this.texto];
    if (eq.mae) {
      this.elChipMae.hidden = false;
      substituirPreservandoFoco(this.elChipMae, criarChipMae(eq.mae, {
        modo: 'chat',
        aoAbrir: (id, origem) => emitir('abrir-sessao', { sessao: id, origem }),
      }), focoReserva);
    } else {
      substituirPreservandoFoco(this.elChipMae, null, focoReserva);
      this.elChipMae.hidden = true;
    }

    const faixa = criarFaixaEquipePainel(eq, {
      modo: this.modoEquipe,
      animar,
      aoMudarModo: (novoModo) => {
        this.modoEquipe = novoModo;
        estado.modoEquipeSessao.set(this.sessao, novoModo);
        this.atualizarEquipe(true);
      },
      aoAbrir: (id, origem, ev) => (ev && (ev.metaKey || ev.ctrlKey)
        ? emitir('abrir-sessao', { sessao: id, origem, emAba: true })
        : this.n3aFaz((m) => m.abrirDelegado(this, id, origem, ev))),
    });
    if (faixa) {
      this.elFaixaEquipe.hidden = false;
      substituirPreservandoFoco(this.elFaixaEquipe, faixa, focoReserva);
      if (this.modoEquipe !== 'recolhida') this.n3aFaz((m) => m.enriquecerEquipe(this, this.info.equipe));
    } else {
      substituirPreservandoFoco(this.elFaixaEquipe, null, focoReserva);
      this.elFaixaEquipe.hidden = true;
    }
  }

  atualizarUso() {
    const u = this.uso || (this.info.contexto && { contexto_usado: this.info.contexto.usado, janela: this.info.contexto.janela });
    const temCtx = !!(u && Number.isFinite(u.contexto_usado) && Number.isFinite(u.janela) && u.janela > 0);
    const g = this.info.gasto;
    const gEf = gastoEfetivo(g);
    const gTxt = textoGastoCurto(g);
    if (!temCtx && !gTxt) {
      this.btUso.hidden = true;
      return;
    }
    this.btUso.hidden = false;
    const aria = [];
    if (temCtx) {
      const pct = Math.min(100, Math.round((u.contexto_usado / u.janela) * 100));
      this.elUsoProg.hidden = false;
      this.elUsoProg.max = 100;
      this.elUsoProg.value = pct;
      this.elUsoProg.className = pct > 95 ? 'uso-critico' : pct > 80 ? 'uso-alerta' : 'uso-normal';
      this.elUsoNum.hidden = false;
      this.elUsoNum.textContent = `${tokensCurto(u.contexto_usado)} · ${pct}%`;
      aria.push(`Contexto usado: ${milhar(u.contexto_usado)} de ${milhar(u.janela)} tokens (${pct}%)`);
    } else {
      this.elUsoProg.hidden = true;
      this.elUsoNum.hidden = true;
    }
    if (gEf) {
      const orig = txt(gEf.origem_custo);
      const usd = Number.isFinite(Number(gEf.custo_usd)) ? Number(gEf.custo_usd) : (Number(gEf.custo_micros) || 0) / 1e6;
      const soValor = orig === 'indisponivel'
        ? 'sem preço'
        : (Number.isFinite(usd) && (usd > 0 || orig === 'informado' || orig === 'estimado' || orig === 'misto' || orig === 'parcial'))
          ? dolar(usd, { aproximado: custoAproximado(orig) })
          : '';
      this.elUsoGasto.hidden = false;
      this.elUsoGasto.textContent = temCtx ? (soValor || gTxt) : gTxt;
      aria.push(`Gasto: ${dicaGasto(g)}`);
    } else {
      this.elUsoGasto.hidden = true;
      this.elUsoGasto.textContent = '';
    }
    const rotulo = aria.join(' · ');
    this.btUso.setAttribute('aria-label', rotulo);
    this.btUso.setAttribute('title', rotulo);
    this.btUso.classList.toggle('com-gasto', Boolean(gEf));
  }

  atualizarPlano() {
    const passos = this.plano && Array.isArray(this.plano.passos) ? this.plano.passos : [];
    if (!passos.length) {
      this._assinPlano = '';
      this.elPlano.hidden = true;
      return;
    }
    const iAtual = passos.findIndex((p) => p.estado === 'em_andamento');
    const feitos = passos.filter((p) => p.estado === 'concluido').length;
    const n = iAtual >= 0 ? iAtual + 1 : Math.min(passos.length, feitos + 1);
    const atual = passos[iAtual >= 0 ? iAtual : Math.min(passos.length - 1, feitos)];
    const assin = `${n}/${passos.length}:${txt(atual && atual.conteudo)}:${passos.map((p) => p.estado).join(',')}`;
    if (this._assinPlano === assin && !this.elPlano.hidden) return;
    this._assinPlano = assin;
    const blocos = h('span.plano-blocos', { 'aria-hidden': 'true' },
      passos.map((p) => h(`i${p.estado === 'concluido' ? '.feito' : p.estado === 'em_andamento' ? '.agora' : ''}`)));
    limpar(this.elPlano, blocos, h('span.num', `passo ${n} de ${passos.length}`), h('span.plano-passo-atual', txt(atual && atual.conteudo)));
    this.elPlano.setAttribute('aria-label', `Plano: passo ${n} de ${passos.length}. Ver plano inteiro`);
    this.elPlano.hidden = false;
  }

  alternarMenu() {
    const abrir = this.menu.hidden;
    this.menu.hidden = !abrir;
    this.btMenu.setAttribute('aria-expanded', abrir ? 'true' : 'false');
    if (abrir) {
      const p = this.menu.querySelector('button');
      if (p) p.focus();
      this.fecharFora = (e) => {
        if (!this.menu.contains(e.target) && e.target !== this.btMenu && !this.btMenu.contains(e.target)) this.fecharMenu();
      };
      document.addEventListener('pointerdown', this.fecharFora);
    }
  }
  fecharMenu(focar) {
    this.menu.hidden = true;
    this.btMenu.setAttribute('aria-expanded', 'false');
    if (this.fecharFora) document.removeEventListener('pointerdown', this.fecharFora);
    if (focar) this.btMenu.focus();
  }
  menuAberto() {
    return !this.menu.hidden;
  }

  dialogoPlano() {
    const passos = this.plano && Array.isArray(this.plano.passos) ? this.plano.passos : [];
    const rot = { pendente: 'depois', em_andamento: 'agora', concluido: 'feito' };
    abrirDialogo({
      titulo: 'Plano da sessão',
      corpo: [passos.length
        ? h('ol.plano-lista', passos.map((p) => h('li', txt(p.conteudo), ' ', h(`span.selo${p.estado === 'concluido' ? '.ok' : p.estado === 'em_andamento' ? '.marca' : ''}`, rot[p.estado] || txt(p.estado)), ' ', h('span.apoio', `prioridade ${txt(p.prioridade)}`))))
        : h('p.apoio', 'Esta sessão ainda não tem plano.')],
    });
  }

  
  n3aFaz(fn) {
    this.n3aP ||= import('./lazy/n3a-conversa.js').then((m) => (m.ligar(this), m), (e) => {
      this.n3aP = null;
      throw e;
    });
    return this.n3aP.then((m) => this.destruida || fn(m), () => false);
  }

  async dialogoContexto() {
    const { abrirDialogoGastoSessao } = await import('./lazy/gasto-dialogo.js');
    return abrirDialogoGastoSessao({ info: this.info, uso: this.uso || {}, origem: this.btUso, turno: this.ultimoTurnoComGasto() });
  }

  
  ultimoTurnoComGasto() {
    const mapa = this.info.gasto && this.info.gasto.por_turno;
    if (!mapa || typeof mapa !== 'object') return null;
    for (let i = this.itens.length - 1; i >= 0; i--) {
      const it = this.itens[i];
      if (it && it.tipo === 'divisor' && it.turno && Object.hasOwn(mapa, it.turno)) return mapa[it.turno];
    }
    return null;
  }

  async encerrarSessao() {
    if (!podeEscrever()) return; // C-F6
    const ok = await confirmar({ titulo: 'Encerrar sessão?', texto: 'A sessão será fechada no nó. O histórico continua disponível em modo leitura.', rotuloOk: 'Encerrar sessão', perigo: true });
    if (!ok) return;
    try {
      const r = await new Intencao().executar(`/api/v1/sessoes/${enc(this.sessao)}/fechar`, { metodo: 'POST', corpo: {} });
      if (r && r.status === 202) avisar('Comando aceito pelo nó; aguardando a conclusão ao vivo.');
    } catch (e) {
      avisar(`${mensagemAmigavel(e)} (${e.codigo || 'erro'})`, true);
    }
  }

  montarCompositor() {
    this.texto = h('textarea.comp-texto', { rows: '1', placeholder: 'Mensagem para o agente', 'aria-label': 'Mensagem', 'aria-autocomplete': 'list', 'aria-controls': `cmds-${this.sessao}` });
    this.menuCmd = h('ul.comandos-menu', { id: `cmds-${this.sessao}`, role: 'listbox', hidden: true, 'aria-label': 'Comandos do agente' });
    this.btAnexar = botao('', { classe: 'fantasma icone', icone: 'anexar', rotuloAria: 'Anexar arquivo' }, () => this.arquivo.click());
    this.arquivo = h('input', { type: 'file', multiple: true, hidden: true, 'aria-hidden': 'true', tabindex: '-1' });
    this.arquivo.addEventListener('change', () => this.lerAnexos());
    this.btParar = botao('Parar', { classe: 'perigo', icone: 'parar', hidden: true, 'data-acao': 'parar' }, () => this.parar());
    this.btEnviar = botao('Enviar', { classe: 'primario', icone: 'enviar', rotuloAria: 'Enviar', 'data-acao': 'enviar' }, () => this.enviar());
    this.elRascunhoApp = h('div.comp-rascunho-app', { hidden: true });
    this.elTelasApp = h('div.comp-telas-barra', { hidden: true });
    this.elAnexos = h('div.anexos', { hidden: true });
    this.selModo = h('select.campo', { 'aria-label': 'Modo de permissão', hidden: true });
    this.selModelo = h('select.campo', { 'aria-label': 'Modelo', hidden: true });
    this.selEsforco = h('select.campo', { 'aria-label': 'Esforço', hidden: true });
    this.selModo.addEventListener('change', () => this.definir('modo', this.selModo));
    this.selModelo.addEventListener('change', () => this.definir('modelo', this.selModelo));
    this.selEsforco.addEventListener('change', () => this.definir('esforco', this.selEsforco));
    this.erroComp = h('div.alerta', { role: 'alert', hidden: true });
    this.texto.addEventListener('keydown', (e) => this.teclaCompositor(e));
    this.texto.addEventListener('focus', () => this.n3aFaz(() => {}), { once: true });
    this.texto.addEventListener('input', () => {
      this.n3aFaz(() => this.n3a && this.n3a.aoDigitar(this));
      if (this.envio && this.envio.assinatura !== this.assinaturaEnvio()) this.envio = null;
    });
    return h('div.compositor',
      this.menuCmd,
      this.erroComp,
      this.elRascunhoApp,
      this.elTelasApp,
      this.elAnexos,
      h('div.comp-linha', this.btAnexar, this.texto, this.btParar, this.btEnviar),
      h('div.comp-ajustes', this.selModo, this.selModelo, this.selEsforco),
      this.arquivo,
    );
  }

  aplicarRascunhoApp(rasc) {
    import('./lazy/apps-palco.js').then((m) => m.aplicarRascunhoNoAlvo(rasc, this, () => this));
  }
  atualizarPonteApps() { sincronizarPonteComp(this); }
  montarCartaoApp34(dados) {
    const host = h('div.cartao-app34-host');
    this.lt.append(host);
    import('./lazy/apps-palco.js').then((m) => !this.destruida && host.isConnected && m.montarCartaoApp34(host, { ...dados, sessaoId: this.sessao }));
    return host;
  }

  assinaturaEnvio() {
    return `${this.texto.value}\u0000${this.anexos.map((a) => a.nome + ':' + a.tamanho).join('|')}`;
  }

  teclaCompositor(e) {
    if (this.n3a && this.n3a.tecla(this, e)) return;
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && ponteiroFino()) {
      e.preventDefault();
      this.enviar();
    }
  }

  lerAnexos() {
    const l = [...(this.arquivo.files || [])];
    this.arquivo.value = '';
    this.n3aFaz((m) => m.anexar(this, l));
  }

  renderAnexos() {
    this.elAnexos.hidden = !this.anexos.length;
    limpar(this.elAnexos, this.anexos.map((a, i) => h('span.anexo-chip', `${txt(a.nome)}`,
      botao('', { classe: 'fantasma icone pequeno', icone: 'fechar', rotuloAria: `Remover anexo ${txt(a.nome)}` }, () => {
        this.anexos.splice(i, 1);
        this.renderAnexos();
      }))));
  }

  mostrarErroComp(texto, repetir) {
    this.erroComp.hidden = false;
    limpar(this.erroComp, texto, repetir ? ' ' : null, repetir ? botao('Tentar de novo', { classe: 'pequeno' }, repetir) : null);
  }
  limparErroComp() {
    this.erroComp.hidden = true;
    this.erroComp.replaceChildren();
  }

  
  async enviar() {
    if (!podeEscrever()) return; // C-F6
    const texto = this.texto.value;
    if (!texto.trim() && !this.anexos.length) return;
    if (bytesUtf8(texto) > LIMITE_TEXTO) {
      this.mostrarErroComp(`O texto tem ${milhar(bytesUtf8(texto))} bytes; o limite é ${milhar(LIMITE_TEXTO)} bytes (UTF-8). Divida em partes menores.`);
      return;
    }
    let corpo = { texto };
    if (this.anexos.length) corpo.anexos = this.anexos.map((a) => a.anexo);
    if (this.rascunhoApp) corpo.origem_entrada = 'compartilhar';
    if (this.contextoTelaAnexado) corpo.contexto_tela = this.contextoTelaAnexado;
    const prep = await this.n3aFaz(async () => ({ c: await this.n3a.preparar(this, corpo) }));
    if (!prep) return this.mostrarErroComp('Recarregue a página para enviar.', () => location.reload());
    if (!(corpo = prep.c)) return;
    const json = JSON.stringify(corpo);
    if (bytesUtf8(json) > LIMITE_CORPO) {
      this.mostrarErroComp('Os anexos passam do limite de 16 MiB por envio. Remova algum arquivo.');
      return;
    }
    const assinatura = this.assinaturaEnvio();
    if (!this.envio || this.envio.assinatura !== assinatura || this.envio.intencao.concluida) {
      this.envio = { intencao: new Intencao(), assinatura };
    }
    const envio = this.envio;
    const int = envio.intencao;
    if (int.emVoo) return; // trava duplo clique
    const anexosEnviados = this.anexos.slice();
    this.btEnviar.disabled = true;
    this.limparErroComp();
    try {
      const r = await int.executar(`/api/v1/sessoes/${enc(this.sessao)}/mensagens`, { metodo: 'POST', corpo: json });
      if (!r) return;
      if (this.texto.value === texto) this.texto.value = '';
      const enviados = new Set(anexosEnviados);
      this.anexos = this.anexos.filter((a) => !enviados.has(a));
      this.rascunhoApp = null;
      this.contextoTelaAnexado = null;
      this.atualizarPonteApps();
      this.renderAnexos();
      if (this.envio === envio) this.envio = null;
      if (this.n3a) this.n3a.enviado(this);
      const res = resultadoDe(r.dados);
      if (r.status === 202 || r.dados.em_andamento) avisar('Pedido aceito pelo nó; acompanhando a conclusão ao vivo.');
      else if (res.situacao === 'na_fila') avisar(`Pedido na fila${Number.isInteger(res.posicao) ? ` (posição ${res.posicao})` : ''}.`);
    } catch (e) {
      if (e instanceof ErroApi && e.status === 401) return;
      const repetir = e instanceof ErroApi && (e.rede || e.pode_repetir) ? () => this.enviar() : null;
      this.mostrarErroComp(`${mensagemAmigavel(e)}${e.codigo ? ` (${e.codigo})` : ''}`, repetir);
    } finally {
      this.btEnviar.disabled = false;
    }
  }

  async parar() {
    if (!podeEscrever()) return; // C-F6
    this.btParar.disabled = true;
    try {
      const r = await new Intencao().executar(`/api/v1/sessoes/${enc(this.sessao)}/parar`, { metodo: 'POST', corpo: {} });
      if (r && (r.status === 202 || r.dados.em_andamento)) avisar('Parada aceita pelo nó; aguardando a conclusão.');
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(`${mensagemAmigavel(e)} (${e.codigo || 'erro'})`, true);
    } finally {
      this.btParar.disabled = false;
    }
  }

  atualizarAjustes() {
    const an = this.info.anuncio || {};
    const modos = Array.isArray(an.modos) ? an.modos.filter((m) => m && typeof m.id === 'string') : [];
    preencherSelect(this.selModo, modos.map((m) => {
      const n = txt(m.nome) || m.id, c = ROTULO_CLASSE_MODO[m.classe] || txt(m.classe);
      return { valor: m.id, nome: c && c !== n ? `${n} · ${c}` : n };
    }),
      this.info.modo && this.info.modo.id, 'Modo');
    const opcoes = Array.isArray(an.opcoes) ? an.opcoes : [];
    const op = (cat) => opcoes.find((o) => o && o.categoria === cat && Array.isArray(o.valores));
    const om = op('model');
    const oe = op('thought_level');
    preencherSelect(this.selModelo, om ? om.valores.map((v) => ({ valor: v.valor, nome: txt(v.nome) || v.valor })) : [], this.info.modelo || (om && om.atual), 'Modelo');
    preencherSelect(this.selEsforco, oe ? oe.valores.map((v) => ({ valor: v.valor, nome: txt(v.nome) || v.valor })) : [], this.info.esforco || (oe && oe.atual), 'Esforço');
  }

  
  async definir(campo, sel) {
    if (!podeEscrever()) return; // C-F6
    const anterior = sel.getAttribute('data-atual') || '';
    const valor = sel.value;
    if (!valor) {
      sel.value = anterior;
      return;
    }
    const corpo = campo === 'modo' ? { modo: { id: valor } } : { [campo]: valor };
    sel.disabled = true;
    try {
      const r = await new Intencao().executar(`/api/v1/sessoes/${enc(this.sessao)}`, { metodo: 'PATCH', corpo });
      if (r && r.status !== 202) {
        const d = resultadoDe(r.dados);
        if (d.modo) this.info.modo = d.modo;
        if (typeof d.modelo === 'string') this.info.modelo = d.modelo;
        if (typeof d.esforco === 'string') this.info.esforco = d.esforco;
        if (campo !== 'modo' && !d[campo]) this.info[campo] = valor;
        sel.setAttribute('data-atual', valor);
      } else if (r) avisar('Troca aceita pelo nó; aguardando confirmação.');
    } catch (e) {
      sel.value = anterior;
      if (!(e instanceof ErroApi && e.status === 401)) avisar(`Não foi possível trocar: ${mensagemAmigavel(e)} (${e.codigo || 'erro'})`, true);
    } finally {
      sel.disabled = false;
      this.atualizarAjustes();
    }
  }

  renderFila(forcar = false) {
    const f = this.fila || { parada: false, itens: [] };
    const itens = Array.isArray(f.itens) ? f.itens : [];
    if (this.edicao && !itens.some((x) => x && x.item === this.edicao.item)) this.edicao = null;
    const assin = assinaturaFila(f, itens);
    const chaveEd = this.edicao ? this.edicao.item : '';
    if (!forcar && assin === this.filaAssin && chaveEd === this.filaAssinEd) return;
    this.filaAssin = assin;
    this.filaAssinEd = chaveEd;
    if (!itens.length && !f.parada) {
      this.elFila.hidden = true;
      this.elFila.replaceChildren();
      return;
    }
    this.elFila.hidden = false;
    this.elFila.classList.toggle('parada', !!f.parada);
    const cab = h('div.fila-cab', h('span.rot', f.parada ? `Fila parada · ${itens.length}` : `Na fila · ${itens.length}`));
    const escreve = podeEscrever();
    if (f.parada) cab.append(h('span.apoio', f.parada_por === 'queda' ? 'O agente caiu. A próxima mensagem retoma a fila.' : 'Pausada depois de Parar: nada sai sem tua revisão.'));
    if (f.parada && escreve) cab.append(botao('Soltar fila', { classe: 'primario pequeno', 'data-acao': 'soltar' }, () => this.acaoFila('soltar')));
    const ed = this.edicao;
    const focado = !!(ed && typeof document !== 'undefined' && document.activeElement === ed.ta);
    const selecao = focado ? [ed.ta.selectionStart, ed.ta.selectionEnd] : null;
    const ul = h('ul.fila-lista');
    for (const it of itens) {
      if (!it) continue;
      if (ed && it.item === ed.item) {
        ed.it = it;
        ed.pos.textContent = `${it.posicao}.`;
        ed.ta.setAttribute('aria-label', `Editar item ${it.posicao} da fila`);
        ul.append(ed.li);
        continue;
      }
      const eu = estado.eu && estado.eu.pessoa;
      const autor = it.meu === true || (it.autor ? it.autor === eu : it.meu === undefined && (!this.info.dono || this.info.dono === eu));
      const meu = escreve && (autor || this.info.dono === eu);
      const pos = Number(it.posicao) || 0;
      const rodando = this.info.estado === 'rodando' || this.info.estado === 'esperando_permissao';
      const li = h('li.fila-item', { 'data-item': it.item },
        h('span.pos', `${it.posicao}.`),
        h('span.txt', txt(it.texto)),
        escreve && autor ? botao('Editar', { classe: 'pequeno', 'data-acao': 'editar' }, () => this.editarItem(li, it)) : null,
        meu && pos > 1 ? botao('Passar pra 1º', { classe: 'pequeno', 'data-acao': 'subir-fila', title: 'Colocar como próxima da fila sem interromper o turno atual' }, () => this.acaoFila('subir-fila', it)) : null,
        meu ? botao('Enviar agora', {
          classe: 'primario pequeno',
          'data-acao': 'promover',
          title: rodando ? 'Interrompe o turno atual (mantendo o resto da fila) e envia esta mensagem agora' : 'Enviar esta mensagem agora',
        }, () => this.acaoFila('promover', it)) : null,
        meu ? botao('Tirar', { classe: 'pequeno perigo', 'data-acao': 'tirar' }, () => this.acaoFila('tirar', it)) : null,
      );
      ul.append(li);
    }
    limpar(this.elFila, cab, ul);
    if (focado && ed.ta.isConnected && typeof ed.ta.focus === 'function') {
      ed.ta.focus({ preventScroll: true });
      if (selecao && Number.isInteger(selecao[0]) && typeof ed.ta.setSelectionRange === 'function') ed.ta.setSelectionRange(selecao[0], selecao[1]);
    }
  }

  editarItem(li, it) {
    const ta = h('textarea.campo', { rows: '2', 'aria-label': `Editar item ${it.posicao} da fila` });
    ta.value = txt(it.texto);
    const pos = h('span.pos', `${it.posicao}.`);
    const ed = { item: it.item, it, li, ta, pos };
    this.edicao = ed;
    this.filaAssinEd = it.item; // a faixa desenhada já mostra esta edição
    limpar(li,
      pos, ta,
      botao('Salvar', { classe: 'primario pequeno', 'data-acao': 'salvar' }, () => this.acaoFila('editar', ed.it, ta.value)),
      botao('Cancelar', { classe: 'pequeno', 'data-acao': 'cancelar-edicao' }, () => {
        if (this.edicao === ed) this.edicao = null;
        this.renderFila(true);
      }),
    );
    ta.focus();
  }

  async acaoFila(acao, it, texto) {
    if (!podeEscrever()) return; // C-F6
    const base = `/api/v1/sessoes/${enc(this.sessao)}/fila`;
    const int = new Intencao();
    try {
      let r;
      if (acao === 'editar') r = await int.executar(`${base}/${enc(it.item)}`, { metodo: 'PATCH', corpo: { texto } });
      else if (acao === 'tirar') r = await int.executar(`${base}/${enc(it.item)}`, { metodo: 'DELETE' });
      else if (acao === 'subir-fila') r = await int.executar(`${base}/${enc(it.item)}/promover`, { metodo: 'POST', corpo: { apenas_fila: true } });
      else if (acao === 'promover') r = await int.executar(`${base}/${enc(it.item)}/promover`, { metodo: 'POST', corpo: { interromper: true } });
      else r = await int.executar(`${base}/soltar`, { metodo: 'POST', corpo: {} });
      if (r && r.status === 202) avisar('Comando aceito pelo nó; aguardando a fila atualizar.');
      else if (acao === 'subir-fila') {
        avisar('Movida para 1º na fila (sem interromper o turno atual).');
      } else if (acao === 'promover') {
        const res = resultadoDe(r && r.dados);
        if (res.situacao === 'entregue_agora') {
          avisar(res.interrompeu ? 'Turno atual interrompido; mensagem enviada agora.' : 'Mensagem enviada agora.');
        } else if (res.situacao === 'na_fila') {
          if (res.interrompeu) avisar('Interrompendo o turno atual para enviar esta mensagem agora…');
          else avisar(res.fallback_de === 'entrar_ja'
            ? 'Colocada em 1º na fila; este agente conclui o turno atual antes da próxima mensagem.'
            : 'Item movido para o início da fila.');
        }
      }
      if (acao === 'editar' && it && this.edicao && this.edicao.item === it.item) this.edicao = null;
      const { dados } = await api.fila(this.sessao);
      if (dados && Array.isArray(dados.itens)) this.fila = { parada: !!dados.parada, parada_por: dados.parada_por, motivo_espera: dados.motivo_espera, itens: dados.itens };
      this.renderFila(true);
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) avisar(`${mensagemAmigavel(e)} (${e.codigo || 'erro'})`, true);
      this.renderFila(true);
    }
  }

  async abrir() {
    this.lt.setAttribute('aria-busy', 'true');
    limpar(this.lt, h('div.esqueleto', { 'aria-busy': 'true', 'aria-label': 'Carregando' }, h('div.esqueleto-item'), h('div.esqueleto-item.alto'), h('div.esqueleto-item')));
    let retratoAplicado = false;
    try {
      const [ret, pag] = await Promise.all([
        api.sessao(this.sessao),
        api.eventos(this.sessao, 0, LIMITE_PAGINA).catch((erro) => ({ erro })),
        garantirFer().catch(() => null),
        garantirFmt().catch(() => null),
      ]);
      if (this.destruida) return;
      if (pag.erro) throw pag.erro;
      const det = retratoDe(ret.dados);
      const pagina1 = pag.dados;
      this.aplicarDetalhe(det, { renderizar: false });
      retratoAplicado = true;
      let desde = 0;
      let dados = pagina1;
      const todos = [];
      for (;;) {
        if (dados && typeof dados.seq_atual === 'string' && dados.seq_atual.startsWith('g1:')) {
          this.ultimoCursor = dados.seq_atual;
        }
        const evs = Array.isArray(dados && dados.eventos) ? dados.eventos : [];
        todos.push(...evs);
        const ultimo = evs.length ? evs[evs.length - 1].evento_id : desde;
        if (!dados || !dados.mais || !evs.length || !(ultimo > desde)) break;
        desde = ultimo;
        ({ dados } = await api.eventos(this.sessao, desde, LIMITE_PAGINA));
        if (this.destruida) return;
      }
      for (const env of todos) this.aplicar(env, false);
      this.lt.removeAttribute('aria-busy');
      this.renderInicial();
      this.agendarFluxo();
    } catch (e) {
      if (this.destruida) return;
      this.lt.removeAttribute('aria-busy');
      if (retratoAplicado) {
        this.atualizarCabecalho();
        this.renderFila();
      }
      if (e instanceof ErroApi && e.status === 401) return;
      limpar(this.lt, blocoErro(e, () => this.abrir()));
    }
  }

  
  aplicarDetalhe(det, opcoes = {}) {
    if (!det || typeof det !== 'object') return;
    const campos = ['titulo', 'agente', 'perfil', 'pasta', 'estado', 'modo', 'modelo', 'esforco', 'contexto', 'no', 'anuncio', 'config_imposta', 'interrompida', 'equipe', 'gasto', 'dono', 'substituida_por'];
    for (const c of campos) if (det[c] !== undefined && det[c] !== null) this.info[c] = det[c];
    if (det.fila && Array.isArray(det.fila.itens)) this.fila = det.fila;
    if (det.uso && Number.isFinite(det.uso.contexto_usado)) this.uso = det.uso;
    if (det.plano && Array.isArray(det.plano.passos)) this.plano = det.plano;
    if (Array.isArray(det.comandos)) this.comandos = det.comandos;
    const pendentes = Array.isArray(det.permissoes_pendentes) ? det.permissoes_pendentes : Array.isArray(det.permissoes) ? det.permissoes : [];
    for (const p of pendentes) registrarPermissao({ sessao: this.sessao, no: det.no, ...p });
    atualizarSessao(this.sessao, pick(this.info, ['titulo', 'estado', 'agente', 'pasta', 'no', 'modelo', 'equipe', 'gasto', 'substituida_por']));
    if (opcoes.renderizar === false) return;
    this.atualizarCabecalho();
    this.renderFila();
    this.atualizarDivisoresGasto();
  }

  atualizarDivisoresGasto() {
    const mapa = this.info.gasto && this.info.gasto.por_turno;
    for (const it of this.itens) {
      if (!it || it.tipo !== 'divisor' || !it.el) continue;
      if (DIVISOR_ESPECIAL.has(it.motivo)) {
        this.n3aFaz((m) => m.divisorTurno && m.divisorTurno(this, it));
        continue;
      }
      if (mapa && typeof mapa === 'object' && it.turno && Object.hasOwn(mapa, it.turno)) {
        it.el.textContent = textoDivisor(it.motivo, it.tokens, mapa[it.turno]);
      }
    }
  }

  agendarFluxo() {
    let feito = false;
    const iniciar = () => {
      if (feito) return;
      feito = true;
      if (!this.destruida) this.iniciarFluxo();
    };
    raf(() => raf(iniciar));
    setTimeout(iniciar, FLUXO_RESERVA_MS);
  }

  iniciarFluxo() {
    this.fluxo = new Fluxo({
      url: `/api/v1/sessoes/${enc(this.sessao)}/fluxo`,
      ultimoId: () => this.ultimoCursor || (this.ultimoId > 0 ? `g1:${this.ultimoId}` : ''),
      aoEvento: (nome, env, id) => {
        if (typeof id === 'string' && id.startsWith('g1:')) this.ultimoCursor = id;
        this.aplicar(env, true);
      },
      aoEstado: (st) => {
        this.faixaReconexao.hidden = st !== 'reconectando';
      },
      aoReconectar: (info) => {
        if (info && typeof info.seq_atual === 'string' && info.seq_atual.startsWith('g1:')) {
          this.ultimoCursor = info.seq_atual;
        }
        this.recarregarRetrato();
      },
      ao401: () => this.o.ao401 && this.o.ao401(),
      aoErroFatal: (status) => {
        this.faixaReconexao.hidden = true;
        const msg = status === 409
          ? 'Esta área está arquivada.'
          : status === 403
            ? 'Sem permissão para acompanhar esta sessão.'
            : 'Sessão não encontrada.';
        limpar(this.faixas, this.faixaReconexao, this.faixaConfig, h('div.faixa.erro', { role: 'alert' }, msg));
      },
    }).iniciar();
  }

  async recarregarRetrato() {
    try {
      const { dados } = await api.sessao(this.sessao);
      if (!this.destruida) this.aplicarDetalhe(retratoDe(dados));
    } catch {
    }
  }

  fechar() {
    this.destruida = true;
    this.desmontarSubvista();
    if (this.fluxo) this.fluxo.parar();
    if (this.io) this.io.disconnect();
    this.fecharMenu();
    for (const d of this.desligar) d();
  }

  
  aplicar(env, aoVivo) {
    if (!env || typeof env !== 'object') return;
    const id = Number(env.evento_id);
    if (Number.isFinite(id)) {
      if (id <= this.ultimoId) return; // já aplicado
      this.ultimoId = id;
    }
    if (env.sessao && env.sessao !== this.sessao) return;
    const nome = env.nome;
    const d = env.dados && typeof env.dados === 'object' ? env.dados : {};
    if (nome === 'cartao_app') {
      this.novoItem({ tipo: 'cartao_app', dados: d }, aoVivo);
      return;
    }
    if (!EVENTOS_CONHECIDOS.has(nome)) return; // S-36: desconhecido ignorado sem erro
    switch (nome) {
      case 'sessao.aberta':
        Object.assign(this.info, pick(d, ['agente', 'perfil', 'pasta', 'modo', 'modelo', 'esforco', 'anuncio', 'config_imposta']));
        this.cabecalhoSujo(aoVivo);
        break;
      case 'sessao.info': {
        if (typeof d.titulo === 'string') this.info.titulo = d.titulo;
        if (Array.isArray(d.comandos)) this.comandos = d.comandos;
        const mudou = [];
        if (d.modo && typeof d.modo === 'object') {
          this.info.modo = d.modo;
          mudou.push(`modo ${ROTULO_CLASSE_MODO[d.modo.classe] || txt(d.modo.id)}`);
        }
        if (typeof d.modelo === 'string') {
          this.info.modelo = d.modelo;
          this.limiteAtual = null;
          mudou.push(`modelo ${d.modelo}`);
        }
        if (typeof d.esforco === 'string') {
          this.info.esforco = d.esforco;
          mudou.push(`esforço ${d.esforco}`);
        }
        if (mudou.length && d.quem_mudou) {
          const por = { servidor: 'pelo portal', reserva: 'pela reserva', agente: 'pelo agente', motor: 'pelo motor' }[d.quem_mudou] || '';
          this.novoItem({ tipo: 'nota', texto: `Ajuste da sessão: ${mudou.join(', ')} ${por}`.trim() }, aoVivo);
        }
        if (d.entrar_ja && typeof d.entrar_ja === 'object' && typeof d.entrar_ja.texto === 'string' && d.entrar_ja.texto.length) {
          const ej = d.entrar_ja;
          const chave = ej.item ? `entrar_ja:${ej.item}` : undefined;
          if (!chave || !this.porChave.has(chave)) {
            this.novoItem({
              tipo: 'pedido',
              chave,
              turno: ej.turno || env.turno || this.turnoAtivo,
              texto: txt(ej.texto),
              origem: ej.origem || 'pessoa',
              anexos: ej.anexos,
              hora: env.hora,
              entrouNoTurno: true,
              deInicio: true,
            }, aoVivo);
          }
        }
        atualizarSessao(this.sessao, { titulo: this.info.titulo });
        this.cabecalhoSujo(aoVivo);
        break;
      }
      case 'sessao.estado':
        if (typeof d.estado === 'string') this.info.estado = d.estado;
        if (d.estado === 'rodando' || d.estado === 'fechada') this.limiteAtual = null;
        atualizarSessao(this.sessao, { estado: this.info.estado });
        if (d.estado !== 'rodando' && d.estado !== 'esperando_permissao') this.encerrarCursores(undefined, aoVivo);
        this.cabecalhoSujo(aoVivo);
        break;
      case 'turno.inicio': {
        const turno = d.turno || env.turno;
        this.turnoAtivo = turno;
        if (this.limiteAtual) {
          this.limiteAtual = null;
          this.cabecalhoSujo(aoVivo);
        }
        const chave = `pedido:${turno}`;
        const ped = d.pedido || {};
        if (this.porChave.has(chave)) {
          const it = this.porChave.get(chave);
          it.origem = d.origem;
          it.anexos = ped.anexos;
          if (typeof ped.texto === 'string') it.texto = ped.texto;
          it.deInicio = true;
          this.sujar(it, aoVivo);
        } else {
          this.novoItem({ tipo: 'pedido', chave, turno, texto: txt(ped.texto), origem: d.origem, anexos: ped.anexos, hora: env.hora, deInicio: true }, aoVivo);
        }
        break;
      }
      case 'mensagem.pedaco': {
        const turno = env.turno || this.turnoAtivo;
        if (d.de === 'pedido') {
          const chave = `pedido:${turno}`;
          const it = this.porChave.get(chave);
          if (it) {
            if (!it.deInicio) {
              it.texto += txt(d.texto);
              this.sujar(it, aoVivo);
            }
          } else this.novoItem({ tipo: 'pedido', chave, turno, texto: txt(d.texto), origem: 'pessoa', hora: env.hora, porPedaco: true }, aoVivo);
          break;
        }
        const tipo = d.de === 'raciocinio' ? 'raciocinio' : 'prosa';
        const ultimo = this.itens[this.itens.length - 1];
        const mesmaMsg = ultimo && ultimo.tipo === tipo && ultimo.turno === turno && (!d.mensagem || !ultimo.mensagem || ultimo.mensagem === d.mensagem);
        if (!mesmaMsg && tipo === 'raciocinio' && !txt(d.texto).trim()) break;
        if (mesmaMsg) {
          ultimo.texto += txt(d.texto);
          if (d.mensagem) ultimo.mensagem = d.mensagem;
          this.sujar(ultimo, aoVivo);
        } else {
          this.novoItem({ tipo, turno, mensagem: d.mensagem, texto: txt(d.texto), ativo: tipo === 'prosa' }, aoVivo);
        }
        break;
      }
      case 'ferramenta': {
        if (typeof d.chamada !== 'string') break;
        const chave = `fer:${d.chamada}`;
        const it = this.porChave.get(chave);
        if (it) {
          it.dados = { ...it.dados, ...d };
          it.env = { sinais_texto: env.sinais_texto, mascarado: env.mascarado };
          this.sujar(it, aoVivo);
        } else {
          this.novoItem({ tipo: 'ferramenta', chave, turno: env.turno, dados: { ...d }, env: { sinais_texto: env.sinais_texto, mascarado: env.mascarado } }, aoVivo);
        }
        break;
      }
      case 'plano':
        this.plano = { passos: Array.isArray(d.passos) ? d.passos : [] };
        if (aoVivo) {
          this.planoSujo = true;
          this.agendar();
        }
        break;
      case 'uso':
        this.uso = d;
        if (aoVivo) {
          this.usoSujo = true;
          this.agendar();
        }
        break;
      case 'permissao.pedida': {
        const reg = registrarPermissao(permissaoDeEvento({ ...env, sessao: this.sessao }));
        if (!reg) break;
        const chave = `perm:${reg.p.pedido}`;
        if (!this.porChave.has(chave)) this.novoItem({ tipo: 'permissao', chave, pedido: reg.p.pedido }, aoVivo);
        break;
      }
      case 'permissao.encerrada':
        if (typeof d.pedido === 'string') encerrarPermissao(d.pedido, d.motivo, { opcao: d.opcao, tipo_opcao: d.tipo_opcao, quem: d.quem });
        break;
      case 'turno.fim': {
        const turno = d.turno || env.turno;
        this.encerrarCursores(turno, aoVivo);
        if (this.turnoAtivo === turno) this.turnoAtivo = null;
        const tk = d.tokens && Number.isFinite(d.tokens.total) ? d.tokens.total : null;
        this.novoItem({ tipo: 'divisor', turno, motivo: d.motivo, tokens: tk, cache: d.tokens, hora: env.hora }, aoVivo);
        if (aoVivo && this.fluxo) this.recarregarRetrato();
        break;
      }
      case 'fila.mudou':
        this.fila = { parada: !!d.parada, parada_por: d.parada_por, motivo_espera: d.motivo_espera, itens: Array.isArray(d.itens) ? d.itens : [] };
        if (aoVivo) {
          this.filaSuja = true;
          this.agendar();
        }
        break;
      case 'limite':
        this.limiteAtual = d;
        this.novoItem({ tipo: 'faixa', classe: 'vez', titulo: 'Limite atingido', texto: [`tipo ${txt(d.tipo)}`, `perfil ${txt(d.perfil)}`, d.janela ? `janela ${txt(d.janela)}` : '', d.volta_em ? `volta por volta de ${dataHora(d.volta_em)}` : ''].filter(Boolean).join(' · ') }, aoVivo);
        this.cabecalhoSujo(aoVivo);
        break;
      case 'conta.estado':
        this.n3aFaz((m) => m.contaEstado(this, d));
        if (d.verificacao_pendente === true) break;
        if (d.autenticado === false || d.falta_login === true) {
          this.novoItem({ tipo: 'faixa', classe: 'vez', titulo: 'A conta do agente precisa de login', texto: `O perfil ${txt(d.perfil)} está sem login. Entre pelo fluxo do próprio agente na máquina do nó; o portal nunca pede essa senha nem token.` }, aoVivo);
          this.novoItem({ tipo: 'n3a', nome, d }, aoVivo);
        } else if (d.autenticado === null) {
          this.novoItem({ tipo: 'nota', texto: `Estado da conta do perfil ${txt(d.perfil)} desconhecido.` }, aoVivo);
        }
        break;
      case 'troca': {
        this.limiteAtual = null;
        const fmt = (x) => (x && typeof x === 'object' ? [txt(x.perfil), txt(x.modelo)].filter(Boolean).join(' / ') : '');
        this.novoItem({ tipo: 'nota', texto: `Troca: de ${fmt(d.de) || '—'} para ${fmt(d.para) || '—'} · motivo: ${txt(d.motivo, 'não informado')}` }, aoVivo);
        this.cabecalhoSujo(aoVivo);
        break;
      }
      case 'pergunta.pedida': case 'pergunta.respondida': case 'sessao.perfil_trocado': case 'sessao.segundo_plano': case 'perfil.login': {
        const ch = nome.startsWith('pergunta.') ? `perg:${d.pergunta}` : '';
        const it = ch && this.porChave.get(ch);
        if (it) {
          it.fim = nome === 'pergunta.respondida' ? d : it.fim;
          this.sujar(it, aoVivo);
        } else if (nome === 'sessao.segundo_plano') {
          this.segundoPlano = d;
          this.cabecalhoSujo(aoVivo);
        } else if (nome !== 'pergunta.respondida') this.novoItem({ tipo: 'n3a', nome, chave: ch || undefined, d, hora: env.hora }, aoVivo);
        if (nome === 'sessao.perfil_trocado') {
          if (d.perfil_novo) this.info.perfil = d.perfil_novo;
          this.limiteAtual = null;
          this.cabecalhoSujo(aoVivo);
        }
        break;
      }
      case 'aviso':
        this.novoItem({ tipo: 'faixa', classe: '', titulo: `Aviso${d.tipo ? ` (${txt(d.tipo).replace(/_/g, ' ')})` : ''}`, texto: `${txt(d.texto)}${Number.isInteger(d.posicao) ? ` · posição ${d.posicao}` : ''}`, revelar: true }, aoVivo);
        break;
      case 'lacuna':
        this.novoItem({ tipo: 'lacuna', texto: `Intervalo omitido: ${milhar(Number(d.pedacos) || 0)} pedaços de texto (${milhar(Number(d.bytes) || 0)} bytes) entre ${horaCurta(d.de_hora)} e ${horaCurta(d.ate_hora)}${d.motivo === 'disco_cheio' ? ' · disco cheio no nó' : ''}.` }, aoVivo);
        break;
      case 'erro':
        this.novoItem({ tipo: 'erro', codigo: txt(d.codigo), texto: txt(d.mensagem, 'Erro na sessão.'), pode_repetir: d.pode_repetir === true }, aoVivo);
        break;
      default:
        break;
    }
  }

  cabecalhoSujo(aoVivo) {
    if (!aoVivo) return;
    this.cabSujo = true;
    this.agendar();
  }

  encerrarCursores(turno, aoVivo = true) {
    let sujou = false;
    for (let i = this.itens.length - 1; i >= 0 && i >= this.itens.length - 400; i--) {
      const it = this.itens[i];
      if (it.tipo === 'prosa' && it.ativo && (!turno || it.turno === turno)) {
        it.ativo = false;
        if (it.el) {
          this.sujos.add(it);
          sujou = true;
        }
      }
    }
    if (aoVivo && sujou) this.agendar();
  }

  novoItem(it, aoVivo) {
    this.itens.push(it);
    if (it.chave) this.porChave.set(it.chave, it);
    if (aoVivo) {
      this.sujos.add(it);
      this.agendar();
    }
  }

  sujar(it, aoVivo) {
    if (aoVivo && it.el) {
      this.sujos.add(it);
      this.agendar();
    }
  }

  
  agendar() {
    if (this.agendado) return;
    this.agendado = true;
    raf(() => this.descarregar());
  }

  descarregar() {
    this.agendado = false;
    if (this.destruida) return;
    let novos = false;
    for (const it of this.sujos) {
      if (!it.el) {
        this.lt.append(this.montarItem(it));
        novos = true;
      } else {
        this.atualizarItem(it);
        novos = true;
      }
    }
    this.sujos.clear();
    if (this.cabSujo) {
      this.cabSujo = false;
      this.usoSujo = false;
      this.planoSujo = false;
      this.atualizarCabecalho();
    } else {
      if (this.usoSujo) {
        this.usoSujo = false;
        this.atualizarUso();
      }
      if (this.planoSujo) {
        this.planoSujo = false;
        this.atualizarPlano();
      }
    }
    if (this.filaSuja) {
      this.filaSuja = false;
      this.renderFila();
    }
    if (novos && this.rolagemAgendada) this.medirRolagem();
    if (novos) {
      if (this.noFim) this.rolarAoFim(false);
      else this.btNovas.hidden = false;
    }
    this.atualizarFaixaPermissao();
  }

  renderInicial() {
    this.inicioRender = Math.max(0, this.itens.length - LOTE_RENDER);
    const frag = document.createDocumentFragment();
    frag.append(this.btAnteriores);
    if (!this.itens.length) {
      frag.append(h('div.vazio', criarAvatar(this.sessao, 'dormindo', 'g'), h('h2', 'Conversa vazia'), h('p', 'Envie o primeiro pedido pelo campo abaixo.')));
    }
    for (let i = this.inicioRender; i < this.itens.length; i++) frag.append(this.montarItem(this.itens[i]));
    this.lt.replaceChildren(frag);
    this.btAnteriores.hidden = this.inicioRender === 0;
    this.atualizarCabecalho();
    this.renderFila();
    this.noFim = true;
    this.rolarAoFim(false, true);
    this.atualizarFaixaPermissao();
    this.n3aFaz(() => {});
  }

  renderAnteriores(ate) {
    if (this.inicioRender === 0) return;
    const novoInicio = ate !== undefined ? Math.max(0, Math.min(ate, this.inicioRender - LOTE_RENDER)) : Math.max(0, this.inicioRender - LOTE_RENDER);
    const antesAltura = this.lt.scrollHeight;
    const antesTopo = this.lt.scrollTop;
    const frag = document.createDocumentFragment();
    for (let i = novoInicio; i < this.inicioRender; i++) frag.append(this.montarItem(this.itens[i]));
    this.btAnteriores.after(frag);
    this.inicioRender = novoInicio;
    this.btAnteriores.hidden = this.inicioRender === 0;
    this.lt.scrollTop = antesTopo + (this.lt.scrollHeight - antesAltura);
  }

  montarItem(it) {
    let el;
    switch (it.tipo) {
      case 'pedido':
        el = h('div.balao', { 'data-turno': it.turno });
        break;
      case 'prosa':
        it.elProsa = h('div.prosa');
        el = h('div.turno-agente', criarAvatar(this.sessao, it.ativo ? 'rodando' : 'livre', 'p', undefined, { animar: Boolean(it.ativo) }), h('div.turno-corpo', it.elProsa));
        break;
      case 'raciocinio':
        it.elTexto = h('div.raciocinio-texto');
        el = h('details.raciocinio', h('summary', 'Raciocínio'), it.elTexto);
        break;
      case 'ferramenta': {
        const pronto = renderFerramenta(null, it, { sessao: this.sessao });
        if (pronto) {
          it.el = pronto;
          return pronto;
        }
        el = h('details.trilha.trilha-carregando', { 'data-chamada': txt(it.dados && it.dados.chamada) });
        it.el = el;
        garantirFer().then(() => { if (!this.destruida && it.el === el) this.atualizarItem(it); }, () => {});
        return el;
      }
      case 'permissao': {
        const reg = estado.permissoes.get(it.pedido);
        el = reg ? criarCartaoPermissao(reg, 'conversa') : h('div');
        if (this.io && reg) this.io.observe(el);
        break;
      }
      case 'divisor': {
        const mapa = this.info.gasto && this.info.gasto.por_turno;
        const custoTurno = it.turno && mapa && Object.hasOwn(mapa, it.turno) ? mapa[it.turno] : null;
        if (DIVISOR_ESPECIAL.has(it.motivo)) {
          el = h(
            'div.divisor-turno.divisor-cartao',
            { role: it.motivo === 'recusa' ? 'alert' : 'status', 'data-motivo': it.motivo },
            textoDivisor(it.motivo, it.tokens, custoTurno),
          );
          it.el = el;
          this.n3aFaz((m) => m.divisorTurno && m.divisorTurno(this, it));
          return el;
        }
        el = h('div.divisor-turno', { role: 'separator' }, textoDivisor(it.motivo, it.tokens, custoTurno));
        break;
      }
      case 'nota':
        el = h('div.nota-inline', it.texto);
        break;
      case 'n3a':
        el = h('div.n3a-item');
        break;
      case 'lacuna':
        el = h('div.marca-lacuna', { role: 'note' }, it.texto);
        break;
      case 'faixa':
        el = h(`div.faixa${it.classe ? '.' + it.classe : ''}`, { role: 'status' }, h('span.faixa-tit', it.titulo), h('span', it.texto));
        break;
      case 'erro':
        el = h('div.faixa.erro', { role: 'alert' }, h('span.faixa-tit', it.texto), it.codigo ? h('span.codigo', it.codigo) : null,
          botao(it.pode_repetir ? 'Tentar de novo' : 'Retentar', { classe: 'pequeno', 'data-acao': 'retentar-erro' }, () => this.acaoFila('soltar')));
        break;
      case 'cartao_app': {
        el = h('div.cartao-app34-host');
        import('./lazy/apps-palco.js').then((m) => {
          if (!this.destruida && el.isConnected) m.montarCartaoApp34(el, { ...(it.dados || {}), sessaoId: this.sessao });
        });
        break;
      }
      default:
        el = h('div');
    }
    it.el = el;
    this.atualizarItem(it);
    return el;
  }

  atualizarItem(it) {
    const el = it.el;
    if (!el) return;
    if (it.tipo === 'pedido') {
      const meta = h('div.balao-meta');
      if (it.origem && it.origem !== 'pessoa') meta.append(h('span.selo.vez', `origem: ${txt(it.origem)}`));
      if (it.entrouNoTurno) meta.append(h('span.selo', 'entrou no turno'));
      for (const a of Array.isArray(it.anexos) ? it.anexos : []) meta.append(h('span.selo', txt(a.nome) || txt(a.caminho) || txt(a.tipo, 'anexo')));
      if (it.hora) meta.append(h('time', { datetime: it.hora }, horaCurta(it.hora)));
      limpar(el, it.texto, meta);
    } else if (it.tipo === 'prosa') {
      if (fmtMod) fmtMod.renderizar(it.elProsa, it.texto);
      else {
        limpar(it.elProsa, h('p', it.texto));
        garantirFmt().then((m) => { if (!this.destruida && it.elProsa) m.renderizar(it.elProsa, it.texto); }, () => {});
      }
      it.elProsa.classList.toggle('ativa', !!it.ativo);
      const av = el.querySelector('.av-casulo');
      if (av) definirEstadoAvatar(av, it.ativo ? 'rodando' : 'livre', { animar: Boolean(it.ativo) });
    } else if (it.tipo === 'raciocinio') {
      it.elTexto.textContent = it.texto;
    } else if (it.tipo === 'n3a') {
      this.n3aFaz((m) => m.item(this, it));
    } else if (it.tipo === 'ferramenta') {
      const novo = renderFerramenta(el, it, { sessao: this.sessao });
      if (novo && novo !== el) {
        el.replaceWith(novo);
        it.el = novo;
      } else if (!novo) {
        garantirFer().then(() => { if (!this.destruida && it.el === el) this.atualizarItem(it); }, () => {});
      }
    }
  }

  distanciaDoFim() {
    return this.lt.scrollHeight - this.lt.scrollTop - this.lt.clientHeight;
  }
  aoRolar() {
    pausarAvataresPor(PAUSA_AVATARES_ROLAGEM_MS);
    if (this.rolagemAgendada) return;
    this.rolagemAgendada = true;
    raf(() => {
      this.rolagemAgendada = false;
      if (!this.destruida) this.medirRolagem();
    });
  }
  medirRolagem() {
    const d = this.distanciaDoFim();
    if (d <= 90) {
      this.noFim = true;
      this.btNovas.hidden = true;
    } else if (Date.now() - this.autoEm > 450) {
      this.noFim = false;
    }
  }
  rolarAoFim(suave, instantaneo) {
    this.autoEm = Date.now();
    this.noFim = true;
    this.btNovas.hidden = true;
    const reduzido = typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;
    const topo = this.lt.scrollHeight;
    if (suave && !reduzido && !instantaneo && typeof this.lt.scrollTo === 'function') {
      this.lt.scrollTo({ top: topo, behavior: 'smooth' });
      const depois = () => this.grudarNoFim();
      if ('onscrollend' in this.lt) this.lt.addEventListener('scrollend', depois, { once: true });
      else setTimeout(depois, 600);
    } else {
      this.lt.scrollTop = topo;
      this.grudarNoFim();
    }
  }

  grudarNoFim() {
    const ja = this.grudando > 0;
    this.grudando = 8;
    if (ja) return;
    const passo = () => {
      if (this.destruida || !this.noFim) {
        this.grudando = 0;
        return;
      }
      if (this.distanciaDoFim() > 1) {
        this.autoEm = Date.now();
        this.lt.scrollTop = this.lt.scrollHeight;
      }
      this.grudando--;
      if (this.grudando > 0) raf(passo);
    };
    raf(passo);
  }

  atualizarFaixaPermissao() {
    const pend = pendentesDaSessao(this.sessao);
    let fora = 0;
    for (const reg of pend) {
      const it = this.porChave.get(`perm:${reg.p.pedido}`);
      const el = it && it.el;
      if (!el || !el.isConnected || el._visivel === false) fora++;
      else if (el._visivel === undefined && !this.io) fora += 0;
    }
    if (!pend.length || !fora) {
      this.faixaPerm.hidden = true;
      return;
    }
    this.faixaPerm.querySelector('.txt').textContent = `${pend.length} ${pend.length === 1 ? 'permissão esperando' : 'permissões esperando'}`;
    this.faixaPerm.hidden = false;
  }

  irParaPermissao() {
    const pend = pendentesDaSessao(this.sessao);
    if (!pend.length) return;
    const it = this.porChave.get(`perm:${pend[0].p.pedido}`);
    if (!it) return;
    const idx = this.itens.indexOf(it);
    if (idx >= 0 && idx < this.inicioRender) this.renderAnteriores(idx);
    if (it.el && typeof it.el.scrollIntoView === 'function') it.el.scrollIntoView({ block: 'center', behavior: 'smooth' });
    const b = it.el && it.el.querySelector('.perm-opcoes button:not([disabled])');
    if (b) b.focus({ preventScroll: true });
  }

  focarCompositor() {
    if (!this.compositor.hidden) this.texto.focus();
  }
}

export function assinaturaFila(f, itens) {
  return JSON.stringify([!!(f && f.parada), (itens || []).map((x) => (x ? [x.item, x.posicao, x.texto] : null)), (f && f.parada_por) || 0]);
}

function pick(o, chaves) {
  const r = {};
  for (const k of chaves) if (o[k] !== undefined && o[k] !== null) r[k] = o[k];
  return r;
}

function ponteiroFino() {
  return typeof matchMedia === 'function' ? matchMedia('(pointer: fine)').matches : true;
}

function preencherSelect(sel, opcoes, atual, rotulo) {
  if (!opcoes.length) {
    sel.hidden = true;
    if (sel._assinOpcoes !== '') {
      sel._assinOpcoes = '';
      sel.replaceChildren();
    }
    return;
  }
  sel.hidden = false;
  const valores = opcoes.map((o) => o.valor);
  const lista = [...opcoes];
  if (atual && !valores.includes(atual)) lista.unshift({ valor: atual, nome: atual });
  if (!atual) lista.unshift({ valor: '', nome: `${rotulo}: padrão` });
  const assin = lista.map((o) => `${o.valor}\u0001${o.nome}`).join('\u0002');
  if (sel._assinOpcoes !== assin) {
    sel._assinOpcoes = assin;
    limpar(sel, lista.map((o) => h('option', { value: o.valor }, o.nome)));
  }
  const alvo = atual || '';
  if (sel.value !== alvo) sel.value = alvo;
  sel.setAttribute('data-atual', alvo);
}

export function blocoErro(e, repetir) {
  emitir('erro-tela', { onde: 'tela do CorpPane', erro: e });
  const pode = !(e instanceof ErroApi) || e.pode_repetir !== false;
  return h('div.bloco-erro', { role: 'alert' },
    h('strong', mensagemAmigavel(e)),
    h('span.codigo', e instanceof ErroApi ? `código: ${e.codigo}${e.status ? ` · HTTP ${e.status}` : ''}` : 'código: desconhecido'),
    pode && repetir ? h('div.acoes', botao('Tentar de novo', { classe: 'primario' }, repetir)) : null,
  );
}

export function sincronizarPonteComp(c) {
  if (!c || c.destruida) return;
  if (!c.rascunhoApp && !estado.telasApp.size) {
    c.elRascunhoApp.hidden = true;
    c.elTelasApp.hidden = true;
    return;
  }
  import('./lazy/apps-palco.js').then((m) => m.sincronizarCompositorPonte(c, c.elRascunhoApp, c.elTelasApp));
}

export { chamar, icone };
