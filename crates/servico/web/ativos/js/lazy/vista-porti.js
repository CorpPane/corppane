// Vista Por ti (carregada sob demanda em Faixa 2, C-33 / PS-C4).
// 4 grupos primários em 1 linha rolável no mobile: Ações, Paradas, Avisos, Histórico.
// Subfiltros em chips dentro de Ações (Permissões/Dúvidas/Esperando ok/Entregáveis) e Histórico (Respondidas/Envios).
// Atalhos de teclado: j/k (navegar), a (permitir 1x com confirmação se fora_da_pasta), n (negar), d (descartar/lido), o (abrir chat).

import { h, botao, limpar } from '../dom.js';
import { criarAvatar } from '../avatar.js';
import {
  estado, ouvir, emitir, atualizarSessao, pendente, sessaoParada, podeEscrever, horaIso, duvidaAberta, nomeMaquina,
} from '../estado.js';
import { api, chamar, enc, novaChave, mensagemAmigavel } from '../api.js';
import { criarCartaoPermissao } from '../permissao.js';
import { blocoErro } from '../conversa.js';
import { avisar, confirmar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { ROTULO_ESTADO, txt, tempoRelativo, resumoPasta, textoGastoCurto, dicaGasto } from '../util.js';
import {
  esqueleto, estadoVazio, ordenarSessoes, rascunhosDuvida, duvidasDescartadas, descartarDuvidaOtimista, opcoesDaDuvida,
} from '../vistas.js';
import { animarEntrada, animarSaida } from './motion.js';

const GRUPOS_PORTI = [
  ['tudo', 'Ações', '/por-ti'],
  ['paradas', 'Paradas', '/por-ti/paradas'],
  ['avisos', 'Avisos', '/por-ti/avisos'],
  ['respondidas', 'Histórico', '/por-ti/respondidas'],
];

const CHIPS_ACOES = [
  ['tudo', 'Tudo'],
  ['permissoes', 'Permissões'],
  ['duvidas', 'Dúvidas'],
  ['esperando_ok', 'Esperando ok'],
  ['entregaveis', 'Entregáveis'],
];

const CHIPS_HISTORICO = [
  ['respondidas', 'Respondidas'],
  ['envios', 'Envios'],
];

const SUBVISTAS_VALIDAS = new Set(['tudo', 'permissoes', 'duvidas', 'esperando_ok', 'entregaveis', 'paradas', 'avisos', 'respondidas', 'envios']);

export function grupoDaSubvistaPorti(id) {
  if (id === 'paradas') return 'paradas';
  if (id === 'avisos') return 'avisos';
  if (id === 'respondidas' || id === 'envios') return 'respondidas';
  return 'tudo';
}

let duvMod = null;

export class VistaPorTi {
  constructor(raiz, { aoRecarregar }) {
    this.raiz = raiz;
    this.aoRecarregar = aoRecarregar;
    this.subvista = 'tudo';
    this.focoIdx = -1;
    this.cartoes = new Map();
    this.duvEls = new Map();
    this.corpo = h('div');
    this.barraChips = h('div.porti-subfiltros', { role: 'tablist', 'aria-label': 'Filtros de Por ti', hidden: true });
    this.chipsEls = new Map();
    this.lista = h('ul.lista', { 'aria-label': 'Itens esperando por ti' });

    this.abas = new Map();
    const barraAbas = h('div.sub-abas.porti-abas', { role: 'tablist', 'aria-label': 'Grupos de Por ti' },
      GRUPOS_PORTI.map(([id, rot, href]) => {
        const cont = h('span.sub-cont', '0');
        const b = h('a.sub-aba', {
          href,
          role: 'tab',
          'aria-selected': id === this.subvista ? 'true' : 'false',
          'data-subvista': id,
        }, rot, ' ', cont);
        b.addEventListener('click', (e) => {
          if (e && ((e.button != null && e.button !== 0) || e.metaKey || e.ctrlKey || e.shiftKey)) return;
          if (e && typeof e.preventDefault === 'function') e.preventDefault();
          this.definirSubvista(id);
        });
        this.abas.set(id, { bt: b, cont });
        return b;
      }),
    );

    limpar(raiz, h('div.vista-cab', h('h1', 'Por ti')), barraAbas, this.barraChips, this.corpo);
    this._renderChips(null);
    this._ligarTeclado();
    ouvir('estado-limpo', () => {
      clearTimeout(this.ag);
      this.ag = null;
      this.focoIdx = -1;
      this.cartoes.clear();
      this.duvEls.clear();
      rascunhosDuvida.clear();
      duvidasDescartadas.clear();
      this.lista.replaceChildren();
      limpar(this.corpo);
      for (const [, o] of this.abas) o.cont.textContent = '0';
      for (const [, o] of this.chipsEls) o.cont.textContent = '0';
    });
    ouvir('area-trocada', () => {
      this.focoIdx = -1;
      this.cartoes.clear();
      this.duvEls.clear();
      this.lista.replaceChildren();
    });
    for (const e of ['areas-lista', 'permissoes-lista', 'sessoes-lista', 'orq-estado']) ouvir(e, () => this.fora());
    ouvir('permissao', (reg) => {
      if (!this.cartoes.has(reg.p.pedido) && pendente(reg)) this.agendar();
      else if (reg.situacao !== 'pendente') this.agendar();
    });
    ouvir('sessao', () => this.agendar());
  }

  _ligarTeclado() {
    if (typeof document === 'undefined' || typeof document.addEventListener !== 'function') return;
    this._aoTeclaPorti = (e) => {
      if (!e || e.defaultPrevented || e.ctrlKey || e.metaKey || e.altKey || e.isComposing) return;
      if (estado.vista !== 'porti') return;
      if (this.raiz && this.raiz.hidden) return;
      const doc = document;
      if (doc.querySelector && doc.querySelector('dialog[open]')) return;
      const tgt = e.target;
      if (tgt && (tgt.isContentEditable || /^(INPUT|TEXTAREA|SELECT)$/.test(String(tgt.tagName || '').toUpperCase()))) return;
      const k = String(e.key || '').toLowerCase();
      if (!['j', 'k', 'a', 'n', 'd', 'o'].includes(k)) return;
      const itens = [...this.corpo.querySelectorAll('.porti-item')];
      if (!itens.length) return;
      if (k === 'j' || k === 'k') {
        e.preventDefault();
        const delta = k === 'j' ? 1 : -1;
        this.focoIdx = this.focoIdx < 0 ? (k === 'j' ? 0 : itens.length - 1) : (this.focoIdx + delta + itens.length) % itens.length;
        this._marcarFoco(itens);
        return;
      }
      const alvo = itens[this.focoIdx] || itens[0];
      if (!alvo) return;
      if (k === 'o') {
        const bt = alvo.querySelector('[data-abrir-sessao]');
        if (bt) { e.preventDefault(); bt.click(); }
      } else if (k === 'a') {
        const bt = alvo.querySelector('button[data-tipo="permitir_uma_vez"]:not(:disabled)');
        if (!bt) return;
        e.preventDefault();
        const permEl = alvo.querySelector('article.permissao[data-pedido]');
        const pedId = permEl && permEl.getAttribute('data-pedido');
        const reg = pedId ? estado.permissoes.get(pedId) : null;
        if (reg && reg.p && reg.p.fora_da_pasta === true) {
          confirmar({
            titulo: 'Permitir ação fora da pasta?',
            texto: 'Este comando atua fora da pasta da sessão. Confirma permitir uma vez?',
            rotuloOk: 'Permitir uma vez',
            perigo: true,
          }).then((ok) => { if (ok && bt.isConnected) bt.click(); });
        } else {
          bt.click();
        }
      } else if (k === 'n') {
        const bt = alvo.querySelector('button[data-tipo="negar_uma_vez"]:not(:disabled), button[data-tipo="negar_sempre"]:not(:disabled)');
        if (bt) { e.preventDefault(); bt.click(); }
      } else if (k === 'd') {
        const bt = alvo.querySelector('[data-acao="aviso-lido"], [data-acao="duvida-descartar"]');
        if (bt) { e.preventDefault(); bt.click(); }
      }
    };
    document.addEventListener('keydown', this._aoTeclaPorti);
  }

  _marcarFoco(itens) {
    for (let i = 0; i < itens.length; i++) {
      if (i === this.focoIdx) {
        itens[i].setAttribute('data-porti-foco', '1');
        if (typeof itens[i].scrollIntoView === 'function') itens[i].scrollIntoView({ block: 'nearest' });
      } else {
        itens[i].removeAttribute('data-porti-foco');
      }
    }
  }

  fora() {
    this.render();
  }

  atualizar() {
    return this.aoRecarregar();
  }

  _renderChips(conts = null) {
    const grupo = grupoDaSubvistaPorti(this.subvista);
    const defs = grupo === 'tudo' ? CHIPS_ACOES : grupo === 'respondidas' ? CHIPS_HISTORICO : null;
    if (!defs) {
      this.barraChips.hidden = true;
      this.barraChips.replaceChildren();
      this.chipsEls.clear();
      return;
    }
    this.barraChips.hidden = false;
    if (this._grupoChips !== grupo) {
      this._grupoChips = grupo;
      this.chipsEls.clear();
      limpar(this.barraChips, defs.map(([id, rot]) => {
        const cont = h('span.sub-cont', '0');
        const bt = h('button.chip.porti-chip', {
          type: 'button',
          role: 'tab',
          'data-subvista-chip': id,
          'aria-selected': this.subvista === id ? 'true' : 'false',
        }, rot, ' ', cont);
        bt.addEventListener('click', () => this.definirSubvista(id));
        this.chipsEls.set(id, { bt, cont });
        return bt;
      }));
    }
    for (const [id, obj] of this.chipsEls) {
      obj.bt.setAttribute('aria-selected', this.subvista === id ? 'true' : 'false');
      if (conts && id in conts) obj.cont.textContent = String(conts[id] || 0);
    }
  }

  definirSubvista(id) {
    if (!SUBVISTAS_VALIDAS.has(id)) id = 'tudo';
    this.subvista = id;
    this.focoIdx = -1;
    estado.subvista.porti = id;
    const grp = grupoDaSubvistaPorti(id);
    for (const [k, obj] of this.abas) obj.bt.setAttribute('aria-selected', k === grp ? 'true' : 'false');
    this._renderChips(this._ultConts || null);
    this.render();
  }

  cartaoDuvida(d) {
    const id = d.id;
    const k = String(id);
    const ops = opcoesDaDuvida(d.opcoes);
    const eco = duvMod?.ecoRespostaDuvida(d);
    const antiga = !!(d.respondida || (d.estado && d.estado !== 'aberta'));
    const escreve = podeEscrever() && !eco && !antiga;
    const assin = JSON.stringify([id, d.pergunta, d.texto, d.titulo, d.opcoes, d.estado, d.respondida, !!eco, escreve]);
    const ant = this.duvEls.get(k);
    const focado = typeof document !== 'undefined' && document.activeElement && ant?.el?.contains?.(document.activeElement);
    const emDesf = Boolean(ant?.el?.querySelector?.('[data-desfazer-ativo="1"]'));
    if (ant && (focado || emDesf || ant.assin === assin)) {
      if (!focado && rascunhosDuvida.has(k)) ant.campo.value = rascunhosDuvida.get(k);
      return ant.el;
    }
    const perg = txt(d.pergunta || d.texto || d.titulo, 'Dúvida sem descrição');
    const pEl = h('div.duv-pergunta');
    if (this.enriquecerDuvida) this.enriquecerDuvida(pEl, perg);
    else revelarEm(pEl, perg);
    const campo = h('input.campo', { type: 'text', placeholder: 'Responder diretamente…', 'aria-label': `Resposta para dúvida #${id}` });
    if (rascunhosDuvida.has(k)) campo.value = rascunhosDuvida.get(k);
    campo.addEventListener('input', () => rascunhosDuvida.set(k, campo.value));
    const elAudio = h('div.n3a-ditado', { hidden: true, role: 'status', 'aria-live': 'polite' });
    const ctlRef = { ctl: null };
    const inArq = h('input', { type: 'file', accept: 'audio/*', hidden: true });
    const audio = (arquivo) => import('./n3a-duvida-conversa.js').then((m) => (duvMod = m).acionarAudioDuvida({ ctlRef, campo, botao: btAudio, painel: elAudio, inArq, arquivo, chave: k, rascunhos: rascunhosDuvida }));
    const btAudio = botao('', { classe: 'fantasma icone', icone: 'microfone', rotuloAria: 'Responder por voz ou áudio', 'data-acao': 'duvida-audio' }, () => audio());
    inArq.addEventListener('change', () => { const f = inArq.files?.[0]; inArq.value = ''; if (f) audio(f); });
    const btArq = botao('', { classe: 'fantasma icone', icone: 'anexar', hidden: true, 'data-acao': 'duvida-audio-arquivo' }, () => inArq.click());
    const enviar = (t, acao = false) => import('./n3a-duvida-conversa.js').then(async (m) => {
      await (duvMod = m).responderDuvidaNaTela(d, String(t ?? campo.value).trim(), () => this.render(), { executarAcao: acao });
      if (d.respondida) { rascunhosDuvida.delete(k); this.duvEls.delete(k); }
    });
    const btDesc = botao(antiga ? 'Apagar' : 'Descartar', { classe: 'fantasma pequeno', 'data-acao': 'duvida-descartar' }, () => {
      const done = () => descartarDuvidaOtimista(d, { aoMudar: () => { this.duvEls.delete(k); this.render(); } });
      if (li && li.isConnected) animarSaida(li, () => done(), { duracao: 140 });
      else done();
    });
    const li = h('li.porti-item', h('article.cartao.permissao.duvida', { 'data-duvida': k },
      h('div.perm-cab', criarAvatar(txt(d.agente || d.funcionario, 'coordenador'), 'esperando_permissao', 'm', undefined, { animar: false }),
        h('div.perm-id', h('div.perm-titulo', `Dúvida #${id}`),
          h('div.perm-sessao', d.funcionario ? h('span.agente-nome', txt(d.funcionario)) : null, d.area || d.area_trabalho ? h('span.selo', txt(d.area || d.area_trabalho)) : null, d.criado_em ? h('span.apoio', tempoRelativo(horaIso(d.criado_em))) : null)),
        botao('Ouvir', { classe: 'fantasma pequeno', icone: 'altoFalante', 'data-acao': 'ouvir-duvida' }, () => import('./n3a-narrador.js').then((m) => m.ouvirTexto(perg)))),
      pEl, eco,
      escreve && ops.length ? h('div.perm-opcoes', ops.map((op) => botao(op, { classe: 'pequeno' }, () => enviar(op, true)))) : null,
      escreve || eco || antiga ? null : h('div.perm-nota', { 'data-somente-leitura': '1' }, 'Somente leitura nesta área: quem responde é quem opera a área.'),
      escreve ? elAudio : null,
      escreve ? h('div.acoes.duv-acoes', campo, btAudio, btArq, inArq, botao('Responder', { classe: 'primario pequeno' }, () => enviar()), btDesc) : (!eco && podeEscrever() ? h('div.acoes', btDesc) : null),
    ));
    if (!ant) animarEntrada(li);
    this.duvEls.set(k, { el: li, campo, assin });
    return li;
  }

  agendar() {
    if (this.ag) return;
    this.ag = setTimeout(() => {
      this.ag = null;
      this.fora();
    }, 30);
  }

  cartaoParada(s) {
    const st = s.estado || 'erro';
    const ag = txt(s.agente) || s.sessao;
    const gastoTxt = textoGastoCurto(s.gasto);
    return h('li.porti-item', h('article.cartao.porti-parada', { 'data-sessao': s.sessao },
      h('div.perm-cab',
        criarAvatar(ag, st, 'm', undefined, { animar: st === 'rodando' }),
        h('div.perm-id',
          h('div.perm-sessao',
            h('strong', txt(s.titulo) || resumoPasta(s.pasta) || s.sessao),
            h('span.agente-nome', txt(s.agente, 'Agente')),
            s.no ? h('span', nomeMaquina(s.no)) : null,
          ),
          h('div.perm-sessao',
            h(`span.selo${st === 'erro' ? '.erro' : '.vez'}`, s.interrompida && st !== 'erro' && st !== 'parada_no_limite' ? 'Interrompida' : (ROTULO_ESTADO[st] || txt(st))),
            s.pasta ? h('span.mono', resumoPasta(s.pasta)) : null,
            gastoTxt ? h('span.gasto-chip.mono.num', { title: dicaGasto(s.gasto) }, gastoTxt) : null,
            s.ultima_atividade ? h('span.apoio', tempoRelativo(s.ultima_atividade)) : null,
          ),
        ),
      ),
      h('div.acoes',
        botao('Abrir conversa', { classe: 'primario pequeno', 'data-abrir-sessao': s.sessao }, (e) => emitir('abrir-sessao', { sessao: s.sessao, origem: e.currentTarget })),
        podeEscrever() ? botao('Retentar', { classe: 'pequeno', 'data-acao': 'retentar-sessao', 'data-retentar-sessao': s.sessao }, async (e) => {
          const bt = e.currentTarget;
          bt.disabled = true;
          try {
            const resp = await api.soltarFila(s.sessao);
            const itens = Number((resp && resp.resultado && resp.resultado.itens) ?? (resp && resp.itens) ?? 0);
            if (itens === 0 && (s.interrompida || s.estado === 'erro')) {
              await chamar(`/api/v1/sessoes/${enc(s.sessao)}/mensagens`, {
                metodo: 'POST',
                corpo: { texto: 'Continue de onde parou.' },
                chave: novaChave(),
              });
              atualizarSessao(s.sessao, { estado: 'rodando', interrompida: false, ultima_atividade: new Date().toISOString() });
            } else {
              atualizarSessao(s.sessao, { interrompida: false });
            }
            avisar('Retomada enviada.');
          } catch (err) { avisar(mensagemAmigavel(err), true); } finally { bt.disabled = false; }
        }) : null),
    ));
  }

  render() {
    const doc = typeof document !== 'undefined' ? document : null;
    const f = doc && doc.activeElement && this.corpo?.contains?.(doc.activeElement) ? doc.activeElement : null;
    const s0 = f?.selectionStart ?? null;
    const s1 = f?.selectionEnd ?? null;
    try { this._renderConteudo(); } finally {
      if (f?.isConnected && doc.activeElement !== f && f.focus) {
        f.focus({ preventScroll: true });
        if (s0 !== null && s1 !== null && f.setSelectionRange) try { f.setSelectionRange(s0, s1); } catch {}
      }
    }
  }

  _renderConteudo() {
    const perms = [...estado.permissoes.values()];
    const pendentes = perms.filter((r) => pendente(r) || (this.subvista !== 'respondidas' && this.cartoes.has(r.p.pedido)));
    pendentes.sort((a, b) => {
      const pa = pendente(a) ? 0 : 1;
      const pb = pendente(b) ? 0 : 1;
      if (pa !== pb) return pa - pb;
      return (Date.parse(a.p.vence_em) || Infinity) - (Date.parse(b.p.vence_em) || Infinity);
    });
    const soPendentes = perms.filter(pendente);
    const paradas = ordenarSessoes([...estado.sessoes.values()].filter(sessaoParada));
    const duvidas = (Array.isArray(estado.orqDuvidas) ? estado.orqDuvidas : [])
      .filter((d) => duvidaAberta(d) && !duvidasDescartadas.has(String(d.id)));
    const avisos = Array.isArray(estado.orqAvisos) ? estado.orqAvisos : [];
    const respondidas = perms.filter((r) => !pendente(r)).sort((a, b) => (Date.parse(b.decididaEm) || 0) - (Date.parse(a.decididaEm) || 0));

    const conts = {
      tudo: soPendentes.length + paradas.length + duvidas.length,
      permissoes: soPendentes.length,
      duvidas: duvidas.length,
      esperando_ok: 0,
      entregaveis: 0,
      paradas: paradas.length,
      avisos: avisos.filter((x) => x && !x.lido).length,
      respondidas: respondidas.length,
      envios: 0,
    };
    this._ultConts = conts;
    const grp = grupoDaSubvistaPorti(this.subvista);
    for (const [k, obj] of this.abas) {
      obj.cont.textContent = String(conts[k] || 0);
      obj.bt.setAttribute('aria-selected', k === grp ? 'true' : 'false');
    }
    this._renderChips(conts);

    if (estado.permissoesSituacao === 'carregando' && !estado.permissoes.size) {
      limpar(this.corpo, esqueleto(2, true));
      return;
    }
    if (estado.permissoesSituacao === 'erro' && !estado.permissoes.size) {
      limpar(this.corpo, blocoErro(estado.permissoesErro, () => this.aoRecarregar()));
      return;
    }

    const vazio = (id, t, f) => limpar(this.corpo, estadoVazio(id, t, f));
    if (this.subvista === 'duvidas') return duvidas.length ? limpar(this.corpo, h('ul.lista', { 'aria-label': 'Dúvidas abertas' }, duvidas.map((d) => this.cartaoDuvida(d)))) : vazio('porti-duvidas', 'Nenhuma dúvida esperando por ti', 'Perguntas enviadas pelos funcionários via orq_perguntar (/api/orq/estado) aparecem aqui para decisão humana.');
    if (this.subvista === 'avisos') return avisos.length ? limpar(this.corpo, h('ul.lista', { 'aria-label': 'Avisos do sistema' }, avisos.map((a) => { const sp = h('strong'); revelarEm(sp, txt(a.titulo || a.mensagem, 'Aviso')); return h('li.porti-item', h('article.cartao', sp, a.detalhe ? h('p.apoio', txt(a.detalhe)) : null)); }))) : vazio('porti-avisos', 'Nenhum aviso novo', 'Alertas operacionais, falhas de rotina e avisos de outras áreas aparecem aqui.');
    if (this.subvista === 'paradas') return paradas.length ? limpar(this.corpo, h('ul.lista', { 'aria-label': 'Conversas paradas' }, paradas.map((s) => this.cartaoParada(s)))) : vazio('porti-paradas', 'Nenhuma conversa parada', 'Conversas com erro, interrompidas ou paradas no limite aparecem aqui.');
    if (this.subvista === 'respondidas') return respondidas.length ? limpar(this.corpo, h('ul.lista', { 'aria-label': 'Permissões respondidas' }, respondidas.map((r) => h('li.porti-item', criarCartaoPermissao(r, 'porti'))))) : vazio('porti-resp', 'Nenhuma decisão registrada ainda', 'As permissões decididas nesta sessão aparecem aqui para consulta rápida.');
    if (this.subvista === 'esperando_ok' || this.subvista === 'entregaveis' || this.subvista === 'envios') {
      limpar(this.corpo);
      return;
    }

    const mostrarExtras = this.subvista === 'tudo';
    const temPendente = pendentes.some(pendente);
    const partes = [];
    if (!temPendente && (!mostrarExtras || (!paradas.length && !duvidas.length))) {
      partes.push(estadoVazio('porti-vazio', 'Nada esperando por ti agora', 'Quando um agente pedir permissão ou abrir uma dúvida, o pedido aparece aqui com tudo o que você precisa para decidir.'));
    }
    const itens = [];
    for (const r of pendentes) {
      let c = this.cartoes.get(r.p.pedido);
      if (!c) {
        c = h('li.porti-item', criarCartaoPermissao(r, 'porti'));
        this.cartoes.set(r.p.pedido, c);
      }
      itens.push(c);
    }
    if (mostrarExtras) {
      for (const d of duvidas) itens.push(this.cartaoDuvida(d));
      for (const s of paradas) itens.push(this.cartaoParada(s));
    }
    if (itens.length) {
      this.lista.replaceChildren(...itens);
      partes.push(this.lista);
    }
    limpar(this.corpo, ...partes);
  }

  podar() {
    for (const [pedido, el] of this.cartoes) {
      const r = estado.permissoes.get(pedido);
      if (!r || !pendente(r)) {
        this.cartoes.delete(pedido);
        el.remove();
      }
    }
  }
}
