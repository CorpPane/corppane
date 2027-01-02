// Vista Subir (Orquestração dedicada): Esperando, Subindo + Fiscal, No ar e Como sobe.
// Carregada sob demanda (<= 60 KiB gzip). Ações sensíveis exigem confirmação explícita.

import { h, botao, limpar } from '../dom.js';
import {
  estado, ouvir, sinalAreaAtual, logado, aindaValido, vistaVisivel, podeEscrever, horaIso, ESTADOS_ENTREGA_ESPERANDO,
} from '../estado.js';
import { api, ehIndisponivel, mensagemAmigavel } from '../api.js';
import { confirmar, avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { esqueleto, estadoVazio } from '../vistas.js';
import { txt, tempoRelativo } from '../util.js';
import * as N3 from './n3b-subir.js';
import { reconciliarLista, capturarDetalhesAbertos, restaurarDetalhesAbertos } from './dom-patch.js';

const SUBVISTAS = [
  ['esperando', 'Esperando'],
  ['subindo', 'Subindo'],
  ['no-ar', 'No ar'],
  ['como-sobe', 'Como sobe'],
];

function textoSeguro(valor, fallback = '') {
  const sp = h('span');
  revelarEm(sp, txt(valor, fallback));
  return sp;
}

/** Estados de `EntregaDados.estado` (regras/fluxo.rs) em cada sub-vista. */
export const ESTADOS_SUBINDO = ['aprovada', 'subindo'];
export const ESTADOS_NO_AR = ['no_ar', 'retirada'];

const ROTULO_ESTADO_ENTREGA = {
  pronta: 'pronta',
  falhou: 'falhou',
  aprovada: 'aprovada',
  subindo: 'subindo',
  no_ar: 'no ar',
  retirada: 'retirada',
};

function seloSituacao(sit) {
  const s = txt(sit, 'pendente').toLowerCase();
  const rot = ROTULO_ESTADO_ENTREGA[s] || s;
  if (s === 'aprovado' || s === 'aprovada' || s === 'no_ar' || s === 'verde' || s === 'ok') return h('span.selo.ok', rot);
  if (s === 'bloqueado' || s === 'falhou' || s === 'erro' || s === 'reprovado') return h('span.selo.erro', rot);
  if (s === 'pronta' || s === 'esperando' || s === 'ajustes' || s === 'subindo' || s === 'revisao' || s === 'em_revisao') return h('span.selo.vez', rot);
  return h('span.selo', rot);
}

/**
 * C-F4 / A-04: o Subir lê só o que o `EstadoTela` manda (regras.rs): `entregas[].estado`
 * e `lote`. Esperando = `pronta`/`falhou` (pedem a pessoa); Subindo = `aprovada`/`subindo`,
 * agrupadas pelo `lote` que veio na entrega; No ar = `no_ar`/`retirada`, sem ação.
 */
export function separarEntregas(entregas) {
  const lista = (Array.isArray(entregas) ? entregas : []).filter((e) => e && typeof e === 'object');
  const est = (e) => txt(e.estado).toLowerCase();
  const esperando = lista.filter((e) => ESTADOS_ENTREGA_ESPERANDO.includes(est(e)));
  const subindo = lista.filter((e) => ESTADOS_SUBINDO.includes(est(e)));
  const noAr = lista.filter((e) => ESTADOS_NO_AR.includes(est(e)));
  const lotes = new Map();
  for (const e of subindo) {
    const id = Number.isFinite(Number(e.lote)) && Number(e.lote) > 0 ? Number(e.lote) : null;
    const chave = id === null ? `sem-lote-${e.id}` : `lote-${id}`;
    if (!lotes.has(chave)) lotes.set(chave, { id, entregas: [] });
    lotes.get(chave).entregas.push(e);
  }
  return { esperando, subindo, noAr, lotes: [...lotes.values()] };
}

export class VistaSubir {
  constructor(raiz) {
    this.raiz = raiz;
    this.subvista = 'esperando';
    this.fiscal = null;
    this.fiscalSituacao = 'inicial';
    this.fiscalErro = null;
    this.startups = [];
    this.startupsSit = 'inicial';
    this.startupFiltro = '';
    this.noArLimite = 20;
    this.noArFiltro = 'todas';
    this.corpo = h('div.lista');
    this.abas = new Map();

    const barra = h('div.sub-abas.n3b-subabas', { role: 'tablist', 'aria-label': 'Sub-vistas de Subir' },
      SUBVISTAS.map(([id, rot]) => {
        const b = h('button.sub-aba', {
          type: 'button',
          role: 'tab',
          'aria-selected': id === this.subvista ? 'true' : 'false',
          'data-subvista': id,
        }, rot);
        b.addEventListener('click', () => this.definirSubvista(id));
        this.abas.set(id, b);
        return b;
      }),
    );

    limpar(raiz,
      h('div.vista-cab',
        h('h1', 'Subir'),
        botao('Atualizar', { classe: 'pequeno', icone: 'recarregar' }, () => {
          // Atualizar relê também a política e o "Sem entrega declarada" (a faixa segue com o último modo lido).
          if (this.n3b) this.n3b.polSit = this.n3b.semSit = '';
          this.recarregar();
        }),
      ),
      barra,
      this.corpo,
    );

    // L-01: escondida, a vista não redesenha nem busca; volta a fazer isso quando entra na tela.
    ouvir('orq-estado', () => { if (vistaVisivel(this.raiz)) this.render(); });
    ouvir('areas-lista', () => { if (vistaVisivel(this.raiz)) this.render(); });
    // A política mudou noutra aba ou aparelho (SSE `orq.atualizado` · `subir.politica_atualizada`): a leitura
    // fica velha. Relê já só com a faixa ou Como sobe na tela e com pessoa (L-01 / W-95); senão, ao voltar.
    ouvir('n4t-evento', (ev) => {
      if (!ev || ev.nome !== 'orq.atualizado' || !ev.dados || ev.dados.tipo !== 'subir.politica_atualizada') return;
      if (!N3.invalidarPolitica(this) || !logado() || !vistaVisivel(this.raiz)) return;
      if (this.subvista === 'esperando' || this.subvista === 'como-sobe') this.render();
    });
    // PS-C2: troca de área zera o Fiscal e o desenho; só busca de novo se estiver na tela.
    ouvir('area-trocada', () => {
      this._zerar();
      limpar(this.corpo);
      if (vistaVisivel(this.raiz)) this.render();
    });
    // W-95: sair / 401 zera o cache e o que está desenhado, sem buscar nada.
    ouvir('estado-limpo', () => {
      this._zerar();
      limpar(this.corpo);
    });
  }

  _zerar() {
    this.fiscal = null;
    this.fiscalSituacao = 'inicial';
    this.fiscalErro = null;
    this.startups = [];
    this.startupsSit = 'inicial';
    this.startupFiltro = '';
    this.noArLimite = 20;
    this.noArFiltro = 'todas';
    // W-95 / PS-C2: política, "Sem entrega declarada", o corpo de Como sobe e o que voava somem; a próxima
    // pessoa ou área lê e desenha do zero.
    this.n3b = null;
    this.comoCorpo = null;
  }

  definirSubvista(id) {
    if (id === 'ajustes') id = 'como-sobe';
    if (!SUBVISTAS.some((x) => x[0] === id)) id = 'esperando';
    this.subvista = id;
    estado.subvista.subir = id;
    if (typeof history !== 'undefined' && typeof location !== 'undefined' && estado.vista === 'subir' && !estado.sessaoAberta) {
      const alvo = `/subir/${id === 'como-sobe' ? 'ajustes' : id}`;
      if (location.pathname !== alvo) history.replaceState(null, '', alvo);
    }
    for (const [k, bt] of this.abas) bt.setAttribute('aria-selected', k === id ? 'true' : 'false');
    if (id === 'subindo' && this.fiscalSituacao === 'inicial') this.carregarFiscal();
    this.render();
  }

  async recarregar() {
    if (!logado()) return;
    const area = estado.areaAtiva;
    const ger = estado.geracaoArea;
    try {
      const { dados } = await api.orqEstado(area, 'subir', '', sinalAreaAtual());
      if (!aindaValido(ger, area)) return;
      estado.orqEstado = dados;
      estado.orqDisponivel = true;
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (ehIndisponivel(e)) estado.orqDisponivel = false;
    }
    await Promise.all([this.carregarFiscal(), this.carregarStartups()]);
    this.render();
  }

  async carregarStartups() {
    if (!logado() || !vistaVisivel(this.raiz)) return;
    const area = estado.areaAtiva;
    const ger = estado.geracaoArea;
    this.startupsSit = 'carregando';
    try {
      const { dados } = await api.orqEquipe(sinalAreaAtual());
      if (!aindaValido(ger, area)) return;
      this.startups = N3.normalizarStartups(dados, area);
      this.startupsSit = 'ok';
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!aindaValido(ger, area)) return;
      this.startups = [];
      this.startupsSit = 'ok';
    }
    if (this.startups.length && vistaVisivel(this.raiz)) this.render();
  }

  async carregarFiscal() {
    if (!logado()) return;
    const area = estado.areaAtiva;
    const ger = estado.geracaoArea;
    this.fiscalSituacao = 'carregando';
    try {
      const { dados } = await api.orqFiscal(sinalAreaAtual());
      if (!aindaValido(ger, area)) return;
      this.fiscal = dados;
      this.fiscalSituacao = 'ok';
      this.fiscalErro = null;
    } catch (e) {
      if (e && e.name === 'AbortError') return;
      if (!aindaValido(ger, area)) return;
      this.fiscalSituacao = ehIndisponivel(e) ? 'indisponivel' : 'erro';
      this.fiscalErro = e;
    }
    this.render();
  }

  extrairDados() {
    const o = estado.orqEstado && typeof estado.orqEstado === 'object' ? estado.orqEstado : {};
    return separarEntregas(o.entregas);
  }

  async aprovarEntrega(entrega) {
    // S-4/S-24 (N4 W-61): só pessoa administradora, ou com a capacidade explícita, aprova subida.
    if (!podeEscrever() || !N3.podeDecidir('subir_aprovar')) return;
    const shaInteiro = txt(entrega.sha);
    const sha = shaInteiro.slice(0, 10);
    const viaDonaInicial = txt(entrega.sobe) === 'dona' || Boolean(txt(entrega.migracao));
    const ok = await confirmar({
      titulo: sha ? `Confirmar promoção ${sha}?` : (viaDonaInicial ? 'Aprovar entrega?' : 'Aprovar entrega para lote?'),
      texto: `Produto: ${txt(entrega.produto || entrega.repo)} · branch ${txt(entrega.branch)}${sha ? ` · commit ${sha}` : ''}. ${viaDonaInicial ? 'Este clique aprova e manda subir pela conversa dona (fora da release).' : 'Este clique põe a entrega no lote; a subida segue o fluxo supervisionado.'}`,
      rotuloOk: 'Aprovar',
    });
    if (!ok) return;
    const area = estado.areaAtiva;
    const ger = estado.geracaoArea;
    try {
      // Antes do 2º clique valer, relê a entrega: se o agente redeclarou com outro commit, aborta.
      // Releitura que falha também aborta: nunca compara com o estado antigo. Vem inteira do servidor,
      // não remontada do que a tela já tinha.
      let novo;
      try {
        ({ dados: novo } = await api.orqEstado(area, 'subir', '', sinalAreaAtual(), true));
      } catch (e) {
        if (e && e.name === 'AbortError') return;
        if (aindaValido(ger, area)) avisar(`Não deu pra conferir o commit agora (${mensagemAmigavel(e)}). Nada foi aprovado; tente de novo.`, true);
        return;
      }
      if (!aindaValido(ger, area)) return;
      estado.orqEstado = novo;
      estado.orqDisponivel = true;
      const atual = N3.entregaPorId(estado.orqEstado, entrega.id);
      if (!atual || !N3.mesmoCommit(atual.sha, shaInteiro)) {
        avisar(atual ? `A entrega mudou de commit (agora ${txt(atual.sha).slice(0, 10)}). Confira e aprove de novo.` : 'A entrega não está mais esperando.', true);
        this.render();
        return;
      }
      const viaDona = txt(atual.sobe) === 'dona' || Boolean(txt(atual.migracao));
      if (viaDona) {
        await api.orqAprovarEntrega(entrega.id, { sha_esperado: shaInteiro, commit_confirmado: shaInteiro });
        if (!aindaValido(ger, area)) return;
        avisar('Entrega aprovada. Enviando para a conversa dona subir.');
      } else {
        // EntradaAprovarLote (subir/release.rs) lê `entregas`; `sha_esperado`/`commit_confirmado`
        // pedem ao servidor recusar com 409 se o commit mudou (ROTAS-FALTANDO-N3B.md).
        await api.orqAprovarLote({ entregas: [entrega.id], sha_esperado: { [entrega.id]: shaInteiro }, commit_confirmado: shaInteiro });
        if (!aindaValido(ger, area)) return;
        avisar('Entrega aprovada no lote.');
      }
      await this.recarregar();
    } catch (e) {
      if (aindaValido(ger, area)) avisar(mensagemAmigavel(e), true);
    }
  }

  async acaoLote(lote, acao) {
    if (!podeEscrever() || !lote || !lote.id) return;
    const ehVoltar = acao === 'voltar';
    const ok = await confirmar({
      titulo: ehVoltar ? `Voltar lote #${lote.id}?` : `Mandar lote #${lote.id} para subir?`,
      texto: ehVoltar
        ? 'O lote sai da fila de subida e volta para revisão.'
        : 'O lote aprovado será encaminhado para o fluxo de subida supervisionado.',
      rotuloOk: ehVoltar ? 'Voltar lote' : 'Mandar subir',
      perigo: ehVoltar,
    });
    if (!ok) return;
    const area = estado.areaAtiva;
    const ger = estado.geracaoArea;
    try {
      if (ehVoltar) await api.orqVoltarLote(lote.id);
      else await api.orqMandarLote(lote.id);
      if (!aindaValido(ger, area)) return;
      avisar(ehVoltar ? 'Lote devolvido.' : 'Lote enviado para subida.');
      await this.recarregar();
    } catch (e) {
      if (aindaValido(ger, area)) avisar(mensagemAmigavel(e), true);
    }
  }

  cartaoEntrega(e, permitirAprovar) {
    const revisao = txt(e.revisao_estado);
    const quando = tempoRelativo(horaIso(e.fim_em || e.atualizado_em || e.criado_em));
    const mudaTxt = txt(e.muda);
    const tituloTxt = (permitirAprovar && mudaTxt) ? mudaTxt : txt(e.produto || e.repo, 'Entrega');
    const branchTxt = txt(e.branch);
    const sha10 = txt(e.sha).slice(0, 10);
    const refCompacta = branchTxt && sha10 ? `${branchTxt}@${sha10}` : (branchTxt || sha10);
    return h('article.cartao.orq-card', { 'data-entrega': String(e.id || ''), 'data-estado': txt(e.estado) },
      h('div.orq-card-cab',
        h('strong', textoSeguro(tituloTxt, 'Entrega')),
        seloSituacao(e.estado || 'pronta'),
        revisao ? seloSituacao(revisao) : null,
      ),
      h('div.orq-card-meta',
        refCompacta ? h('span.mono.n3b-ref-chip', refCompacta) : null,
        e.lote ? h('span', `lote #${txt(e.lote)}`) : null,
        e.sobe ? h('span', `via ${txt(e.sobe)}`) : null,
        quando ? h('span', quando) : null,
      ),
      !permitirAprovar && mudaTxt ? h('p.orq-card-texto', textoSeguro(mudaTxt)) : null,
      e.resultado && txt(e.estado) !== 'pronta' ? h('p.apoio', textoSeguro(e.resultado)) : null,
      permitirAprovar && podeEscrever() && N3.podeDecidir('subir_aprovar') ? h('div.acoes',
        botao('Subir', { classe: 'primario pequeno', 'data-acao': 'aprovar-entrega', title: 'Aprovar: o segundo clique confirma o commit' }, () => this.aprovarEntrega(e)),
      ) : null,
    );
  }

  /** Lote como o backend o define: as entregas com o mesmo `lote` (nada além disso). */
  cartaoLote(l) {
    const estados = l.entregas.map((e) => txt(e.estado));
    const todasSubindo = estados.every((x) => x === 'subindo');
    const alguemAprovada = estados.includes('aprovada');
    const titulo = l.id ? `Lote #${l.id}` : 'Aprovada, sem lote';
    const escreve = podeEscrever() && !!l.id;
    return N3.enriquecerLote(this, l, h('article.cartao.orq-card', { 'data-lote': l.id ? String(l.id) : '' },
      h('div.orq-card-cab',
        h('strong', titulo),
        seloSituacao(todasSubindo ? 'subindo' : 'aprovada'),
      ),
      h('ul.orq-mini-lista', l.entregas.map((e) => h('li', { 'data-entrega': String(e.id || '') },
        textoSeguro(`${txt(e.produto || e.repo, 'Entrega')} · ${txt(e.branch)}`),
        ' ',
        seloSituacao(e.estado),
      ))),
      escreve ? h('div.acoes',
        alguemAprovada
          ? botao('Mandar subir', { classe: 'primario pequeno', 'data-acao': 'mandar-lote' }, () => this.acaoLote(l, 'mandar'))
          : null,
        botao('Voltar lote', { classe: 'pequeno', 'data-acao': 'voltar-lote' }, () => this.acaoLote(l, 'voltar')),
      ) : null,
    ));
  }

  blocoFiscal() {
    if (this.fiscalSituacao === 'carregando') return esqueleto(1);
    if (this.fiscalSituacao === 'indisponivel') {
      return h('div.nota', 'Leitura do Fiscal de subida (/api/orq/subidas/fiscal) aguardando integração do servidor nesta área.');
    }
    if (!this.fiscal) return null;
    const f = this.fiscal;
    const itens = Array.isArray(f.verificacoes) ? f.verificacoes : Array.isArray(f.itens) ? f.itens : [];
    const estF = txt(f.estado || f.situacao || 'ativo').toLowerCase();
    const dec = Number(f.decorrido_s ?? f.duracao_s);
    const med = Number(f.mediana_s ?? f.mediana_projeto_s);
    const lento = Number.isFinite(dec) && Number.isFinite(med) && med > 0 && (dec / med) >= 1.3;
    const temAlerta = /erro|falh|atras|crit|alert|reprov|bloque/.test(estF)
      || lento
      || itens.some((it) => /erro|falh|atras|crit|alert|reprov|bloque/.test(txt(it && (it.situacao || it.status)).toLowerCase()));
    const det = h('details.cartao.orq-card.n3b-fiscal-det', {
      'aria-label': 'Fiscal de subida',
      'data-detalhe-chave': 'fiscal-subida',
      'data-fiscal-alerta': temAlerta ? '1' : '0',
      open: temAlerta,
    },
      h('summary.n3b-fiscal-sum',
        h(`span.n3b-led.${temAlerta ? 'erro' : 'ok'}`),
        h('strong', 'Fiscal de subida'),
        seloSituacao(f.estado || f.situacao || 'ativo'),
        h('span.apoio', temAlerta ? 'há alertas para conferir' : (itens.length ? `${itens.length} verificação(ões) ok` : 'tudo certo')),
      ),
      h('div.n3b-fiscal-corpo',
        f.resumo ? h('p.orq-card-texto', textoSeguro(f.resumo)) : h('p.apoio', 'Acompanha lotes em subida, preflight e janela de conferência.'),
        N3.fiscalMediana(f),
        itens.length
          ? h('ul.orq-mini-lista', itens.map((it) => h('li', textoSeguro(it.nome || it.produto || it.titulo), ' ', seloSituacao(it.situacao || it.status))))
          : null,
      ),
    );
    return det;
  }

  render() {
    N3.garantirCss('subir');
    if (estado.orqDisponivel === false) {
      limpar(this.corpo, h('div.em-breve.cartao',
        h('span.selo.marca', 'Orquestração'),
        h('h2', 'Subir indisponível neste servidor'),
        h('p', 'As rotas /api/orq/estado e /api/orq/subidas/* ainda não responderam nesta instância.'),
      ));
      return;
    }

    if (!logado()) {
      limpar(this.corpo);
      return;
    }
    if (this.startupsSit === 'inicial') this.carregarStartups();
    if (this.subvista === 'subindo' && this.fiscalSituacao === 'inicial') this.carregarFiscal();
    const { esperando, subindo, lotes, noAr } = this.extrairDados();
    for (const [id, n] of [['esperando', esperando.length], ['subindo', subindo.length]]) {
      const b = this.abas.get(id);
      if (b) limpar(b, SUBVISTAS.find((x) => x[0] === id)[1], n ? h('span.contador', String(n)) : null);
    }

    const startups = this.startups || [];
    const temStartups = startups.length > 0;
    const slugItem = (e) => (N3.resolverStartup(e, startups) || N3.STARTUP_OUTROS).slug;
    const contar = (lista) => {
      const m = new Map();
      for (const it of lista) {
        const sl = slugItem(it);
        m.set(sl, (m.get(sl) || 0) + 1);
      }
      return m;
    };
    const contagens = this.subvista === 'esperando' ? contar(esperando)
      : this.subvista === 'subindo' ? contar(subindo)
        : this.subvista === 'no-ar' ? contar(noAr)
          : new Map();
    const totalFiltro = this.subvista === 'esperando' ? esperando.length
      : this.subvista === 'subindo' ? subindo.length
        : this.subvista === 'no-ar' ? noAr.length : 0;

    if (this.startupFiltro && (!temStartups
      || (this.startupFiltro === '_outros' ? !contagens.get('_outros') : !startups.some((s) => s.slug === this.startupFiltro)))) {
      this.startupFiltro = '';
    }
    const abertosDet = capturarDetalhesAbertos(this.corpo);
    const restaurar = () => restaurarDetalhesAbertos(this.corpo, abertosDet);
    const filtroBar = temStartups
      ? N3.barraFiltroStartups(startups, contagens, totalFiltro, this.startupFiltro, (slug) => {
        this.startupFiltro = this.startupFiltro === slug ? '' : slug;
        this.noArLimite = 20;
        this.render();
      })
      : null;

    if (this.subvista === 'esperando') {
      // A faixa diz sempre o modo da subida automática: a política é lida já aqui, não só em Como sobe.
      const u = N3.garantirPolitica(this, () => { if (vistaVisivel(this.raiz)) this.render(); });
      const esperandoFilt = (temStartups && this.startupFiltro)
        ? esperando.filter((e) => slugItem(e) === this.startupFiltro)
        : esperando;
      const partes = [filtroBar, N3.faixaPolitica(u, () => this.definirSubvista('como-sobe'))];
      if (!esperandoFilt.length) {
        partes.push(estadoVazio('subir-vazio', 'Nenhuma entrega esperando', this.startupFiltro ? 'Nenhuma entrega esperando nesta startup.' : 'Branches prontos e revisados declarados pelos funcionários aparecem aqui para aprovação.'));
      } else if (temStartups) {
        const gsLista = N3.agruparPorStartup(esperandoFilt, subindo, startups);
        const listaWrap = h('div.lista', { 'data-lista-subir': 'esperando-startups' });
        reconciliarLista(
          listaWrap,
          gsLista,
          (gs) => `${gs.slug}:${gs.total}`,
          (gs) => h('section.n3b-startup', { 'data-startup': gs.slug },
            gsLista.length > 1 || gs.total > 1 ? N3.cabecalhoStartup(gs) : null,
            ...gs.projetos.map((gp) => h('section.n3b-proj', { 'data-projeto': gp.projeto },
              gp.entregas.length > 1 ? N3.cabecalhoProjeto(gp) : null,
              ...gp.entregas.map((e) => N3.enriquecerEntrega(this, e, this.cartaoEntrega(e, true), { esperando: true, emCurso: gp.emCurso, compacto: gp.entregas.length === 1 }))))),
        );
        partes.push(listaWrap);
      } else {
        const gLista = N3.agruparPorProjeto(esperandoFilt, subindo);
        const listaWrap = h('div.lista', { 'data-lista-subir': 'esperando-projetos' });
        reconciliarLista(
          listaWrap,
          gLista,
          (g) => `${g.projeto}:${g.entregas.length}`,
          (g) => h('section.n3b-proj', { 'data-projeto': g.projeto },
            g.entregas.length > 1 ? N3.cabecalhoProjeto(g) : null,
            ...g.entregas.map((e) => N3.enriquecerEntrega(this, e, this.cartaoEntrega(e, true), { esperando: true, emCurso: g.emCurso, compacto: g.entregas.length === 1 }))),
        );
        partes.push(listaWrap);
      }
      partes.push(N3.blocoSemDeclaracao(this, { startups, startupFiltro: this.startupFiltro }));
      limpar(this.corpo, ...partes);
      restaurar();
      return;
    }

    if (this.subvista === 'subindo') {
      const lotesFilt = (temStartups && this.startupFiltro)
        ? lotes.filter((l) => (l.entregas || []).some((e) => slugItem(e) === this.startupFiltro))
        : lotes;
      const partes = [filtroBar, this.blocoFiscal()];
      if (!lotesFilt.length) {
        partes.push(estadoVazio('lotes-vazio', 'Nenhum lote em subida', this.startupFiltro ? 'Nenhum lote em subida nesta startup.' : 'Quando você aprovar entregas em Esperando, o lote aparece aqui com o estado do Fiscal.'));
      } else if (temStartups) {
        const gsLista = N3.agruparLotesPorStartup(lotesFilt, startups);
        const listaWrap = h('div.lista', { 'data-lista-subir': 'subindo-startups' });
        reconciliarLista(
          listaWrap,
          gsLista,
          (gs) => gs.slug,
          (gs) => h('section.n3b-startup', { 'data-startup': gs.slug },
            gsLista.length > 1 || gs.lotes.length > 1 ? N3.cabecalhoStartup({ ...gs, total: gs.lotes.length, emCurso: true }) : null,
            ...gs.lotes.map((l) => this.cartaoLote(l))),
        );
        partes.push(listaWrap);
      } else {
        const listaWrap = h('div.lista', { 'data-lista-subir': 'subindo-lotes' });
        reconciliarLista(listaWrap, lotesFilt, (l) => String(l.id || 'sem-lote'), (l) => this.cartaoLote(l));
        partes.push(listaWrap);
      }
      limpar(this.corpo, ...partes);
      restaurar();
      return;
    }

    if (this.subvista === 'no-ar') {
      const passaFiltroNoAr = (e) => {
        if (this.noArFiltro === 'retirada') return txt(e.estado) === 'retirada';
        const lat = e.latencia && typeof e.latencia === 'object' ? e.latencia : {};
        const vals = ['10m', '75m', '24h'].map((k) => txt(lat[k] ?? lat[`l${k}`]).toLowerCase());
        if (this.noArFiltro === 'reprovada') return vals.some((v) => /reprov|falh/.test(v));
        if (this.noArFiltro === 'pendente') return txt(e.estado) === 'no_ar' && vals.some((v) => !v || /pend/.test(v));
        return true;
      };
      const noArStartup = (temStartups && this.startupFiltro)
        ? noAr.filter((e) => slugItem(e) === this.startupFiltro)
        : noAr;
      const barraNoAr = h('div.n3b-noar-filtros', { role: 'group', 'aria-label': 'Filtrar entregas no ar' },
        [['todas', 'Todas'], ['pendente', 'Latência pendente'], ['reprovada', 'Reprovada'], ['retirada', 'Retirada']].map(([id, rot]) => {
          const bt = h('button.n3b-startup-chip', {
            type: 'button',
            'data-filtro-noar': id,
            'aria-pressed': this.noArFiltro === id ? 'true' : 'false',
          }, rot);
          bt.addEventListener('click', () => {
            this.noArFiltro = id;
            this.noArLimite = 20;
            this.render();
          });
          return bt;
        }),
      );
      const noArOrdenado = [...noArStartup]
        .filter(passaFiltroNoAr)
        .sort((a, b) => Number(b.fim_em || b.atualizado_em || 0) - Number(a.fim_em || a.atualizado_em || 0));
      if (!noArOrdenado.length) {
        limpar(this.corpo, filtroBar, barraNoAr, estadoVazio('noar-vazio', 'Nenhuma subida concluída nesta janela', this.startupFiltro || this.noArFiltro !== 'todas' ? 'Nenhuma subida corresponde ao filtro.' : 'Publicações confirmadas no ar ficam registradas aqui com SHA e produto.'));
        return;
      }
      const visiveis = noArOrdenado.slice(0, this.noArLimite);
      const restantes = Math.max(0, noArOrdenado.length - visiveis.length);
      const btMais = restantes > 0
        ? h('div.n3b-pag-mais', botao(`Carregar mais (${restantes})`, { classe: 'pequeno', 'data-acao': 'noar-carregar-mais' }, () => {
          this.noArLimite += 20;
          this.render();
        }))
        : null;
      if (temStartups) {
        const grupos = N3.agruparPorStartupNoAr(visiveis, startups);
        const listaWrap = h('div.lista', { 'data-lista-subir': 'noar-startups' });
        reconciliarLista(
          listaWrap,
          grupos,
          (gs) => gs.slug,
          (gs) => h('section.n3b-startup', { 'data-startup': gs.slug },
            N3.cabecalhoStartup(gs),
            ...gs.entregas.map((e) => N3.itemNoArCompacto(this, e))),
        );
        limpar(this.corpo, filtroBar, barraNoAr, listaWrap, btMais);
        restaurar();
        return;
      }
      const listaWrap = h('div.lista', { 'data-lista-subir': 'noar-itens' });
      reconciliarLista(listaWrap, visiveis, (e) => String(e.id || ''), (e) => N3.itemNoArCompacto(this, e));
      limpar(this.corpo, filtroBar, barraNoAr, listaWrap, btMais);
      restaurar();
      return;
    }

    // Como sobe (W-61.4): política GET/PUT /api/v1/subir/politica; invariantes só leitura.
    // O corpo de Como sobe é o mesmo nó de um desenho pro outro (só a barra de startups troca): o aviso do
    // servidor, o fim do PUT ou as startups que chegam redesenham sem tirar da tela o controle com foco.
    const como = this.comoCorpo || (this.comoCorpo = h('div.lista'));
    const velha = como.parentNode === this.corpo && this.corpo.firstChild !== como ? this.corpo.firstChild : null;
    if (como.parentNode !== this.corpo) limpar(this.corpo, filtroBar, como);
    else if (velha && filtroBar) velha.replaceWith(filtroBar);
    else if (velha) velha.remove();
    else if (filtroBar && typeof como.before === 'function') como.before(filtroBar);
    else if (filtroBar) limpar(this.corpo, filtroBar, como);
    N3.renderComoSobe(this, como, { startups, startupFiltro: this.startupFiltro });
  }
}
