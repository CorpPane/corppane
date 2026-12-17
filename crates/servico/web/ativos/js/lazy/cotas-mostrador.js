// Mostrador compacto de cotas de IA na Caixa (janelas 5 h / semanal, troca automática entre contas
// e atalho para /config/agentes), consumindo GET /api/v1/agentes/limites.
// CSP C-8 / Trusted Types: só h(), limpar() e textContent; barras com <progress>, zero estilo em linha.

import { h, botao, limpar } from '../dom.js';
import { chamar } from '../api.js';
import { estado, ouvir, emitir, logado, ehSoApps, aindaValido, sinalAreaAtual, vistaVisivel } from '../estado.js';
import { txt } from '../util.js';

const ROTULO_GRUPO = {
  padrao: 'Cota única',
  codex: 'Codex',
  grok: 'Grok',
  gemini: 'Gemini',
  claude_gpt: 'Claude/GPT',
  google_ai_plan: 'Google AI Ultra',
  google_api: 'Gemini API',
  opencode: 'OpenCode',
  lyber: 'Lyber',
};

export function garantirCssCotasMostrador() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-cotas-mostrador')) return;
  const link = h('link', {
    id: 'css-lazy-cotas-mostrador',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/cotas-mostrador.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

/** Formata volta (epoch segundos, ms ou ISO) para texto curto. */
export function formatarVoltaCurta(valor, agoraMs = Date.now()) {
  if (!valor) return '';
  let alvoMs = 0;
  if (typeof valor === 'number' && Number.isFinite(valor)) {
    alvoMs = valor < 1e11 ? valor * 1000 : valor;
  } else if (typeof valor === 'string') {
    alvoMs = Date.parse(valor);
  }
  if (!Number.isFinite(alvoMs) || alvoMs <= agoraMs) return '';
  const min = Math.max(1, Math.ceil((alvoMs - agoraMs) / 60_000));
  if (min < 60) return `volta em ${min} min`;
  const h = Math.floor(min / 60);
  const r = min % 60;
  return r ? `volta em ${h} h ${r} min` : `volta em ${h} h`;
}

/**
 * Resume dados de `GET /api/v1/agentes/limites` e estado opcional de contingência (`fila`).
 * Função pura para testes unitários sem DOM.
 */
export function resumirCotasPainel(limitesDados, filaDados = null, agoraMs = Date.now()) {
  const d = limitesDados && typeof limitesDados === 'object' ? limitesDados : {};
  const contasBrutas = Array.isArray(d.contas) ? d.contas : [];
  const resumoGrupo = Array.isArray(d.resumo_por_grupo) ? d.resumo_por_grupo : [];
  const itensConta = [];

  for (const c of contasBrutas) {
    if (!c || !c.conta_id) continue;
    const grupos = Array.isArray(c.grupos) ? c.grupos : [];
    const primeiro = grupos[0] || {};
    const uso5h = Math.max(0, Math.min(100, Math.round(Number(primeiro.uso_5h_pct) || 0)));
    const usoSem = Math.max(0, Math.min(100, Math.round(Number(primeiro.uso_semanal_pct) || 0)));
    const todasLivres = grupos.length ? grupos.some((g) => g && g.livre !== false) : txt(c.estado_conta, 'ativa') === 'ativa';
    itensConta.push({
      contaId: txt(c.conta_id),
      apelido: txt(c.apelido, c.conta_id),
      provedor: txt(c.provedor),
      estadoConta: txt(c.estado_conta, 'ativa'),
      grupo: ROTULO_GRUPO[primeiro.grupo_cota] || txt(primeiro.grupo_cota),
      uso5h,
      usoSem,
      volta5h: formatarVoltaCurta(primeiro.volta_5h_em, agoraMs),
      voltaSem: formatarVoltaCurta(primeiro.volta_semanal_em || primeiro.volta_efetiva_em, agoraMs),
      livre: todasLivres,
      gruposQtd: grupos.length,
    });
  }

  const fila = filaDados && typeof filaDados === 'object' ? filaDados : null;
  const filaItens = fila && Array.isArray(fila.itens) ? fila.itens : [];
  const elegiveisTroca = filaItens.filter((x) => x && x.entra).length;
  const trocaAutomatica = Boolean(fila && fila.troca_automatica);

  return {
    contas: itensConta,
    resumoPorGrupo: resumoGrupo.map((g) => ({
      provedor: txt(g.provedor),
      grupo: ROTULO_GRUPO[g.grupo_cota] || txt(g.grupo_cota),
      livres: Number(g.contas_livres) || 0,
      total: Number(g.contas_total) || 0,
      volta: formatarVoltaCurta(g.proxima_volta_em, agoraMs),
    })),
    semCotaTotal: Boolean(d.sem_cota_total),
    proximaVolta: formatarVoltaCurta(d.proxima_volta_em, agoraMs),
    esperasAtivas: Number(d.esperas_ativas_qtd) || 0,
    trocaAutomatica,
    elegiveisTroca,
  };
}

/**
 * Monta mostrador compacto de cotas de IA na Caixa.
 */
export function ligarCotasMostrador(v) {
  if (!v || !v.raiz) return null;
  if (v.cotasMostrador) return v.cotasMostrador;
  garantirCssCotasMostrador();

  let limitesDados = null;
  let filaDados = null;
  let desligado = false;
  let carregando = false;
  let chaveCarga = '';

  const seloTroca = h('span.selo.cotas-troca', { hidden: true });
  const seloAlerta = h('span.selo.erro.cotas-alerta', { hidden: true });
  const btConfig = botao('Contas e limites', {
    classe: 'fantasma pequeno',
    'data-acao': 'abrir-config-agentes',
  }, () => emitir('navegar', { vista: 'config', subvista: 'agentes' }));
  const btAtualizar = botao('', {
    classe: 'fantasma pequeno icone',
    icone: 'recarregar',
    rotuloAria: 'Atualizar cotas de IA',
    title: 'Atualizar cotas',
    'data-acao': 'atualizar-cotas',
  }, () => carregar(true));

  const grade = h('div.cotas-mostrador-grade');
  const sec = h('section.cotas-mostrador.cartao', {
    'aria-label': 'Cotas de IA',
    'data-cotas-mostrador': '1',
    hidden: true,
  },
    h('div.cotas-mostrador-cab',
      h('div.sec-tit', h('h2', 'Cotas de IA'), seloTroca, seloAlerta),
      h('div.cotas-mostrador-acoes', btAtualizar, btConfig),
    ),
    grade,
  );

  const ancora = v.escritorioVivo && v.escritorioVivo.el && v.escritorioVivo.el.parentNode === v.raiz
    ? v.escritorioVivo.el
    : v.secAgora;
  if (ancora && ancora.parentNode === v.raiz) {
    if (typeof ancora.before === 'function') ancora.before(sec);
    else if (typeof v.raiz.insertBefore === 'function') v.raiz.insertBefore(sec, ancora);
    else if (typeof v.raiz.replaceChildren === 'function') {
      const filhos = [...v.raiz.childNodes];
      filhos.splice(filhos.indexOf(ancora), 0, sec);
      v.raiz.replaceChildren(...filhos);
    } else {
      v.raiz.append(sec);
    }
  } else {
    v.raiz.append(sec);
  }

  function podeConsultar() {
    return !desligado
      && logado()
      && !ehSoApps()
      && (!estado.eu || estado.eu.tipo_ator !== 'servico')
      && vistaVisivel(v.raiz);
  }

  function desenhar() {
    if (!podeConsultar() || !limitesDados) {
      sec.hidden = true;
      limpar(grade);
      return;
    }
    const r = resumirCotasPainel(limitesDados, filaDados);
    if (!r.contas.length && !r.resumoPorGrupo.length && !r.semCotaTotal) {
      sec.hidden = true;
      limpar(grade);
      return;
    }
    sec.hidden = false;

    if (filaDados) {
      seloTroca.hidden = false;
      seloTroca.className = r.trocaAutomatica ? 'selo ok cotas-troca' : 'selo cotas-troca';
      seloTroca.textContent = r.trocaAutomatica
        ? `Troca automática${r.elegiveisTroca ? ` (${r.elegiveisTroca})` : ' ativa'}`
        : 'Troca automática desligada';
    } else {
      seloTroca.hidden = true;
    }

    if (r.semCotaTotal) {
      seloAlerta.hidden = false;
      seloAlerta.textContent = r.proximaVolta ? `Sem cota livre · ${r.proximaVolta}` : 'Sem cota livre';
    } else if (r.esperasAtivas > 0) {
      seloAlerta.hidden = false;
      seloAlerta.className = 'selo vez cotas-alerta';
      seloAlerta.textContent = `${r.esperasAtivas} na espera`;
    } else {
      seloAlerta.hidden = true;
    }

    const cards = r.contas.slice(0, 6).map((c) => h('div.cotas-conta', {
      'data-conta': c.contaId,
      'data-livre': c.livre ? '1' : '0',
    },
      h('div.cotas-conta-topo',
        h('strong.cotas-conta-nome', c.apelido),
        c.provedor ? h('span.selo', c.provedor) : null,
        h('span', { classe: c.livre ? 'selo ok' : 'selo vez' }, c.livre ? 'Livre' : 'No limite'),
      ),
      h('div.cotas-janelas',
        h('div.cotas-janela',
          h('span.cotas-lbl', '5 h'),
          h('progress.cotas-barra', { max: '100', value: String(c.uso5h), 'aria-label': `Janela 5h: ${c.uso5h}%` }),
          h('span.mono.num', `${c.uso5h}%`),
        ),
        h('div.cotas-janela',
          h('span.cotas-lbl', 'Sem'),
          h('progress.cotas-barra', { max: '100', value: String(c.usoSem), 'aria-label': `Janela semanal: ${c.usoSem}%` }),
          h('span.mono.num', `${c.usoSem}%`),
        ),
      ),
      (c.volta5h || c.voltaSem)
        ? h('div.cotas-volta', c.volta5h || c.voltaSem)
        : null,
    ));

    limpar(grade, cards.length
      ? cards
      : h('p.cotas-vazio', 'Sem medições de janela no momento.'));
  }

  async function carregar(forcar = false) {
    if (!podeConsultar()) {
      desenhar();
      return;
    }
    const ger = estado.geracaoArea;
    const area = estado.areaAtiva || '';
    const chave = `${ger}:${area}`;
    if (!forcar && (carregando || chaveCarga === chave)) return;
    carregando = true;
    chaveCarga = chave;
    btAtualizar.setAttribute('aria-busy', 'true');
    try {
      const { dados } = await chamar('/api/v1/agentes/limites', { sinal: sinalAreaAtual() });
      if (!aindaValido(ger, area)) return;
      if (dados && typeof dados === 'object') {
        limitesDados = dados;
        desenhar();
      }
    } catch (e) {
      if (e && (e.status === 403 || e.status === 404 || e.status === 501)) {
        desligado = true;
        sec.hidden = true;
      }
    } finally {
      if (chaveCarga === chave) carregando = false;
      btAtualizar.removeAttribute('aria-busy');
    }
  }

  function atualizarFila(fila) {
    filaDados = fila && typeof fila === 'object' ? fila : null;
    desenhar();
  }

  function zerar() {
    limitesDados = null;
    filaDados = null;
    carregando = false;
    chaveCarga = '';
    desligado = false;
    sec.hidden = true;
    limpar(grade);
  }

  ouvir('n4t-evento', (ev) => {
    if (!ev) return;
    if (ev.nome === 'limite.atualizado' || ev.nome === 'cotas.esgotadas') carregar(true);
  });
  ouvir('area-trocada', () => {
    limitesDados = null;
    chaveCarga = '';
    desenhar();
    if (podeConsultar()) carregar(true);
  });

  v.cotasMostrador = {
    el: sec,
    carregar,
    atualizarFila,
    desenhar,
    zerar,
  };
  carregar(false);
  return v.cotasMostrador;
}
