// Troca inline de agente e modelo no compositor (1 thread canônica → N sessões).
// Carregado sob demanda via n3a-conversa.js (0 B na Faixa 1).
// CSP C-8 / Trusted Types: só h(), createElementNS, textContent e revelarEm; zero estilo inline.

import { h, botao, limpar, icone } from '../dom.js';
import { api, chamar, Intencao, ErroApi, ehIndisponivel, mensagemAmigavel, enc, resultadoDe } from '../api.js';
import { avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { estado, emitir, atualizarSessao, podeEscrever } from '../estado.js';
import { ROTULO_CLASSE_MODO, txt } from '../util.js';
import { simboloAgente, nomeDoAgente, garantirCssSimbolos } from './simbolos-agentes.js';
import { inserirAntes } from './n3a-compositor.js';

// Ordem canônica espelhada de `ClasseModo` (crates/servico/src/nucleo_despachante.rs):
// planejamento < pergunta_sempre < aceita_edicoes < automatico <= sem_permissao.
export const ORDEM_MODOS = ['planejamento', 'pergunta_sempre', 'aceita_edicoes', 'automatico', 'sem_permissao'];
const LIMITE_BUSCA_OPCOES = 8;
const ATR_POP_ABERTA = 'data-n3a-troca-aberta';
const ROTULO_INDISPONIVEL = {
  no_desconectado: 'máquina offline',
  nao_instalado: 'não instalado',
  provedor_desligado: 'desligado neste nó',
  nao_suporta_rotinas: 'não suporta rotinas',
  modo_incompativel: 'modo incompatível',
  sem_conta_pronta: 'sem conta pronta',
};

function rotuloIndisponivel(motivo, instalado) {
  const m = txt(motivo).trim();
  if (m && Object.hasOwn(ROTULO_INDISPONIVEL, m)) return ROTULO_INDISPONIVEL[m];
  if (m) return m.replace(/_/g, ' ');
  return instalado === false ? 'não instalado' : 'indisponível';
}

const ocupada = (c) => c.info.estado === 'rodando' || c.info.estado === 'esperando_permissao';
const euPessoa = () => (estado.eu && estado.eu.pessoa) || '';
const souPessoa = () => !estado.eu || !estado.eu.tipo_ator || estado.eu.tipo_ator === 'pessoa';
const ehConvidado = (c) => !!(c.info.dono && euPessoa() && c.info.dono !== euPessoa());
const podeTrocar = (c) => !ehConvidado(c) && souPessoa() && podeEscrever() && c.info.estado !== 'fechada';

/** Carrega a folha de estilo lazy da troca inline uma vez por página. */
export function garantirCssTrocaAgente() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-n3a-troca-agente')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = h('link', {
    id: 'css-lazy-n3a-troca-agente',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/n3a-troca-agente.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

/** Rótulo legível de uma classe de modo de permissão. */
export function rotuloModo(classe) {
  const c = txt(classe).trim();
  if (!c) return '';
  return ROTULO_CLASSE_MODO[c] || c.replace(/_/g, ' ');
}

function rankModo(classe) {
  const c = txt(classe).trim().toLowerCase();
  const norm = c === 'plano' || c === 'somente_leitura' ? 'planejamento' : c;
  const i = ORDEM_MODOS.indexOf(norm);
  return i >= 0 ? i : -1;
}

/**
 * Avalia se o provedor de destino suporta `modoCanonico` sem elevar permissão (fail-closed, C12-20).
 * Retorna `{ situacao: 'igual' | 'rebaixa' | 'bloqueado', efetivo, aviso }`.
 */
export function avaliarCompatibilidadeModo(modoCanonico, provedor) {
  const can = txt(modoCanonico).trim();
  const sup = provedor && Array.isArray(provedor.modos_suportados)
    ? provedor.modos_suportados.map((x) => txt(x).trim()).filter(Boolean)
    : [];
  if (!can || !sup.length || sup.includes(can)) {
    return { situacao: 'igual', efetivo: can, aviso: '' };
  }
  const alvo = rankModo(can);
  if (alvo < 0) return { situacao: 'igual', efetivo: can, aviso: '' };
  let melhor = '';
  let melhorRank = -1;
  for (const m of sup) {
    const r = rankModo(m);
    if (r >= 0 && r < alvo && r > melhorRank) {
      melhor = m;
      melhorRank = r;
    }
  }
  if (melhor) {
    return {
      situacao: 'rebaixa',
      efetivo: melhor,
      aviso: `Permissão ajustada temporariamente para ${rotuloModo(melhor)} neste provedor; volta para ${rotuloModo(can)} ao retornar.`,
    };
  }
  return {
    situacao: 'bloqueado',
    efetivo: '',
    aviso: `Este provedor não aceita ${rotuloModo(can)} sem elevar permissão.`,
  };
}

/** Nome curto de exibição do modelo no gatilho minimalista do compositor. */
export function rotuloModeloCurto(agente, modelo, provedores = []) {
  const ag = txt(agente).trim();
  const mod = txt(modelo).trim();
  if (Array.isArray(provedores) && provedores.length) {
    const prov = provedores.find((p) => p && txt(p.agente).trim() === ag);
    if (prov && Array.isArray(prov.modelos)) {
      const m = prov.modelos.find((x) => x && txt(x.valor).trim() === mod);
      if (m && txt(m.nome).trim()) return txt(m.nome).trim();
    }
    if (!mod && prov && txt(prov.nome).trim()) return txt(prov.nome).trim();
  }
  if (mod) return mod;
  return nomeDoAgente(ag) || 'Modelo';
}

function nomeProvedor(agente, provedores = []) {
  const ag = txt(agente).trim();
  const p = Array.isArray(provedores) ? provedores.find((x) => x && txt(x.agente).trim() === ag) : null;
  return (p && txt(p.nome).trim()) || nomeDoAgente(ag) || ag || 'Agente';
}

function modoCanonicoAtual(c) {
  const st = c.n3aTroca;
  return txt(
    (st && st.dados && st.dados.modo_canonico)
    || (c.info && c.info.modo_canonico)
    || (c.info && c.info.modo && c.info.modo.classe)
    || '',
  ).trim();
}

function modoEfetivoAtual(c) {
  const st = c.n3aTroca;
  return txt(
    (st && st.dados && st.dados.modo_efetivo)
    || (c.info && c.info.modo_efetivo)
    || (c.info && c.info.modo && c.info.modo.classe)
    || '',
  ).trim();
}

function rebaixouModoAtual(c) {
  const st = c.n3aTroca;
  if (st && st.dados && typeof st.dados.rebaixou_modo === 'boolean') return st.dados.rebaixou_modo;
  if (c.info && typeof c.info.rebaixou_modo === 'boolean') return c.info.rebaixou_modo;
  const can = modoCanonicoAtual(c);
  const ef = modoEfetivoAtual(c);
  return !!(can && ef && can !== ef);
}

function chaveTroca(d) {
  const ep = Number(d && (d.epoca_troca ?? d.epoca));
  if (Number.isInteger(ep) && ep > 0) return `troca:ep:${ep}`;
  const deS = txt((d && d.de && d.de.sessao) || (d && d.sessao_anterior)).trim();
  const paraS = txt((d && d.para && d.para.sessao) || (d && d.sessao_ativa)).trim();
  const paraAg = txt((d && d.para && d.para.agente) || (d && d.agente)).trim();
  const paraMod = txt((d && d.para && d.para.modelo) || (d && d.modelo)).trim();
  return `troca:${deS}>${paraS}:${paraAg}:${paraMod}`;
}

function normalizarTrocaAplicada(c, bruto) {
  const d = bruto && typeof bruto === 'object' ? bruto : {};
  const deObj = d.de && typeof d.de === 'object' ? d.de : {};
  const paraObj = d.para && typeof d.para === 'object' ? d.para : {};
  const de = {
    sessao: txt(deObj.sessao || d.sessao_anterior || c.sessao).trim(),
    agente: txt(deObj.agente || (c.info && c.info.agente)).trim(),
    modelo: txt(deObj.modelo || (c.info && c.info.modelo)).trim(),
    esforco: txt(deObj.esforco || (c.info && c.info.esforco)).trim(),
  };
  const para = {
    sessao: txt(paraObj.sessao || d.sessao_ativa || c.sessao).trim(),
    agente: txt(paraObj.agente || d.agente || de.agente).trim(),
    modelo: txt(paraObj.modelo || d.modelo).trim(),
    esforco: txt(paraObj.esforco || d.esforco).trim(),
  };
  const handoff = d.handoff && typeof d.handoff === 'object'
    ? d.handoff
    : (Number.isFinite(Number(d.handoff_tokens)) || d.resumo_curto
      ? {
          tipo: d.retomou_sessao ? 'delta' : 'nova',
          tokens: Number(d.handoff_tokens) || 0,
          resumo_curto: txt(d.resumo_curto).trim(),
          camadas: Array.isArray(d.camadas) ? d.camadas : [],
        }
      : null);
  return {
    de,
    para,
    motivo: txt(d.motivo || 'manual').trim(),
    retomou_sessao: d.retomou_sessao === true,
    motivo_fallback: txt(d.motivo_fallback).trim(),
    modo_canonico: txt(d.modo_canonico || modoCanonicoAtual(c)).trim(),
    modo_efetivo: txt(d.modo_efetivo || modoEfetivoAtual(c)).trim(),
    rebaixou_modo: d.rebaixou_modo === true,
    epoca_troca: Number.isInteger(Number(d.epoca_troca)) ? Number(d.epoca_troca) : null,
    ultimo_evento_id: Number.isFinite(Number(d.ultimo_evento_id)) ? Number(d.ultimo_evento_id) : (Number.isFinite(Number(paraObj.ultimo_evento_id)) ? Number(paraObj.ultimo_evento_id) : null),
    handoff,
  };
}

function normalizarOpcoesProvedores(provedores) {
  const lista = Array.isArray(provedores) ? provedores : [];
  let totalOpcoes = 0;
  const grupos = lista.map((p) => {
    if (!p || typeof p !== 'object') return null;
    const agente = txt(p.agente).trim();
    if (!agente) return null;
    const disponivel = p.disponivel !== false && p.instalado !== false;
    const modsBrutos = Array.isArray(p.modelos) ? p.modelos.filter((m) => m && typeof m === 'object' && txt(m.valor).trim()) : [];
    const modelos = modsBrutos.length
      ? modsBrutos.map((m) => ({
          valor: txt(m.valor).trim(),
          nome: txt(m.nome).trim() || txt(m.valor).trim(),
          esforcos: Array.isArray(m.esforcos) ? m.esforcos.map((x) => txt(x).trim()).filter(Boolean) : [],
          esforco_padrao: txt(m.esforco_padrao).trim(),
          generico: false,
        }))
      : (disponivel ? [{ valor: '', nome: txt(p.nome).trim() || nomeDoAgente(agente), esforcos: [], esforco_padrao: '', generico: true }] : []);
    totalOpcoes += modelos.length;
    return {
      agente,
      nome: txt(p.nome).trim() || nomeDoAgente(agente),
      instalado: p.instalado !== false,
      disponivel,
      motivo_indisponivel: txt(p.motivo_indisponivel).trim(),
      retoma_sessao: p.retoma_sessao === true,
      sessao_hibernada: txt(p.sessao_hibernada).trim(),
      conta_padrao_id: txt(p.conta_padrao_id).trim(),
      conta_apelido: txt(p.conta_apelido).trim(),
      modos_suportados: Array.isArray(p.modos_suportados) ? p.modos_suportados : [],
      modelos,
    };
  }).filter(Boolean);
  return { grupos, totalOpcoes };
}

function simboloSeguro(agente, tamanho = 16) {
  try {
    return simboloAgente(agente, { tamanho });
  } catch {
    return h('span.n3a-troca-ico-fallback', { 'aria-hidden': 'true' });
  }
}

/** Cria e liga o seletor inline de agente/modelo na instância `Conversa` (idempotente). */
export function ligarTrocaAgente(c) {
  if (!c || !c.compositor || !c.selModelo || c.n3aTroca) return false;
  garantirCssTrocaAgente();
  garantirCssSimbolos();

  const ajustes = c.selModelo.parentNode || c.compositor.querySelector('.comp-ajustes');
  if (!ajustes) return false;

  // Popover único que agrupa Modo, Modelo, Esforço e Trocar agente atrás de um gatilho compacto.
  let btGrupo = ajustes.querySelector ? ajustes.querySelector('[data-acao="comp-modelo-modo"]') : null;
  if (!btGrupo) {
    btGrupo = h('button.n3a-ajuste-gatilho', {
      type: 'button',
      'data-acao': 'comp-modelo-modo',
      'aria-expanded': 'false',
    }, 'Modelo · Modo ▾');
    const painelAj = h('div.n3a-ajustes-pop', { hidden: true, 'data-ajustes-pop': '1' });
    for (const ch of [...ajustes.childNodes]) painelAj.append(ch);
    const atualizarRotGrupo = () => {
      const modTxt = (c.selModelo && c.selModelo.value) || txt(c.info && c.info.modelo) || 'Modelo';
      const modoTxt = (c.selModo && c.selModo.value) ? rotuloModo(c.selModo.value) : (c.info && c.info.modo && c.info.modo.classe ? rotuloModo(c.info.modo.classe) : 'Modo');
      btGrupo.textContent = `${modTxt} · ${modoTxt} ▾`;
    };
    btGrupo.addEventListener('click', (e) => {
      e.stopPropagation();
      const abrir = painelAj.hidden;
      painelAj.hidden = !abrir;
      btGrupo.setAttribute('aria-expanded', abrir ? 'true' : 'false');
      ajustes.setAttribute('data-ajustes-abertos', abrir ? '1' : '0');
      if (abrir) atualizarRotGrupo();
    });
    for (const sel of [c.selModo, c.selModelo, c.selEsforco]) {
      if (sel && typeof sel.addEventListener === 'function') sel.addEventListener('change', atualizarRotGrupo);
    }
    if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
      const fecharGrupoFora = (e) => {
        if (c.destruida) { document.removeEventListener('pointerdown', fecharGrupoFora); return; }
        if (!painelAj.hidden && e.target && !ajustes.contains(e.target)) {
          painelAj.hidden = true;
          btGrupo.setAttribute('aria-expanded', 'false');
          ajustes.setAttribute('data-ajustes-abertos', '0');
        }
      };
      document.addEventListener('pointerdown', fecharGrupoFora);
    }
    ajustes.append(btGrupo, painelAj);
    atualizarRotGrupo();
    c._n3aPainelAjustes = painelAj;
  }
  const alvoPainel = c._n3aPainelAjustes || ajustes;

  const btSeletor = h('button.n3a-troca-bt', {
    type: 'button',
    hidden: true,
    'aria-haspopup': 'dialog',
    'aria-expanded': 'false',
    'aria-label': 'Agente e modelo',
    'data-acao': 'trocar-agente-inline',
  });

  const notaModo = h('span.n3a-troca-modo-nota', { hidden: true, 'data-n3a-modo-nota': '1' });

  inserirAntes(alvoPainel, btSeletor, c.selModelo);
  if (c.selModo && c.selModo.parentNode === alvoPainel && typeof c.selModo.after === 'function') {
    c.selModo.after(notaModo);
  } else {
    inserirAntes(alvoPainel, notaModo, btSeletor);
  }

  const faixaPendente = h('div.n3a-troca-faixa', {
    hidden: true,
    role: 'status',
    'aria-live': 'polite',
    'data-n3a-troca-pendente': '1',
  });
  const faixa2p = h('div.n3a-troca-2plano', {
    hidden: true,
    role: 'alert',
    'data-n3a-troca-2plano': '1',
  });

  const rodape = c.rodape || c.compositor.parentNode;
  const antesDe = (c.elFila && c.elFila.parentNode === rodape) ? c.elFila : c.compositor;
  if (rodape) {
    inserirAntes(rodape, faixaPendente, antesDe);
    inserirAntes(rodape, faixa2p, antesDe);
  }

  const veu = h('div.n3a-troca-veu', { hidden: true, 'aria-hidden': 'true' });
  const pop = h('div.n3a-troca-pop', {
    hidden: true,
    role: 'dialog',
    'aria-modal': 'false',
    'aria-label': 'Escolher agente e modelo',
    'data-n3a-troca-pop': '1',
  });
  if (rodape) rodape.append(veu, pop);

  const st = {
    btSeletor,
    notaModo,
    faixaPendente,
    faixa2p,
    veu,
    pop,
    suportado: false,
    carregando: false,
    aberto: false,
    enviando: false,
    filtro: '',
    dados: null,
    pendente: null,
    conflito2p: null,
    erroPop: '',
    avisoPop: '',
    sessaoConsultada: '',
    sessoesSuperadas: new Set(),
    eventosVistos: new Set(),
    reidratouHistorico: false,
    ultimoEstado: c.info.estado || '',
    ctlAgentes: null,
    fecharFora: null,
    teclaEsc: null,
  };
  c.n3aTroca = st;

  btSeletor.addEventListener('click', () => {
    if (st.aberto) fecharPopover(c, false);
    else abrirPopover(c);
  });
  veu.addEventListener('click', () => fecharPopover(c, true));
  pop.addEventListener('keydown', (e) => {
    if (!st.aberto || (e.key !== 'ArrowDown' && e.key !== 'ArrowUp')) return;
    const ops = [...pop.querySelectorAll('.n3a-troca-op')].filter((b) => !b.disabled);
    if (!ops.length) return;
    e.preventDefault();
    const cur = typeof document !== 'undefined' ? document.activeElement : null;
    const idx = ops.indexOf(cur);
    const prox = e.key === 'ArrowDown'
      ? ops[idx < 0 || idx + 1 >= ops.length ? 0 : idx + 1]
      : ops[idx <= 0 ? ops.length - 1 : idx - 1];
    if (prox && typeof prox.focus === 'function') prox.focus();
  });

  // Envolve atualizarAjustes para manter selModelo oculto quando o seletor inline está ativo.
  if (typeof c.atualizarAjustes === 'function' && !c.__n3aTrocaAjustesEnv) {
    c.__n3aTrocaAjustesEnv = true;
    const baseAjustes = c.atualizarAjustes.bind(c);
    c.atualizarAjustes = (...a) => {
      const r = baseAjustes(...a);
      sincronizarControles(c);
      return r;
    };
  }

  // Envolve aplicar() para tratar thread.troca_* ao vivo com 0 bytes na Faixa 1.
  if (typeof c.aplicar === 'function' && !c.__n3aTrocaAplicarEnv) {
    c.__n3aTrocaAplicarEnv = true;
    const baseAplicar = c.aplicar.bind(c);
    c.aplicar = (env, aoVivo) => {
      if (env && typeof env === 'object') {
        const nome = env.nome;
        const idNum = Number(env.evento_id);
        const chaveEv = Number.isFinite(idNum) ? `${txt(env.sessao || c.sessao)}:${idNum}` : '';
        if (nome === 'thread.troca_enfileirada' || nome === 'thread.troca_cancelada' || nome === 'thread.troca_aplicada') {
          if (chaveEv && st.eventosVistos.has(chaveEv)) return;
          if (chaveEv) st.eventosVistos.add(chaveEv);
          if (Number.isFinite(idNum) && idNum > c.ultimoId) c.ultimoId = idNum;
          tratarEventoThread(c, env, aoVivo);
          return;
        }
        // Evita piscar "Conversa encerrada / Abrir continuação" para sessão antiga já trocada inline.
        if (nome === 'sessao.estado' && env.sessao && st.sessoesSuperadas.has(env.sessao)) {
          return;
        }
        if (nome === 'sessao.estado' && env.dados && env.dados.estado === 'fechada' && st.enviando) {
          return;
        }
        // Defesa adicional contra replay de eventos já presentes na timeline (ex.: reconexão após troca).
        if (nome === 'turno.fim') {
          const t = (env.dados && env.dados.turno) || env.turno;
          if (t && Array.isArray(c.itens) && c.itens.some((it) => it && it.tipo === 'divisor' && it.turno === t)) {
            return;
          }
        }
        if (chaveEv && st.eventosVistos.has(chaveEv)) return;
        if (chaveEv) st.eventosVistos.add(chaveEv);
      }
      const res = baseAplicar(env, aoVivo);
      if (env && env.nome === 'turno.fim' && aoVivo && st.pendente) {
        carregarAgentes(c, { forcar: true });
      }
      return res;
    };
  }

  if (Array.isArray(c.desligar)) {
    c.desligar.push(() => {
      if (st.ctlAgentes) st.ctlAgentes.abort();
      st.ctlAgentes = null;
      fecharPopover(c, false);
      btSeletor.remove();
      notaModo.remove();
      faixaPendente.remove();
      faixa2p.remove();
      veu.remove();
      pop.remove();
    });
  }

  atualizarTrocaAgente(c);
  carregarAgentes(c);
  return true;
}

function tratarEventoThread(c, env, aoVivo) {
  const st = c.n3aTroca;
  if (!st) return;
  const d = env.dados && typeof env.dados === 'object' ? env.dados : {};
  if (env.nome === 'thread.troca_enfileirada') {
    st.pendente = d.troca_pendente && typeof d.troca_pendente === 'object' ? d.troca_pendente : d;
    st.conflito2p = null;
    renderFaixaPendente(c);
    renderFaixa2p(c);
    sincronizarControles(c);
    return;
  }
  if (env.nome === 'thread.troca_cancelada') {
    st.pendente = null;
    renderFaixaPendente(c);
    sincronizarControles(c);
    return;
  }
  if (env.nome === 'thread.troca_aplicada') {
    aplicarTrocaNaConversa(c, d, { aoVivo, hora: env.hora, origem: 'sse' });
  }
}

/** Busca a lista de provedores/modelos disponíveis para a sessão. Degrada em 404/501. */
export async function carregarAgentes(c, { forcar = false } = {}) {
  const st = c && c.n3aTroca;
  if (!st || c.destruida || !c.sessao || typeof fetch !== 'function' || typeof document === 'undefined') return null;
  if (st.carregando && !forcar) return null;
  if (!forcar && st.sessaoConsultada === c.sessao && st.dados) return st.dados;
  if (st.ctlAgentes) st.ctlAgentes.abort();
  const ctl = typeof AbortController === 'function' ? new AbortController() : null;
  st.ctlAgentes = ctl;
  st.carregando = true;
  const sessaoAlvo = c.sessao;
  try {
    const { dados } = await chamar(`/api/v1/sessoes/${enc(sessaoAlvo)}/agentes`, ctl ? { sinal: ctl.signal } : {});
    if (typeof document === 'undefined' || c.destruida || c.sessao !== sessaoAlvo) return null;
    if (!dados || typeof dados !== 'object' || !Array.isArray(dados.provedores)) {
      st.suportado = false;
      sincronizarControles(c);
      return null;
    }
    st.dados = dados;
    st.sessaoConsultada = sessaoAlvo;
    st.suportado = dados.provedores.length > 0;
    if (dados.troca_pendente && typeof dados.troca_pendente === 'object') {
      st.pendente = dados.troca_pendente;
    } else if (dados.troca_pendente === null) {
      st.pendente = null;
    }
    if (dados.modo_canonico) c.info.modo_canonico = dados.modo_canonico;
    if (dados.modo_efetivo) c.info.modo_efetivo = dados.modo_efetivo;
    if (typeof dados.rebaixou_modo === 'boolean') c.info.rebaixou_modo = dados.rebaixou_modo;
    if (dados.agente_atual && !c.info.agente) c.info.agente = dados.agente_atual;
    if (dados.modelo_atual && !c.info.modelo) c.info.modelo = dados.modelo_atual;
    if (dados.esforco_atual && !c.info.esforco) c.info.esforco = dados.esforco_atual;

    // Se a troca enfileirada concluiu no servidor enquanto a aba estava fora do ar, sincroniza inline.
    const ativaSrv = txt(dados.sessao_ativa).trim();
    if (ativaSrv && ativaSrv !== sessaoAlvo) {
      aplicarTrocaNaConversa(c, {
        sessao_anterior: sessaoAlvo,
        sessao_ativa: ativaSrv,
        agente: dados.agente_atual,
        modelo: dados.modelo_atual,
        esforco: dados.esforco_atual,
        modo_canonico: dados.modo_canonico,
        modo_efetivo: dados.modo_efetivo,
        rebaixou_modo: dados.rebaixou_modo,
      }, { aoVivo: true, origem: 'sync' });
      return dados;
    }

    sincronizarControles(c);
    renderFaixaPendente(c);
    if (st.aberto) renderPopover(c);

    // Reidrata divisores históricos `thread.troca_aplicada` apenas se a thread já trocou antes.
    const temHistoricoTroca = !st.reidratouHistorico && (
      (Array.isArray(c.info.sessoes_thread) && c.info.sessoes_thread.length > 1)
      || dados.provedores.some((p) => p && (p.retoma_sessao === true || txt(p.sessao_hibernada).trim()))
    );
    if (temHistoricoTroca) {
      st.reidratouHistorico = true;
      reidratarDivisoresHistoricos(c).catch(() => {});
    }
    return dados;
  } catch (e) {
    if (typeof document === 'undefined' || c.destruida) return null;
    if (ehIndisponivel(e)) {
      st.suportado = false;
      st.sessaoConsultada = sessaoAlvo;
      sincronizarControles(c);
    }
    return null;
  } finally {
    if (st.ctlAgentes === ctl) st.ctlAgentes = null;
    st.carregando = false;
  }
}

async function reidratarDivisoresHistoricos(c) {
  const st = c && c.n3aTroca;
  if (!st || c.destruida || !c.sessao || typeof document === 'undefined') return 0;
  const sessaoAlvo = c.sessao;
  let desde = 0;
  const trocas = [];
  for (;;) {
    const { dados } = await api.eventos(sessaoAlvo, desde, 2500);
    if (typeof document === 'undefined' || c.destruida || c.sessao !== sessaoAlvo) return 0;
    if (dados && typeof dados.seq_atual === 'string' && dados.seq_atual.startsWith('g1:')) {
      const seq = Number(dados.seq_atual.slice(3));
      if (Number.isFinite(seq) && seq > c.ultimoId) {
        c.ultimoId = seq;
        c.ultimoCursor = dados.seq_atual;
      }
    }
    const evs = Array.isArray(dados && dados.eventos) ? dados.eventos : [];
    for (const ev of evs) {
      if (ev && ev.nome === 'thread.troca_aplicada') trocas.push(ev);
    }
    const ultimo = evs.length ? Number(evs[evs.length - 1].evento_id) : desde;
    if (!dados || !dados.mais || !evs.length || !(ultimo > desde)) break;
    desde = ultimo;
  }
  if (!trocas.length) return 0;
  let inseridos = 0;
  for (const ev of trocas) {
    const norm = normalizarTrocaAplicada(c, ev.dados);
    const ch = chaveTroca(norm);
    if (c.porChave && c.porChave.has(ch)) continue;
    const it = { tipo: 'n3a', nome: 'thread.troca_aplicada', chave: ch, d: norm, hora: ev.hora };
    const ts = ev.hora ? Date.parse(ev.hora) : NaN;
    let pos = c.itens.length;
    if (Number.isFinite(ts)) {
      const idx = c.itens.findIndex((x) => x && x.hora && Date.parse(x.hora) > ts);
      if (idx >= 0) pos = idx;
    }
    c.itens.splice(pos, 0, it);
    if (c.porChave) c.porChave.set(ch, it);
    if (pos >= c.inicioRender && c.lt) {
      const el = c.montarItem(it);
      const prox = c.itens[pos + 1];
      if (prox && prox.el && prox.el.parentNode === c.lt) inserirAntes(c.lt, el, prox.el);
      else c.lt.append(el);
    } else if (pos < c.inicioRender) {
      c.inicioRender += 1;
    }
    inseridos += 1;
  }
  return inseridos;
}

/** Atualiza o gatilho minimalista, nota de modo e faixas quando o cabeçalho/estado muda. */
export function atualizarTrocaAgente(c) {
  const st = c && c.n3aTroca;
  if (!st) return;
  const estadoAtual = c.info.estado || '';
  if (st.ultimoEstado !== estadoAtual) {
    const saiuDeTurno = (st.ultimoEstado === 'rodando' || st.ultimoEstado === 'esperando_permissao') && !ocupada(c);
    st.ultimoEstado = estadoAtual;
    if (saiuDeTurno && st.pendente) carregarAgentes(c, { forcar: true });
  }
  if (!podeTrocar(c) && st.aberto) fecharPopover(c, false);
  sincronizarControles(c);
  renderFaixaPendente(c);
  renderFaixa2p(c);
}

function sincronizarControles(c) {
  const st = c && c.n3aTroca;
  if (!st || c.destruida || typeof document === 'undefined') return;
  const ativo = st.suportado && podeTrocar(c);
  st.btSeletor.hidden = !ativo;
  if (ativo && c.selModelo) {
    c.selModelo.hidden = true;
  }
  const provs = (st.dados && st.dados.provedores) || [];
  const agente = txt(c.info.agente || (st.dados && st.dados.agente_atual)).trim();
  const modelo = txt(c.info.modelo || (st.dados && st.dados.modelo_atual)).trim();
  const rotMod = rotuloModeloCurto(agente, modelo, provs);
  const rotAg = nomeProvedor(agente, provs);

  st.btSeletor.disabled = st.enviando;
  st.btSeletor.setAttribute('aria-label', `Agente e modelo: ${rotAg}, ${rotMod}. Trocar`);
  st.btSeletor.setAttribute('title', `${rotAg} · ${rotMod}`);
  st.btSeletor.classList.toggle('com-pendente', Boolean(st.pendente));

  const rotSpan = h('span.n3a-troca-bt-rot');
  revelarEm(rotSpan, rotMod);
  const chev = icone('chevronBaixo');
  chev.classList.add('n3a-troca-bt-chev');
  limpar(st.btSeletor, simboloSeguro(agente, 16), rotSpan, chev);

  // Nota discreta quando o modo efetivo está temporariamente rebaixado em relação ao canônico.
  const rebaixou = rebaixouModoAtual(c);
  const can = modoCanonicoAtual(c);
  const ef = modoEfetivoAtual(c);
  if (ativo && rebaixou && ef) {
    st.notaModo.hidden = false;
    st.notaModo.textContent = `efetivo: ${rotuloModo(ef)}`;
    st.notaModo.setAttribute('title', `Modo canônico preservado (${rotuloModo(can)}). Neste provedor vale ${rotuloModo(ef)}; volta ao retornar.`);
  } else {
    st.notaModo.hidden = true;
    st.notaModo.textContent = '';
    st.notaModo.removeAttribute('title');
  }
}

function abrirPopover(c) {
  const st = c && c.n3aTroca;
  if (!st || !st.suportado || !podeTrocar(c) || st.aberto) return;
  st.aberto = true;
  st.filtro = '';
  st.erroPop = '';
  st.avisoPop = '';
  st.veu.hidden = false;
  st.pop.hidden = false;
  st.btSeletor.setAttribute('aria-expanded', 'true');
  if (c.raiz) c.raiz.setAttribute(ATR_POP_ABERTA, '1');
  renderPopover(c);
  carregarAgentes(c, { forcar: true });

  const busca = st.pop.querySelector('.n3a-troca-busca');
  const focoInicial = busca || st.pop.querySelector('.n3a-troca-op[aria-selected="true"]') || st.pop.querySelector('.n3a-troca-op:not([disabled])');
  if (focoInicial && typeof focoInicial.focus === 'function') focoInicial.focus();

  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    st.fecharFora = (e) => {
      if (!st.aberto) return;
      if (st.pop.contains(e.target) || e.target === st.btSeletor || st.btSeletor.contains(e.target)) return;
      fecharPopover(c, false);
    };
    st.teclaEsc = (e) => {
      if (!st.aberto) return;
      if (e.key === 'Escape') {
        e.preventDefault();
        e.stopPropagation();
        fecharPopover(c, true);
      }
    };
    document.addEventListener('pointerdown', st.fecharFora);
    document.addEventListener('keydown', st.teclaEsc, true);
  }
}

/** Fecha o popover/bottom sheet, devolvendo foco ao gatilho se `focar` for true. */
export function fecharPopover(c, focar = false) {
  const st = c && c.n3aTroca;
  if (!st) return;
  st.aberto = false;
  st.veu.hidden = true;
  st.pop.hidden = true;
  st.btSeletor.setAttribute('aria-expanded', 'false');
  if (c.raiz) c.raiz.removeAttribute(ATR_POP_ABERTA);
  if (typeof document !== 'undefined' && typeof document.removeEventListener === 'function') {
    if (st.fecharFora) document.removeEventListener('pointerdown', st.fecharFora);
    if (st.teclaEsc) document.removeEventListener('keydown', st.teclaEsc, true);
  }
  st.fecharFora = null;
  st.teclaEsc = null;
  if (focar && st.btSeletor && !st.btSeletor.hidden && typeof st.btSeletor.focus === 'function') {
    st.btSeletor.focus();
  }
}

function renderPopover(c) {
  const st = c && c.n3aTroca;
  if (!st || !st.aberto) return;
  const { grupos, totalOpcoes } = normalizarOpcoesProvedores(st.dados && st.dados.provedores);
  const emTurno = ocupada(c) || Boolean(st.dados && st.dados.em_turno);
  const can = modoCanonicoAtual(c);
  const agenteAtual = txt(c.info.agente || (st.dados && st.dados.agente_atual)).trim();
  const modeloAtual = txt(c.info.modelo || (st.dados && st.dados.modelo_atual)).trim();

  const cab = h('div.n3a-troca-cab',
    h('span.n3a-troca-tit', emTurno ? 'Trocar após o turno' : 'Agente e modelo'),
    botao('', { classe: 'fantasma icone pequeno', icone: 'fechar', rotuloAria: 'Fechar seletor' }, () => fecharPopover(c, true)));

  const listaEl = h('div.n3a-troca-lista', { role: 'listbox', 'aria-label': 'Agentes e modelos disponíveis' });
  const avisoEl = h('div.n3a-troca-aviso', { hidden: true, role: 'status', 'aria-live': 'polite' });
  const erroEl = h('div.alerta.n3a-troca-erro', { hidden: !st.erroPop, role: 'alert' }, st.erroPop);

  const atualizarAviso = (texto) => {
    const t = txt(texto).trim();
    avisoEl.hidden = !t;
    avisoEl.textContent = t;
  };
  if (st.avisoPop) atualizarAviso(st.avisoPop);
  else if (emTurno) atualizarAviso('Turno em andamento: a troca entra na fila ao finalizar.');

  const desenharLista = () => {
    const termo = st.filtro.trim().toLowerCase();
    const nos = [];
    for (const g of grupos) {
      const compat = avaliarCompatibilidadeModo(can, g);
      const modsVisiveis = g.modelos.filter((m) => {
        if (!termo) return true;
        return `${g.nome} ${g.agente} ${g.conta_apelido} ${m.nome} ${m.valor}`.toLowerCase().includes(termo);
      });
      if (termo && !modsVisiveis.length) continue;

      const rotGrupo = h('span.n3a-troca-g-nome');
      revelarEm(rotGrupo, g.nome);
      const metaGrupo = [];
      if (g.conta_apelido) {
        const sp = h('span.n3a-troca-g-meta');
        revelarEm(sp, g.conta_apelido);
        metaGrupo.push(sp);
      }
      if (g.retoma_sessao) {
        metaGrupo.push(h('span.n3a-troca-retoma', { title: 'Retoma a sessão anterior deste provedor nesta conversa' }, 'retoma'));
      }
      if (!g.disponivel) {
        const sp = h('span.n3a-troca-g-indisp');
        revelarEm(sp, rotuloIndisponivel(g.motivo_indisponivel, g.instalado));
        metaGrupo.push(sp);
      } else if (compat.situacao === 'rebaixa') {
        metaGrupo.push(h('span.n3a-troca-g-modo', { title: compat.aviso }, `usa ${rotuloModo(compat.efetivo)}`));
      } else if (compat.situacao === 'bloqueado') {
        metaGrupo.push(h('span.n3a-troca-g-bloq', { title: compat.aviso }, 'modo incompatível'));
      }

      nos.push(h('div.n3a-troca-grupo', { 'data-agente-grupo': g.agente },
        simboloSeguro(g.agente, 16),
        rotGrupo,
        ...metaGrupo));

      for (const m of modsVisiveis) {
        const ativo = g.agente === agenteAtual && (m.generico || m.valor === modeloAtual || (!m.valor && !modeloAtual));
        const bloqueado = !g.disponivel || compat.situacao === 'bloqueado';
        const nomeEl = h('span.n3a-troca-op-nome');
        revelarEm(nomeEl, m.nome);
        const bt = h('button.n3a-troca-op', {
          type: 'button',
          role: 'option',
          'aria-selected': ativo ? 'true' : 'false',
          disabled: bloqueado || st.enviando,
          'aria-disabled': bloqueado ? 'true' : 'false',
          'data-agente': g.agente,
          'data-modelo': m.valor,
          title: compat.aviso || `${g.nome} · ${m.nome}`,
        },
        nomeEl,
        ativo ? h('span.n3a-troca-atual', { 'aria-hidden': 'true' }, 'atual') : null);

        bt.addEventListener('focus', () => {
          if (compat.aviso) atualizarAviso(compat.aviso);
          else if (emTurno) atualizarAviso('Turno em andamento: a troca entra na fila ao finalizar.');
          else atualizarAviso('');
        });
        bt.addEventListener('mouseenter', () => {
          if (compat.aviso) atualizarAviso(compat.aviso);
          else if (emTurno) atualizarAviso('Turno em andamento: a troca entra na fila ao finalizar.');
          else atualizarAviso('');
        });
        bt.addEventListener('click', () => {
          if (bloqueado || st.enviando) return;
          if (ativo) {
            fecharPopover(c, true);
            return;
          }
          const mesmoAgente = g.agente === agenteAtual;
          const esforcoAtual = txt(c.info.esforco || (st.dados && st.dados.esforco_atual)).trim();
          const esforcoEnvio = mesmoAgente
            ? (esforcoAtual && (!m.esforcos.length || m.esforcos.includes(esforcoAtual))
              ? undefined
              : (m.esforco_padrao || undefined))
            : (m.esforco_padrao || undefined);
          executarTroca(c, {
            agente: g.agente,
            modelo: m.valor || undefined,
            esforco: esforcoEnvio,
            conta_id: g.conta_padrao_id || undefined,
          });
        });
        nos.push(bt);
      }
    }
    if (!nos.length) {
      nos.push(h('p.apoio.n3a-troca-vazio', 'Nenhum agente ou modelo encontrado.'));
    }
    limpar(listaEl, nos);
  };

  let buscaEl = null;
  if (totalOpcoes > LIMITE_BUSCA_OPCOES) {
    buscaEl = h('input.campo.n3a-troca-busca', {
      type: 'search',
      placeholder: 'Filtrar agente ou modelo…',
      'aria-label': 'Filtrar agente ou modelo',
      value: st.filtro,
      autocomplete: 'off',
    });
    buscaEl.addEventListener('input', () => {
      st.filtro = buscaEl.value;
      desenharLista();
    });
  }

  desenharLista();

  limpar(st.pop, h('div.n3a-troca-alca', { 'aria-hidden': 'true' }), cab, buscaEl, avisoEl, listaEl, erroEl);
}

/** Dispara `POST /api/v1/sessoes/{s}/trocar-agente` com tratamento de 200, 202, 409 e 422. */
export async function executarTroca(c, opcoes = {}) {
  const st = c && c.n3aTroca;
  if (!st || !c.sessao || st.enviando) return null;
  st.enviando = true;
  st.erroPop = '';
  sincronizarControles(c);

  const corpo = { agente: txt(opcoes.agente).trim() };
  if (opcoes.modelo) corpo.modelo = txt(opcoes.modelo).trim();
  if (opcoes.esforco) corpo.esforco = txt(opcoes.esforco).trim();
  if (opcoes.conta_id) corpo.conta_id = txt(opcoes.conta_id).trim();
  if (opcoes.quando) corpo.quando = opcoes.quando;
  if (opcoes.parar_segundo_plano === true) corpo.parar_segundo_plano = true;

  try {
    const r = await new Intencao().executar(`/api/v1/sessoes/${enc(c.sessao)}/trocar-agente`, {
      metodo: 'POST',
      corpo,
    });
    if (!r) return null;
    const res = resultadoDe(r.dados);
    if (r.status === 202 || res.situacao === 'enfileirada') {
      st.pendente = res.troca_pendente || {
        agente: corpo.agente,
        modelo: corpo.modelo || '',
        esforco: corpo.esforco || '',
        conta_id: corpo.conta_id || '',
      };
      st.conflito2p = null;
      fecharPopover(c, false);
      renderFaixaPendente(c);
      renderFaixa2p(c);
      sincronizarControles(c);
      return res;
    }
    st.conflito2p = null;
    fecharPopover(c, false);
    aplicarTrocaNaConversa(c, res, { aoVivo: true, origem: 'http' });
    return res;
  } catch (e) {
    if (e instanceof ErroApi && e.status === 401) return null;
    if (e instanceof ErroApi && e.status === 409 && e.codigo === 'troca.segundo_plano_ativo') {
      const comandos = e.detalhes && Array.isArray(e.detalhes.comandos) ? e.detalhes.comandos : [];
      st.conflito2p = { pedido: corpo, comandos };
      fecharPopover(c, false);
      renderFaixa2p(c);
      return null;
    }
    const msg = `${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`;
    if (st.aberto) {
      st.erroPop = msg;
      renderPopover(c);
    } else {
      avisar(msg, true);
    }
    return null;
  } finally {
    st.enviando = false;
    sincronizarControles(c);
    renderFaixaPendente(c);
    renderFaixa2p(c);
  }
}

/** Cancela a troca enfileirada via `DELETE /api/v1/sessoes/{s}/trocar-agente`. */
export async function cancelarTrocaPendente(c) {
  const st = c && c.n3aTroca;
  if (!st || !c.sessao || !st.pendente || st.enviando) return false;
  st.enviando = true;
  renderFaixaPendente(c);
  try {
    await new Intencao().executar(`/api/v1/sessoes/${enc(c.sessao)}/trocar-agente`, { metodo: 'DELETE' });
    st.pendente = null;
    renderFaixaPendente(c);
    sincronizarControles(c);
    return true;
  } catch (e) {
    if (e instanceof ErroApi && e.status === 409 && e.codigo === 'troca.ja_aplicada') {
      st.pendente = null;
      renderFaixaPendente(c);
      carregarAgentes(c, { forcar: true });
      return false;
    }
    if (!(e instanceof ErroApi && e.status === 401)) {
      avisar(`${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`, true);
    }
    return false;
  } finally {
    st.enviando = false;
    renderFaixaPendente(c);
    sincronizarControles(c);
  }
}

function renderFaixaPendente(c) {
  const st = c && c.n3aTroca;
  if (!st || !st.faixaPendente || c.destruida || typeof document === 'undefined') return;
  const p = st.pendente;
  if (!p || !podeTrocar(c)) {
    st.faixaPendente.hidden = true;
    limpar(st.faixaPendente);
    return;
  }
  const provs = (st.dados && st.dados.provedores) || [];
  const ag = txt(p.agente).trim();
  const rotAg = nomeProvedor(ag, provs);
  const rotMod = txt(p.modelo).trim() ? rotuloModeloCurto(ag, p.modelo, provs) : '';
  const destino = rotMod && rotMod.toLowerCase() !== rotAg.toLowerCase() ? `${rotAg} · ${rotMod}` : rotAg;

  const txtEl = h('span.n3a-troca-faixa-txt');
  revelarEm(txtEl, `Troca ao fim do turno → ${destino}`);

  const btAgora = botao('Trocar agora', {
    classe: 'pequeno',
    disabled: st.enviando,
    'data-acao': 'troca-interromper',
    title: 'Interrompe o turno atual e troca para o novo agente agora',
  }, () => executarTroca(c, { ...p, quando: 'interromper' }));

  const btCancelar = botao('Cancelar', {
    classe: 'fantasma pequeno',
    disabled: st.enviando,
    'data-acao': 'troca-cancelar',
  }, () => cancelarTrocaPendente(c));

  st.faixaPendente.hidden = false;
  limpar(st.faixaPendente, simboloSeguro(ag, 16), txtEl, h('div.n3a-troca-faixa-acoes', btAgora, btCancelar));
}

function renderFaixa2p(c) {
  const st = c && c.n3aTroca;
  if (!st || !st.faixa2p || c.destruida || typeof document === 'undefined') return;
  const conf = st.conflito2p;
  if (!conf || !podeTrocar(c)) {
    st.faixa2p.hidden = true;
    limpar(st.faixa2p);
    return;
  }
  const lista = Array.isArray(conf.comandos) && conf.comandos.length
    ? conf.comandos.slice(0, 3).map((x) => {
        if (typeof x === 'string') return txt(x).trim();
        if (!x || typeof x !== 'object') return '';
        const rot = txt(x.comando || x.nome || x.id).trim();
        if (rot) return rot;
        const mot = txt(x.motivo).trim();
        if (mot === 'comando_longo_em_fundo') return 'comando longo em segundo plano';
        return mot.replace(/_/g, ' ');
      }).filter(Boolean).join(', ')
    : '';
  const msgEl = h('span.n3a-troca-2p-txt');
  revelarEm(msgEl, lista
    ? `Há um comando rodando em segundo plano (${lista}). Aguarde terminar ou pare o comando para trocar de agente.`
    : 'Há um comando rodando em segundo plano nesta conversa. Aguarde terminar ou pare o comando para trocar de agente.');

  const btAguardar = botao('Aguardar', {
    classe: 'pequeno',
    disabled: st.enviando,
    'data-acao': 'troca-2p-aguardar',
  }, () => {
    st.conflito2p = null;
    renderFaixa2p(c);
  });
  const btParar = botao('Parar comando e trocar', {
    classe: 'perigo pequeno',
    disabled: st.enviando,
    'data-acao': 'troca-2p-parar',
  }, () => {
    const ped = conf.pedido;
    st.conflito2p = null;
    renderFaixa2p(c);
    executarTroca(c, { ...ped, parar_segundo_plano: true });
  });

  st.faixa2p.hidden = false;
  limpar(st.faixa2p, msgEl, h('div.n3a-troca-faixa-acoes', btAguardar, btParar));
}

/**
 * Aplica a troca inline na Conversa ativa sem apagar mensagens, rolagem ou rascunho.
 * Idempotente entre resposta HTTP `200` e evento SSE `thread.troca_aplicada`.
 */
export function aplicarTrocaNaConversa(c, bruto, { aoVivo = true, hora = '', origem = 'sse' } = {}) {
  const st = c && c.n3aTroca;
  if (!st || c.destruida) return false;
  const d = normalizarTrocaAplicada(c, bruto);
  const antiga = c.sessao;
  const nova = d.para.sessao || antiga;
  const mudouSessao = Boolean(nova && nova !== antiga);
  const mudouAgente = Boolean(d.para.agente && d.para.agente !== d.de.agente);

  st.pendente = null;
  st.conflito2p = null;
  c.limiteAtual = null;

  if (mudouSessao) {
    st.sessoesSuperadas.add(antiga);
    c.sessao = nova;
    if (c.n3aAnexos) c.n3aAnexos.sessao = nova;
    if (typeof bruto === 'object' && bruto && typeof bruto.estado === 'string' && bruto.estado) {
      c.info.estado = bruto.estado;
    } else if (c.info.estado === 'fechada' || c.info.estado === 'parada_no_limite') {
      c.info.estado = 'livre';
    }
    c.info.substituida_por = null;
  }
  if (d.para.agente) c.info.agente = d.para.agente;
  if (d.para.modelo) c.info.modelo = d.para.modelo;
  if (d.para.esforco) c.info.esforco = d.para.esforco;
  if (d.modo_canonico) c.info.modo_canonico = d.modo_canonico;
  if (d.modo_efetivo) c.info.modo_efetivo = d.modo_efetivo;
  c.info.rebaixou_modo = d.rebaixou_modo === true;

  if (st.dados) {
    st.dados.sessao_ativa = nova;
    if (d.para.agente) st.dados.agente_atual = d.para.agente;
    if (d.para.modelo) st.dados.modelo_atual = d.para.modelo;
    if (d.para.esforco) st.dados.esforco_atual = d.para.esforco;
    st.dados.modo_canonico = d.modo_canonico;
    st.dados.modo_efetivo = d.modo_efetivo;
    st.dados.rebaixou_modo = d.rebaixou_modo === true;
    st.dados.troca_pendente = null;
  }

  // Insere divisor inline na timeline quando trocou de provedor/sessão (idempotente por chave).
  // Se já existe (ex.: HTTP 200 chegou antes do SSE `thread.troca_aplicada`), enriquece o resumo/camadas no lugar.
  if (mudouSessao || mudouAgente) {
    const ch = chaveTroca(d);
    const existente = c.porChave ? c.porChave.get(ch) : null;
    if (!existente) {
      c.novoItem({ tipo: 'n3a', nome: 'thread.troca_aplicada', chave: ch, d, hora }, aoVivo);
    } else if (d.handoff && (txt(d.handoff.resumo_curto).trim() || (Array.isArray(d.handoff.camadas) && d.handoff.camadas.length))) {
      existente.d = { ...existente.d, ...d, handoff: d.handoff };
      if (existente.el) renderItemTroca(c, existente);
    }
  }

  atualizarSessao(nova, {
    titulo: c.info.titulo,
    estado: c.info.estado || 'livre',
    agente: c.info.agente,
    modelo: c.info.modelo,
    pasta: c.info.pasta,
    no: c.info.no,
    equipe: c.info.equipe,
    gasto: c.info.gasto,
    substituida_por: null,
  });

  if (mudouSessao) {
    emitir('sessao-trocada', { de: antiga, para: nova });
    if (estado.sessaoAberta === antiga) {
      estado.sessaoAberta = nova;
      if (typeof location !== 'undefined' && typeof history !== 'undefined' && typeof history.replaceState === 'function' && /^\/sessoes\//.test(location.pathname || '')) {
        try {
          history.replaceState(null, '', `/sessoes/${enc(nova)}`);
        } catch {
          // ambientes de teste sem origin mutável
        }
      }
      emitir('sessao-aberta', nova);
    }
    // Religa o fluxo SSE na nova sessão preservando o cursor monotônico global `g1:<seq>`
    // da thread para evitar replay/duplicação do histórico ao voltar para uma sessão hibernada.
    if (c.fluxo) {
      c.fluxo.parar();
      const curPayload = d.ultimo_evento_id && d.ultimo_evento_id > 0 ? d.ultimo_evento_id : 0;
      const curAtual = Number(c.ultimoId) > 0 ? Number(c.ultimoId) : 0;
      const curStr = typeof c.ultimoCursor === 'string' && c.ultimoCursor.startsWith('g1:')
        ? Number(c.ultimoCursor.slice(3))
        : 0;
      const melhor = Math.max(curPayload, curAtual, Number.isFinite(curStr) ? curStr : 0);
      if (melhor > 0) {
        c.ultimoId = melhor;
        c.ultimoCursor = `g1:${melhor}`;
      }
      if (typeof c.iniciarFluxo === 'function') c.iniciarFluxo();
    }
  }

  renderFaixaPendente(c);
  renderFaixa2p(c);
  c.atualizarCabecalho();
  sincronizarControles(c);

  if (aoVivo && (mudouSessao || origem === 'http')) {
    if (typeof c.recarregarRetrato === 'function') c.recarregarRetrato();
    carregarAgentes(c, { forcar: true });
  }
  return true;
}

/** Renderiza o divisor discreto de troca de agente na linha do tempo. */
export function renderItemTroca(c, it) {
  if (!it || !it.el) return;
  garantirCssTrocaAgente();
  garantirCssSimbolos();
  const d = it.d || {};
  const provs = (c && c.n3aTroca && c.n3aTroca.dados && c.n3aTroca.dados.provedores) || [];
  const para = d.para || {};
  const ag = txt(para.agente || d.agente).trim();
  const rotAg = nomeProvedor(ag, provs);
  const rotMod = txt(para.modelo || d.modelo).trim() ? rotuloModeloCurto(ag, para.modelo || d.modelo, provs) : '';
  const alvo = rotMod && rotMod.toLowerCase() !== rotAg.toLowerCase() ? `${rotAg} · ${rotMod}` : rotAg;

  const verbo = d.motivo === 'limite' ? 'Continuou em' : 'Trocou para';
  const partes = [`${verbo} ${alvo}`];
  if (d.motivo === 'limite') partes.push('limite atingido');
  if (d.retomou_sessao) partes.push('sessão retomada');
  else if (d.motivo_fallback) partes.push('nova sessão');

  const linhaTxt = h('span.n3a-troca-div-txt');
  revelarEm(linhaTxt, partes.join(' · '));

  const filhos = [
    h('div.n3a-troca-div-linha', { role: 'separator' }, simboloSeguro(ag, 16), linhaTxt),
  ];

  if (d.motivo_fallback) {
    const fb = h('div.n3a-troca-div-nota');
    revelarEm(fb, `Retomada indisponível (${d.motivo_fallback}) — iniciada nova sessão com contexto.`);
    filhos.push(fb);
  }
  if (d.rebaixou_modo && d.modo_efetivo) {
    const md = h('div.n3a-troca-div-nota');
    const can = d.modo_canonico ? ` · canônico preservado: ${rotuloModo(d.modo_canonico)}` : '';
    revelarEm(md, `Modo efetivo: ${rotuloModo(d.modo_efetivo)}${can}`);
    filhos.push(md);
  }

  const hf = d.handoff && typeof d.handoff === 'object' ? d.handoff : null;
  const resumo = hf ? txt(hf.resumo_curto).trim() : '';
  const camadas = hf && Array.isArray(hf.camadas) ? hf.camadas.filter(Boolean) : [];
  if (resumo || camadas.length) {
    const corpo = [];
    if (resumo) {
      const p = h('p.n3a-troca-det-resumo');
      revelarEm(p, resumo);
      corpo.push(p);
    }
    if (camadas.length) {
      corpo.push(h('ul.n3a-troca-det-camadas', camadas.map((cm) => {
        const li = h('li');
        const txtCam = typeof cm === 'string'
          ? cm
          : [txt(cm.nome || cm.camada), txt(cm.resumo || cm.itens || '')].filter(Boolean).join(': ');
        revelarEm(li, txtCam);
        return li;
      })));
    }
    const rotuloDet = hf.tipo === 'delta' ? 'Contexto transferido (delta)' : 'Contexto transferido';
    filhos.push(h('details.n3a-troca-det', h('summary', rotuloDet), h('div.n3a-troca-det-corpo', corpo)));
  }

  limpar(it.el, h('div.n3a-troca-divisor', { 'data-troca-agente': ag }, filhos));
}
