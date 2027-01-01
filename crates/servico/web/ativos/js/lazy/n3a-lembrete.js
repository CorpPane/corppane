// P0/P1 · Lembretes de conversa ("Lembrar…"), gesto mobile (long-press 500 ms + botão ⋯ 40×40 px),
// grupo Com lembrete, Esperando ok nos wrappers lazy de PainelLateral/Conversas/Caixa, SSE sessao.lembrete
// e sincronização do sino sem duplicar contagem (0 B na Faixa 1).
// CSP C-8 / Trusted Types: só h(), textContent e revelarEm; zero estilo inline.

import { h, botao, limpar, icone } from '../dom.js';
import { api, chamar, novaChave, enc, ErroApi, mensagemAmigavel } from '../api.js';
import { abrirDialogo, avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import {
  estado, emitir, ouvir, pendentesDaSessao, sessaoParada, sessaoFixada, sessaoNaoLida,
  marcarSessaoLida, eventoDeOutraArea, atualizarSessao, podeEscrever, logado,
  contarPendentes, contarAtencaoCaixa, contarSubirEsperando, contarPendenciasOutrasAreas,
} from '../estado.js';
import { criarAvatar } from '../avatar.js';
import { ehFilhaAgrupada, resumoGrupoSessao, filhasDoGrupo, casaGrupo } from '../multiAgente.js';
import { PainelLateral } from './painelLateral.js';
import { VistaConversas } from './vista-conversas.js';
import { textoBusca, mesmosFilhos } from '../vistas.js';
import { VistaCaixa } from '../caixa.js';
import { Sidebar } from '../sidebar.js';
import { Conversa } from '../conversa.js';
import { AnalisadorSSE } from '../sse.js';
import { ROTULO_ESTADO, txt, tempoRelativo, resumoPasta } from '../util.js';
import { inserirAntes } from './n3a-compositor.js';
import { atualizarTopoConversa } from './n3a-topo-conversa.js';
import { atualizarBadgeEquipeEsperando, folhaFilhaAberta } from './n3a-conversa-folha.js';
import { marcarLeitura } from './n3a-leituras.js';
import { listaNoLugar, ligarLugarNaTela } from './lugar-na-tela.js';
import { podeAprovarSubidaOk, aprovarSubidaOk } from './n3a-subir-ok.js';

export const PRESSAO_LONGA_MS = 500;
export const PRESSAO_MOVIMENTO_MAX_PX = 10;
export const POR_PAGINA_CONVERSAS = 24;

let carregandoMaisSessoes = false;

export async function carregarMaisSessoes() {
  if (!logado() || !estado.sessoesCursor || carregandoMaisSessoes) return;
  const area = estado.areaAtiva;
  const ger = estado.geracaoArea;
  const cursor = estado.sessoesCursor;
  carregandoMaisSessoes = true;
  emitir('sessoes-lista');
  try {
    const { dados } = await api.sessoes(area, null, { limite: 100, cursor });
    if (estado.geracaoArea !== ger || estado.areaAtiva !== area) return;
    for (const s of Array.isArray(dados.sessoes) ? dados.sessoes : []) {
      if (s && typeof s.sessao === 'string') {
        const atual = estado.sessoes.get(s.sessao);
        estado.sessoes.set(s.sessao, atual ? { ...atual, ...s } : { ...s });
      }
    }
    estado.sessoesCursor = typeof dados.proximo_cursor === 'string' && dados.proximo_cursor ? dados.proximo_cursor : null;
  } catch (e) {
    if (e && e.name !== 'AbortError') avisar(mensagemAmigavel(e), true);
  } finally {
    if (estado.geracaoArea === ger && estado.areaAtiva === area) {
      carregandoMaisSessoes = false;
      emitir('sessoes-lista');
    }
  }
}

const MOTIVO_ROTULO = {
  subir: 'Esperando ok · Subir',
  publicar: 'Esperando ok · Publicar',
  aprovacao: 'Esperando ok · Aprovação',
  duvida: 'Esperando ok · Dúvida',
};

export function garantirCssLembrete() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-n3a-lembrete')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = h('link', {
    id: 'css-lazy-n3a-lembrete',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/n3a-lembrete.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

// ---------------------------------------------------------------------------
// Helpers canônicos de Esperando ok & Lembrete (usados por Por ti, listas e folhas)
// ---------------------------------------------------------------------------

/** Entregas `pronta` (ou filtro passado) em estado.orqEstado.entregas. */
export function entregasProntas(orq = estado.orqEstado) {
  const lista = orq && Array.isArray(orq.entregas) ? orq.entregas : [];
  return lista.filter((e) => e && e.estado === 'pronta');
}

/** True se uma entrega está vinculada a esta sessão. */
export function entregaLigaSessao(entrega, s) {
  if (!entrega || !s) return false;
  const sid = String(s.sessao || '');
  if (entrega.sessao && String(entrega.sessao) === sid) return true;
  if (entrega.conversa_id != null && String(entrega.conversa_id) !== '') {
    const cid = String(entrega.conversa_id);
    if (cid === sid) return true;
    const orqCid = s.orq && s.orq.conversa_id != null ? String(s.orq.conversa_id) : '';
    if (orqCid && cid === orqCid) return true;
  }
  return false;
}

/** Avalia `orq.esperando_ok` respeitando booleano explícito `false` (aguardando colega, não humano). */
export function orqEsperandoOk(o) {
  if (!o || typeof o !== 'object') return false;
  return typeof o.esperando_ok === 'boolean' ? o.esperando_ok : o.situacao === 'esperando';
}

/**
 * Sessão esperando ok humano: `orqEsperandoOk(s.orq)` (respeitando `esperando_ok: false`)
 * ou vinculada a entrega `pronta` em `estado.orqEstado.entregas`.
 */
export function sessaoEsperandoOk(s, orq = estado.orqEstado) {
  if (!s || typeof s !== 'object') return false;
  const o = s.orq && typeof s.orq === 'object' ? s.orq : null;
  if (o && orqEsperandoOk(o)) return true;
  return entregasProntas(orq).some((e) => entregaLigaSessao(e, s));
}

/** Timestamp efetivo para ordenação: `max(ultima_atividade, orq.lembrado_em)`. */
export function tempoAtividadeSessao(s) {
  if (!s || typeof s !== 'object') return 0;
  const ult = typeof s.ultima_atividade === 'number'
    ? (s.ultima_atividade > 0 && s.ultima_atividade < 1e11 ? s.ultima_atividade * 1000 : s.ultima_atividade)
    : (Date.parse(s.ultima_atividade) || 0);
  const rawLemb = s.orq && typeof s.orq === 'object' ? s.orq.lembrado_em : null;
  let lembMs = 0;
  if (typeof rawLemb === 'number') {
    lembMs = rawLemb > 0 && rawLemb < 1e11 ? rawLemb * 1000 : rawLemb;
  } else if (typeof rawLemb === 'string' && rawLemb.trim()) {
    const num = Number(rawLemb);
    lembMs = Number.isFinite(num) && num > 0
      ? (num < 1e11 ? num * 1000 : num)
      : (Date.parse(rawLemb) || 0);
  }
  return Math.max(Number.isFinite(ult) ? ult : 0, Number.isFinite(lembMs) ? lembMs : 0);
}

/** Ordena sessões com fixadas primeiro e `max(ultima_atividade, orq.lembrado_em)` desc. */
export function ordenarSessoesComLembrete(lista) {
  return [...lista].sort((a, b) => {
    const fa = sessaoFixada(a && a.sessao) ? 1 : 0;
    const fb = sessaoFixada(b && b.sessao) ? 1 : 0;
    if (fa !== fb) return fb - fa;
    return tempoAtividadeSessao(b) - tempoAtividadeSessao(a);
  });
}

/** Sessão não lida local OU marcada pelo servidor (`s.nao_lida` / `s.orq.nao_lida`, ex.: após F5 ou lembrete). */
export function sessaoEhNaoLida(s) {
  if (!s || typeof s !== 'object') return false;
  return sessaoNaoLida(s.sessao) || s.nao_lida === true || Boolean(s.orq && s.orq.nao_lida);
}

export function motivoEsperaSessao(s, orq = estado.orqEstado) {
  const o = s && s.orq && typeof s.orq === 'object' ? s.orq : null;
  if (o && typeof o.motivo_espera === 'string' && o.motivo_espera.trim()) return o.motivo_espera.trim();
  if (entregasProntas(orq).some((e) => entregaLigaSessao(e, s))) return 'subir';
  return '';
}

export function rotuloEsperandoOk(motivo) {
  return MOTIVO_ROTULO[motivo] || 'Esperando ok';
}

/** Lembrete agendado ativo da sessão (`s.orq.lembrete`), ou null. */
export function lembreteDaSessao(s) {
  const l = s && s.orq && s.orq.lembrete;
  if (!l || typeof l !== 'object') return null;
  if (!l.quando && !l.id) return null;
  return l;
}

// ---------------------------------------------------------------------------
// Fuso horário da empresa & 5 presets de lembrete
// ---------------------------------------------------------------------------

let fusoEmpresaCache = '';

export function obterFusoEmpresa() {
  if (fusoEmpresaCache) return fusoEmpresaCache;
  const deOrq = estado.orqEstado && typeof estado.orqEstado.fuso === 'string' ? estado.orqEstado.fuso.trim() : '';
  if (deOrq) return deOrq;
  try {
    const f = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (f) return f;
  } catch { /* fallback abaixo */ }
  return 'America/Sao_Paulo';
}

async function garantirFusoEmpresa() {
  if (fusoEmpresaCache) return fusoEmpresaCache;
  const deOrq = estado.orqEstado && typeof estado.orqEstado.fuso === 'string' ? estado.orqEstado.fuso.trim() : '';
  if (deOrq) {
    fusoEmpresaCache = deOrq;
    return deOrq;
  }
  try {
    const { dados } = await chamar('/api/v1/config/empresa');
    if (dados && typeof dados.fuso === 'string' && dados.fuso.trim()) {
      fusoEmpresaCache = dados.fuso.trim();
      return fusoEmpresaCache;
    }
  } catch { /* fallback do aparelho */ }
  return obterFusoEmpresa();
}

function partesNoFuso(ms, fuso) {
  const fmt = new Intl.DateTimeFormat('en-US', {
    timeZone: fuso,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    weekday: 'short',
    hourCycle: 'h23',
  });
  const m = Object.fromEntries(fmt.formatToParts(new Date(ms)).map((p) => [p.type, p.value]));
  const diaSemMapa = { Sun: 0, Mon: 1, Tue: 2, Wed: 3, Thu: 4, Fri: 5, Sat: 6 };
  return {
    ano: Number(m.year),
    mes: Number(m.month),
    dia: Number(m.day),
    hora: Number(m.hour === '24' ? 0 : m.hour),
    min: Number(m.minute),
    seg: Number(m.second),
    diaSem: diaSemMapa[m.weekday] ?? 0,
  };
}

/** Converte (ano, mes 1..12, dia, hora, min) no fuso IANA para timestamp UTC (ms). */
export function localNoFusoParaMs({ ano, mes, dia, hora, min }, fuso) {
  const alvo = Date.UTC(ano, mes - 1, dia, hora, min, 0);
  let chute = alvo;
  for (let i = 0; i < 3; i++) {
    const p = partesNoFuso(chute, fuso);
    const lido = Date.UTC(p.ano, p.mes - 1, p.dia, p.hora, p.min, 0);
    const diff = alvo - lido;
    if (diff === 0) break;
    chute += diff;
  }
  return chute;
}

function somarDiasCivis({ ano, mes, dia }, dias) {
  const d = new Date(Date.UTC(ano, mes - 1, dia + dias));
  return { ano: d.getUTCFullYear(), mes: d.getUTCMonth() + 1, dia: d.getUTCDate() };
}

/** Formata data/hora local `YYYY-MM-DDTHH:mm` no fuso para `<input type="datetime-local">`. */
export function paraInputDatetimeLocal(ms, fuso = obterFusoEmpresa()) {
  const p = partesNoFuso(ms, fuso);
  const pad = (n) => String(n).padStart(2, '0');
  return `${p.ano}-${pad(p.mes)}-${pad(p.dia)}T${pad(p.hora)}:${pad(p.min)}`;
}

/** Converte `YYYY-MM-DDTHH:mm` (no fuso da empresa) para ISO UTC. */
export function deInputDatetimeLocal(valor, fuso = obterFusoEmpresa()) {
  const m = /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2})$/.exec(String(valor || '').trim());
  if (!m) return null;
  const ms = localNoFusoParaMs({
    ano: Number(m[1]),
    mes: Number(m[2]),
    dia: Number(m[3]),
    hora: Number(m[4]),
    min: Number(m[5]),
  }, fuso);
  return Number.isFinite(ms) ? new Date(ms).toISOString() : null;
}

export function formatarQuandoLembrete(quando, fuso = obterFusoEmpresa(), agoraMs = Date.now()) {
  const ms = typeof quando === 'number' ? (quando < 1e11 ? quando * 1000 : quando) : Date.parse(quando);
  if (!Number.isFinite(ms)) return '';
  const p = partesNoFuso(ms, fuso);
  const hj = partesNoFuso(agoraMs, fuso);
  const am = somarDiasCivis(hj, 1);
  const pad = (n) => String(n).padStart(2, '0');
  const hh = `${pad(p.hora)}:${pad(p.min)}`;
  if (p.ano === hj.ano && p.mes === hj.mes && p.dia === hj.dia) return `Hoje ${hh}`;
  if (p.ano === am.ano && p.mes === am.mes && p.dia === am.dia) return `Amanhã ${hh}`;
  const dSem = ['dom', 'seg', 'ter', 'qua', 'qui', 'sex', 'sáb'][p.diaSem] || '';
  return `${dSem} ${pad(p.dia)}/${pad(p.mes)} ${hh}`;
}

/** Calcula os 5 presets ("+1h", "Hoje 18h", "Amanhã 9h", "Segunda 9h", "Escolher dia e hora") no fuso da empresa. */
export function calcularPresetsLembrete(agoraMs = Date.now(), fuso = obterFusoEmpresa()) {
  const p = partesNoFuso(agoraMs, fuso);
  const mais1hMs = agoraMs + 60 * 60 * 1000;

  let hoje18Ms = localNoFusoParaMs({ ano: p.ano, mes: p.mes, dia: p.dia, hora: 18, min: 0 }, fuso);
  let hoje18Rot = 'Hoje 18h';
  if (hoje18Ms <= agoraMs + 60_000) {
    const am = somarDiasCivis(p, 1);
    hoje18Ms = localNoFusoParaMs({ ...am, hora: 18, min: 0 }, fuso);
    hoje18Rot = 'Amanhã 18h';
  }

  const am = somarDiasCivis(p, 1);
  const amanha9Ms = localNoFusoParaMs({ ...am, hora: 9, min: 0 }, fuso);

  let deltaSeg = (1 - p.diaSem + 7) % 7;
  if (deltaSeg === 0) {
    const segHoje = localNoFusoParaMs({ ano: p.ano, mes: p.mes, dia: p.dia, hora: 9, min: 0 }, fuso);
    if (segHoje <= agoraMs + 60_000) deltaSeg = 7;
  }
  const segData = somarDiasCivis(p, deltaSeg);
  const segunda9Ms = localNoFusoParaMs({ ...segData, hora: 9, min: 0 }, fuso);

  return [
    { id: 'mais1h', rotulo: '+1h', quando: new Date(mais1hMs).toISOString(), legenda: formatarQuandoLembrete(mais1hMs, fuso, agoraMs) },
    { id: 'hoje18', rotulo: hoje18Rot, quando: new Date(hoje18Ms).toISOString(), legenda: formatarQuandoLembrete(hoje18Ms, fuso, agoraMs) },
    { id: 'amanha9', rotulo: 'Amanhã 9h', quando: new Date(amanha9Ms).toISOString(), legenda: formatarQuandoLembrete(amanha9Ms, fuso, agoraMs) },
    { id: 'segunda9', rotulo: 'Segunda 9h', quando: new Date(segunda9Ms).toISOString(), legenda: formatarQuandoLembrete(segunda9Ms, fuso, agoraMs) },
    { id: 'personalizado', rotulo: 'Escolher dia e hora', quando: null, legenda: 'Data e hora no fuso da empresa' },
  ];
}

// ---------------------------------------------------------------------------
// Diálogo / Sheet "Lembrar…"
// ---------------------------------------------------------------------------

let dialogoAberto = null;

function fecharDialogoLembrete() {
  if (dialogoAberto && typeof dialogoAberto.close === 'function') {
    try { dialogoAberto.close(); } catch { /* ignora */ }
  }
  dialogoAberto = null;
}

function atualizarLembreteNoEstado(sessaoId, lembreteObj) {
  const s = estado.sessoes.get(sessaoId);
  const orqAtual = s && s.orq && typeof s.orq === 'object' ? { ...s.orq } : {};
  orqAtual.lembrete = lembreteObj || null;
  if (lembreteObj) orqAtual.lembrado_em = null;
  atualizarSessao(sessaoId, { orq: orqAtual });
}

export async function abrirDialogoLembrete(sessaoId, { fuso: fusoOpc } = {}) {
  if (!sessaoId || !logado()) return null;
  garantirCssLembrete();
  fecharDialogoLembrete();

  const fuso = fusoOpc || await garantirFusoEmpresa();
  const s = estado.sessoes.get(sessaoId) || { sessao: sessaoId };
  const tituloConv = txt(s.titulo) || resumoPasta(s.pasta) || sessaoId;

  const presets = calcularPresetsLembrete(Date.now(), fuso);
  let presetSel = presets[0].id;
  let editandoId = null;

  const elAtual = h('div.n3a-lemb-atual', { hidden: true });
  const erroEl = h('div.alerta', { role: 'alert', hidden: true });
  const mostrarErro = (m) => {
    erroEl.hidden = !m;
    erroEl.textContent = m || '';
  };

  const inpCustom = h('input.campo', {
    type: 'datetime-local',
    'aria-label': 'Escolher dia e hora do lembrete',
    'data-lembrete-quando': '1',
    value: paraInputDatetimeLocal(Date.now() + 2 * 3600_000, fuso),
  });
  const wrapCustom = h('div.n3a-lemb-custom', { hidden: true },
    h('label.rotulo', 'Dia e hora', inpCustom),
    h('span.n3a-lemb-fuso', `Fuso da empresa: ${fuso}`),
  );

  const campoTexto = h('textarea.campo', {
    rows: '2',
    maxlength: '4000',
    placeholder: 'Opcional · deixe em branco para apenas te avisar na hora',
    'aria-label': 'Na hora, pedir pro agente…',
    'data-lembrete-texto': '1',
  });

  const botoesPreset = new Map();
  const selecionarPreset = (id) => {
    presetSel = id;
    for (const [k, bt] of botoesPreset) bt.setAttribute('aria-checked', k === id ? 'true' : 'false');
    wrapCustom.hidden = id !== 'personalizado';
    mostrarErro('');
  };

  const grupoPresets = h('div.n3a-lemb-presets', { role: 'radiogroup', 'aria-label': 'Quando lembrar' },
    presets.map((p) => {
      const bt = h('button.n3a-lemb-preset', {
        type: 'button',
        role: 'radio',
        'aria-checked': p.id === presetSel ? 'true' : 'false',
        'data-preset': p.id,
        on: { click: () => selecionarPreset(p.id) },
      },
        h('span.n3a-lemb-preset-tit', p.rotulo),
        h('span.n3a-lemb-preset-sub', p.legenda),
      );
      botoesPreset.set(p.id, bt);
      return bt;
    }),
  );

  const btSalvar = botao('Salvar lembrete', { classe: 'primario', 'data-acao': 'lembrete-salvar' });
  const convP = h('p.n3a-lemb-conv');
  revelarEm(convP, `Conversa: ${tituloConv}`);

  const corpo = h('div.n3a-lemb-corpo',
    convP,
    elAtual,
    grupoPresets,
    wrapCustom,
    h('label.rotulo', 'Na hora, pedir pro agente…', campoTexto),
    erroEl,
  );

  const pintarLembreteAtivo = (lemb) => {
    if (!lemb) {
      elAtual.hidden = true;
      limpar(elAtual);
      editandoId = null;
      btSalvar.textContent = 'Salvar lembrete';
      return;
    }
    elAtual.hidden = false;
    const prev = h('p.apoio');
    const txtPrev = txt(lemb.texto || lemb.texto_previa).trim();
    if (txtPrev) revelarEm(prev, `Pedir ao agente: ${txtPrev}`);
    else prev.textContent = 'Só avisar (sem mensagem automática ao agente).';

    const btEditar = botao('Editar', { classe: 'pequeno', 'data-acao': 'lembrete-editar' }, () => {
      editandoId = lemb.id;
      const ms = Date.parse(lemb.quando);
      if (Number.isFinite(ms)) inpCustom.value = paraInputDatetimeLocal(ms, fuso);
      campoTexto.value = txtPrev;
      selecionarPreset('personalizado');
      btSalvar.textContent = 'Atualizar lembrete';
    });

    const btCancelar = botao('Cancelar lembrete', { classe: 'perigo pequeno', 'data-acao': 'lembrete-cancelar' }, async () => {
      btCancelar.disabled = true;
      mostrarErro('');
      try {
        await chamar(`/api/v1/sessoes/${enc(sessaoId)}/lembretes/${enc(lemb.id)}`, { metodo: 'DELETE', chave: novaChave() });
        atualizarLembreteNoEstado(sessaoId, null);
        pintarLembreteAtivo(null);
        avisar('Lembrete cancelado.');
      } catch (e) {
        if (!(e instanceof ErroApi && e.status === 401)) mostrarErro(mensagemAmigavel(e));
      } finally {
        btCancelar.disabled = false;
      }
    });

    limpar(elAtual,
      h('div.n3a-lemb-atual-topo', icone('relogio'), h('span', `Agendado: ${formatarQuandoLembrete(lemb.quando, fuso) || txt(lemb.quando)}`)),
      prev,
      h('div.acoes', btEditar, btCancelar),
    );
  };

  btSalvar.addEventListener('click', async () => {
    mostrarErro('');
    let quandoIso = null;
    if (presetSel === 'personalizado') {
      quandoIso = deInputDatetimeLocal(inpCustom.value, fuso);
      if (!quandoIso) return mostrarErro('Escolha uma data e hora válidas.');
      if (Date.parse(quandoIso) <= Date.now()) return mostrarErro('Escolha um horário no futuro.');
    } else {
      const p = presets.find((x) => x.id === presetSel);
      quandoIso = p ? p.quando : null;
    }
    if (!quandoIso) return mostrarErro('Escolha quando deseja ser lembrado.');
    const texto = String(campoTexto.value || '').trim();
    btSalvar.disabled = true;
    try {
      let resp;
      if (editandoId) {
        resp = await chamar(`/api/v1/sessoes/${enc(sessaoId)}/lembretes/${enc(editandoId)}`, {
          metodo: 'PATCH',
          corpo: { quando: quandoIso, texto },
          chave: novaChave(),
        });
      } else {
        resp = await chamar(`/api/v1/sessoes/${enc(sessaoId)}/lembretes`, {
          metodo: 'POST',
          corpo: { quando: quandoIso, texto },
          chave: novaChave(),
        });
      }
      const d = (resp && resp.dados) || {};
      const salvo = d.lembrete || d;
      const resumo = {
        id: salvo.id || editandoId || `lemb-${Date.now()}`,
        quando: salvo.quando || quandoIso,
        sem_texto: texto.length === 0,
        texto_previa: texto ? texto.slice(0, 140) : '',
      };
      atualizarLembreteNoEstado(sessaoId, resumo);
      avisar(editandoId ? 'Lembrete atualizado.' : `Lembrete marcado para ${formatarQuandoLembrete(resumo.quando, fuso)}.`);
      fecharDialogoLembrete();
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) mostrarErro(mensagemAmigavel(e));
    } finally {
      btSalvar.disabled = false;
    }
  });

  const dlg = abrirDialogo({
    titulo: 'Lembrar…',
    classe: 'n3a-lemb-dlg',
    corpo: [corpo],
    rodape: [botao('Fechar', {}, () => dlg.close()), btSalvar],
  });
  dialogoAberto = dlg;
  dlg.addEventListener('close', () => {
    if (dialogoAberto === dlg) dialogoAberto = null;
  });

  // Mostra o lembrete já conhecido e busca o estado mais recente no servidor
  const inicial = lembreteDaSessao(s);
  if (inicial) pintarLembreteAtivo(inicial);

  chamar(`/api/v1/sessoes/${enc(sessaoId)}/lembretes`).then(({ dados }) => {
    if (dialogoAberto !== dlg) return;
    const lista = Array.isArray(dados.lembretes) ? dados.lembretes : Array.isArray(dados.itens) ? dados.itens : [];
    const ativo = lista.find((x) => x && (!x.estado || x.estado === 'ativo' || x.estado === 'agendado')) || lista[0] || null;
    if (ativo) pintarLembreteAtivo(ativo);
  }, () => { /* 404/rede: fica com o estado local */ });

  return dlg;
}

// ---------------------------------------------------------------------------
// SSE sessao.lembrete / sessao.situacao & preservação de orq / modo_herdado_de (0 B Faixa 1)
// ---------------------------------------------------------------------------

const lembretesProcessados = new Set();
const instanciasConversa = new Set();
const CAMPOS_ORQ_SITUACAO = [
  'conversa_id', 'situacao', 'resumo', 'espera', 'situacao_em', 'esperando_ok', 'motivo_espera',
];
const EVENTOS_SSE_EXTRAS = new Set([
  'sessao.lembrete', 'sessao.situacao', 'sessao.aberta', 'sessao.estado', 'sessao.info',
]);
let tratadoEmLinhaSse = false;

function sessaoAbertaEmFoco(sid) {
  if (!sid || estado.sessaoAberta !== sid) return false;
  if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return false;
  return true;
}

function limparHerdadoEmDelegados(sid, modoClasse) {
  const atualizarLista = (eq) => {
    if (!eq || !Array.isArray(eq.delegados)) return false;
    let mudou = false;
    for (const del of eq.delegados) {
      if (!del || del.sessao !== sid) continue;
      if (del.modo_herdado) { del.modo_herdado = false; mudou = true; }
      if (modoClasse && del.modo_classe !== modoClasse) { del.modo_classe = modoClasse; mudou = true; }
    }
    return mudou;
  };
  for (const s of estado.sessoes.values()) {
    if (s && s.equipe) atualizarLista(s.equipe);
  }
  for (const c of instanciasConversa) {
    if (!c || c.destruida) { instanciasConversa.delete(c); continue; }
    if (c.info && c.info.equipe && atualizarLista(c.info.equipe)) {
      if (typeof c.atualizarEquipe === 'function') c.atualizarEquipe(true);
    }
  }
  const f = typeof folhaFilhaAberta === 'function' ? folhaFilhaAberta() : null;
  if (f) {
    if (f.delegado && f.delegado.sessao === sid) {
      f.delegado.modo_herdado = false;
      if (modoClasse) f.delegado.modo_classe = modoClasse;
    }
    if (f.mae && f.mae.info && f.mae.info.equipe) atualizarLista(f.mae.info.equipe);
  }
}

function sincronizarConversasAbertas(sid, parcial, { atualizarUi = false } = {}) {
  if (!sid || !parcial || typeof parcial !== 'object') return;
  const modoClasse = parcial.modo && typeof parcial.modo === 'object' ? txt(parcial.modo.classe) : '';
  if (Object.prototype.hasOwnProperty.call(parcial, 'modo_herdado_de') && parcial.modo_herdado_de === null) {
    limparHerdadoEmDelegados(sid, modoClasse);
  }
  for (const c of instanciasConversa) {
    if (!c || c.destruida) { instanciasConversa.delete(c); continue; }
    if (c.sessao !== sid) continue;
    if (parcial.orq && typeof parcial.orq === 'object') {
      c.info.orq = { ...(c.info.orq || {}), ...parcial.orq };
    }
    if (parcial.modo && typeof parcial.modo === 'object') {
      c.info.modo = parcial.modo;
    }
    if (Object.prototype.hasOwnProperty.call(parcial, 'modo_herdado_de')) {
      c.info.modo_herdado_de = parcial.modo_herdado_de;
    }
    if (atualizarUi) {
      if (c.n3aTopo) atualizarTopoConversa(c);
      atualizarBadgeEquipeEsperando(c);
    }
  }
}

function persistirSessaoLida(sid) {
  if (!sid) return;
  if (estado.eu && estado.eu.tipo_ator && estado.eu.tipo_ator !== 'pessoa') return;
  marcarLeitura('sessao', String(sid), estado.cursorGlobal || 'g1:0', { forcar: true }).catch(() => {});
}

export function tratarEventoLembrete(d) {
  if (!d || typeof d !== 'object') return false;
  const sid = txt(d.sessao || d.sessao_id).trim();
  if (sid && eventoDeOutraArea(sid, d)) return false;
  const rawEm = d.lembrado_em;
  const em = (typeof rawEm === 'string' && !/^\d+$/.test(rawEm.trim())
    ? Date.parse(rawEm)
    : Number(rawEm)) || Date.now();
  const chave = `${sid || d.conversa_id || ''}|${em}`;
  if (lembretesProcessados.has(chave)) return false;
  lembretesProcessados.add(chave);
  if (lembretesProcessados.size > 200) {
    const primeiro = lembretesProcessados.values().next().value;
    lembretesProcessados.delete(primeiro);
  }
  if (sid) {
    const s = estado.sessoes.get(sid);
    const orq = s && s.orq && typeof s.orq === 'object' ? { ...s.orq } : {};
    const emFoco = sessaoAbertaEmFoco(sid);
    orq.lembrete = null;
    orq.lembrado_em = em;
    if (!emFoco) orq.nao_lida = true;
    const parcial = emFoco ? { orq } : { orq, nao_lida: true };
    sincronizarConversasAbertas(sid, parcial, { atualizarUi: true });
    atualizarSessao(sid, parcial);
    if (emFoco) persistirSessaoLida(sid);
    else marcarSessaoLida(sid, true);
  }
  const tit = txt(d.titulo) || (sid && estado.sessoes.get(sid) && txt(estado.sessoes.get(sid).titulo)) || 'Conversa';
  avisar(`Lembrete: ${tit}`);
  emitir('n3a-porti', { nome: 'sessao.lembrete', dados: d });
  emitir('contador');
  atualizarInstanciasListas();
  return true;
}

export function tratarEventoSituacao(d, env = null) {
  if (!d || typeof d !== 'object') return false;
  const sid = txt(d.sessao || (env && env.sessao) || d.sessao_id).trim();
  if (!sid) return false;
  if (eventoDeOutraArea(sid, d)) return false;

  const s = estado.sessoes.get(sid);
  const orqAtual = s && s.orq && typeof s.orq === 'object' ? { ...s.orq } : {};
  let temCampo = false;
  if (d.orq && typeof d.orq === 'object') {
    Object.assign(orqAtual, d.orq);
    temCampo = true;
  }
  for (const k of CAMPOS_ORQ_SITUACAO) {
    if (d[k] !== undefined) {
      orqAtual[k] = d[k];
      temCampo = true;
    }
  }
  if (!temCampo) return false;

  sincronizarConversasAbertas(sid, { orq: orqAtual }, { atualizarUi: true });
  // concluída que a lista não carregou não entra nela por aqui: viria só com o código, sem título nem estado
  if (!s && orqAtual.situacao === 'concluida' && !orqAtual.esperando_ok) return false;
  atualizarSessao(sid, { orq: orqAtual });
  emitir('n3a-situacao', { sessao: sid, orq: orqAtual });
  emitir('contador');
  atualizarInstanciasListas();
  return true;
}

function aplicarExtrasSessao(sid, d, { limparHerdadoSemCampo = false, atualizarUi = true } = {}) {
  if (!sid || !d || typeof d !== 'object') return false;
  if (eventoDeOutraArea(sid, d)) return false;
  const parcial = {};
  let mudou = false;
  let mudouOrq = false;
  if (d.orq && typeof d.orq === 'object') {
    const atual = estado.sessoes.get(sid);
    parcial.orq = atual && atual.orq && typeof atual.orq === 'object' ? { ...atual.orq, ...d.orq } : { ...d.orq };
    mudou = true;
    mudouOrq = true;
  }
  if (d.modo && typeof d.modo === 'object') {
    parcial.modo = d.modo;
    mudou = true;
  }
  if (d.modo_herdado_de !== undefined) {
    parcial.modo_herdado_de = d.modo_herdado_de;
    mudou = true;
  } else if (limparHerdadoSemCampo && d.modo && typeof d.modo === 'object') {
    parcial.modo_herdado_de = null;
    mudou = true;
  }
  if (!mudou) return false;
  sincronizarConversasAbertas(sid, parcial, { atualizarUi });
  atualizarSessao(sid, parcial);
  if (mudouOrq) {
    emitir('n3a-situacao', { sessao: sid, orq: parcial.orq });
    emitir('contador');
    atualizarInstanciasListas();
  }
  return true;
}

// ---------------------------------------------------------------------------
// Contagem unificada do sino (sem duplicar avisos entre orqAvisos e n3aPorTi)
// ---------------------------------------------------------------------------

export function contarAvisosSinoUnificado() {
  const chaves = new Set();
  let n = 0;
  const incluir = (a) => {
    if (!a || typeof a !== 'object' || a.lido || a.lido_em) return;
    const chave = a.id !== undefined && a.id !== null && String(a.id) !== ''
      ? `id:${a.id}`
      : `k:${txt(a.sessao)}|${txt(a.criado_em)}|${txt(a.titulo || a.mensagem)}`;
    if (chaves.has(chave)) return;
    chaves.add(chave);
    n++;
  };
  if (Array.isArray(estado.orqAvisos)) for (const a of estado.orqAvisos) incluir(a);
  if (Array.isArray(estado.n3aPorTiAvisos)) {
    for (const a of estado.n3aPorTiAvisos) incluir(a);
  } else if (estado.n3aPorTi && Number.isFinite(estado.n3aPorTi.avisos) && estado.n3aPorTi.avisos > 0) {
    n += estado.n3aPorTi.avisos;
  }
  return n;
}

// ---------------------------------------------------------------------------
// Dupla via mobile: botão ⋯ (40×40 px) + long-press 500 ms (move > 10 px cancela)
// ---------------------------------------------------------------------------

function abrirMenuDaSessaoEl(elSessao, pt) {
  if (!elSessao || typeof elSessao.dispatchEvent !== 'function') return false;
  const r = typeof elSessao.getBoundingClientRect === 'function' ? elSessao.getBoundingClientRect() : null;
  const clientX = pt && Number.isFinite(pt.clientX) ? pt.clientX : (r ? Math.round(r.left + Math.min(r.width - 8, 24)) : 16);
  const clientY = pt && Number.isFinite(pt.clientY) ? pt.clientY : (r ? Math.round(r.bottom) : 16);
  const Ev = typeof MouseEvent === 'function' ? MouseEvent : Event;
  const ev = typeof MouseEvent === 'function'
    ? new Ev('contextmenu', { bubbles: true, cancelable: true, clientX, clientY })
    : Object.assign(new Ev('contextmenu', { bubbles: true, cancelable: true }), { clientX, clientY });
  return elSessao.dispatchEvent(ev);
}

function criarBotaoOpcoesSessao(sessaoId, alvoEl, titulo) {
  return botao('', {
    classe: 'fantasma icone n3a-conv-mais',
    icone: 'mais',
    rotuloAria: `Ações da conversa ${titulo || sessaoId}`,
    title: 'Ações da conversa (Lembrar, fixar…)',
    'data-acao': 'conv-opcoes',
    'data-opcoes-sessao': sessaoId,
  }, (e) => {
    e.stopPropagation();
    const r = e.currentTarget.getBoundingClientRect();
    abrirMenuDaSessaoEl(alvoEl, { clientX: Math.round(r.left), clientY: Math.round(r.bottom) });
  });
}

let gestoLigado = false;

export function ligarGestoMobile(raiz = typeof document !== 'undefined' ? document.getElementById('casca') : null) {
  if (gestoLigado || !raiz || typeof raiz.addEventListener !== 'function') return false;
  gestoLigado = true;
  let timer = null;
  let inicio = null;
  let suprimirCliqueAte = 0;

  const cancelar = () => {
    if (timer) clearTimeout(timer);
    timer = null;
    inicio = null;
  };

  raiz.addEventListener('pointerdown', (e) => {
    if (!logado() || e.pointerType === 'mouse') return;
    const alvo = e.target && e.target.nodeType === 3 ? e.target.parentElement : e.target;
    if (!alvo || typeof alvo.closest !== 'function') return;
    if (alvo.closest('input, textarea, select, [contenteditable="true"], .menu-ctx, .menu, [data-acao="conv-opcoes"]')) return;
    const elSessao = alvo.closest('[data-sessao]');
    if (!elSessao) return;
    cancelar();
    inicio = { x: e.clientX, y: e.clientY, el: elSessao, pointerId: e.pointerId };
    timer = setTimeout(() => {
      const atual = inicio;
      timer = null;
      inicio = null;
      if (!atual || !atual.el.isConnected) return;
      suprimirCliqueAte = Date.now() + 700;
      abrirMenuDaSessaoEl(atual.el, { clientX: atual.x, clientY: atual.y });
    }, PRESSAO_LONGA_MS);
  }, { passive: true });

  raiz.addEventListener('pointermove', (e) => {
    if (!inicio || !timer) return;
    if (e.pointerId !== undefined && inicio.pointerId !== undefined && e.pointerId !== inicio.pointerId) return;
    if (Math.hypot(e.clientX - inicio.x, e.clientY - inicio.y) > PRESSAO_MOVIMENTO_MAX_PX) cancelar();
  }, { passive: true });

  raiz.addEventListener('pointerup', cancelar, { passive: true });
  raiz.addEventListener('pointercancel', cancelar, { passive: true });
  if (typeof document !== 'undefined') {
    document.addEventListener('scroll', cancelar, { passive: true, capture: true });
  }
  raiz.addEventListener('click', (e) => {
    if (Date.now() < suprimirCliqueAte) {
      e.preventDefault();
      e.stopImmediatePropagation();
      suprimirCliqueAte = 0;
    }
  }, true);
  return true;
}

// ---------------------------------------------------------------------------
// Wrappers lazy pós-boot (0 B na Faixa 1)
// ---------------------------------------------------------------------------

let cascaLigada = false;
const instanciasPainelLat = new Set();
const instanciasConversas = new Set();
const instanciasCaixa = new Set();
const instanciasSidebar = new Set();

const LISTAS_MS = 100;
let listasAg = null;
let listasDeNovo = false;

/**
 * Redesenha as listas que estão na tela. Cada desenho passa por todos os cartões: numa rajada de eventos ("Limpar
 * chats antigos" conclui centenas, e cada um manda o seu) sai um desenho na hora e um a cada LISTAS_MS.
 */
function atualizarInstanciasListas() {
  if (listasAg) {
    listasDeNovo = true;
    return;
  }
  desenharInstanciasListas();
  listasAg = setTimeout(() => {
    listasAg = null;
    if (!listasDeNovo) return;
    listasDeNovo = false;
    atualizarInstanciasListas();
  }, LISTAS_MS);
}

function desenharInstanciasListas() {
  if (typeof document === 'undefined') return;
  for (const p of instanciasPainelLat) {
    if (p && p.modo === 'conversas') p.render();
  }
  for (const v of instanciasConversas) {
    if (v && v.raiz && v.raiz.isConnected) v.render();
  }
  for (const c of instanciasCaixa) {
    if (c && c.raiz && c.raiz.isConnected) c.renderLista();
  }
  for (const sb of instanciasSidebar) {
    if (sb) sb.atualizarBadges();
  }
}

function envolverPainelLateral() {
  if (PainelLateral.prototype.__n3aLembreteEnvolvido) return;
  PainelLateral.prototype.__n3aLembreteEnvolvido = true;
  PainelLateral.prototype.renderListaConversas = function renderListaConversasEnriquecida(alvo) {
    instanciasPainelLat.add(this);
    const todas = ordenarSessoesComLembrete([...estado.sessoes.values()])
      .filter((s) => !(s.substituida_por && estado.sessoes.has(s.substituida_por)) && !ehFilhaAgrupada(s, estado.sessoes))
      .filter((s) => !this.buscaConv || casaGrupo(s, estado.sessoes, { busca: this.buscaConv, textoBuscaFn: textoBusca }));
    if (!todas.length) {
      limpar(alvo, h('p.apoio.lat-vazio', 'Nenhuma conversa nesta área.'));
      return;
    }
    const fuso = obterFusoEmpresa();
    const pendFn = (id) => pendentesDaSessao(id).length;
    const grupos = new Map(todas.map((s) => [s.sessao, resumoGrupoSessao(s, estado.sessoes, pendFn)]));
    const espOkGrupo = (s) => sessaoEsperandoOk(s) || filhasDoGrupo(s, estado.sessoes).some(sessaoEsperandoOk);
    const esperando = todas.filter((s) => grupos.get(s.sessao).esperandoPermissao || sessaoParada(s) || espOkGrupo(s));
    const comLembrete = todas.filter((s) => lembreteDaSessao(s) && !esperando.includes(s));
    const fixadas = todas.filter((s) => sessaoFixada(s.sessao) && !esperando.includes(s) && !comLembrete.includes(s));
    const rodando = todas.filter((s) => grupos.get(s.sessao).rodando && !esperando.includes(s) && !comLembrete.includes(s) && !fixadas.includes(s));
    const recentes = todas.filter((s) => !esperando.includes(s) && !comLembrete.includes(s) && !fixadas.includes(s) && !rodando.includes(s)).slice(0, 30);

    const bloco = (titulo, lista, { destaque = false, grupoId = '', iconeGrupo = null } = {}) => {
      if (!lista.length) return null;
      return h('section.lat-grupo', { 'data-grupo': grupoId || undefined },
        h('h3.lat-grupo-tit',
          destaque ? h('span.aba-ponto.vez', { 'aria-hidden': 'true' }) : null,
          iconeGrupo ? h('span.n3a-lemb-grupo-ico', { 'aria-hidden': 'true' }, icone(iconeGrupo)) : null,
          `${titulo} (${lista.length})`),
        h('ul.lat-lista', lista.map((s) => {
          const g = grupos.get(s.sessao);
          const stEf = g.ativo ? g.estado : s.estado;
          const ativa = s.sessao === estado.sessaoAberta;
          const naoLida = sessaoEhNaoLida(s);
          const fix = sessaoFixada(s.sessao);
          const espOk = espOkGrupo(s);
          const lemb = lembreteDaSessao(s);
          const titTexto = txt(s.titulo) || resumoPasta(s.pasta) || s.sessao;
          const sp = h('span.lat-item-tit');
          revelarEm(sp, titTexto);
          const agSuf = g.totalAgentes > 1 ? ` · ${g.totalAgentes} agentes` : '';
          const bt = h('button.lat-item', {
            type: 'button',
            classe: `${ativa ? 'ativa' : ''}${destaque ? ' vez' : ''}${naoLida ? ' nao-lida' : ''}${fix ? ' fixada' : ''}`.trim(),
            'data-sessao': s.sessao,
            'data-esperando-ok': espOk ? '1' : undefined,
            on: { click: (e) => this.aoAbrirSessao(s.sessao, e.currentTarget) },
          },
            criarAvatar(txt(s.agente) || s.sessao, stEf, 'pp', undefined, { animar: g.rodando }),
            h('span.lat-item-txt',
              sp,
              h('span.n3a-lat-meta',
                espOk ? h('span.selo.vez.n3a-selo-ok', 'Esperando ok') : null,
                lemb ? h('span.selo.n3a-selo-lemb', icone('relogio'), formatarQuandoLembrete(lemb.quando, fuso) || 'Lembrar') : null,
                h('span.apoio', `${ROTULO_ESTADO[stEf] || txt(stEf)}${agSuf} · ${tempoRelativo(s.ultima_atividade)}`),
              ),
            ),
            naoLida ? h('span.conv-nao-lida', { title: 'Não lida', 'aria-label': 'Não lida' }) : null,
          );
          return h('li.n3a-lat-li', bt, criarBotaoOpcoesSessao(s.sessao, bt, titTexto));
        })),
      );
    };

    limpar(alvo,
      bloco('Esperando por ti', esperando, { destaque: true, grupoId: 'esperando' }),
      bloco('Com lembrete', comLembrete, { grupoId: 'lembrete', iconeGrupo: 'relogio' }),
      bloco('Fixadas', fixadas, { grupoId: 'fixadas' }),
      bloco('Rodando agora', rodando, { grupoId: 'rodando' }),
      bloco('Recentes', recentes, { grupoId: 'recentes' }),
    );
  };
}

function envolverVistaConversas() {
  if (VistaConversas.prototype.__n3aLembreteEnvolvido) return;
  VistaConversas.prototype.__n3aLembreteEnvolvido = true;
  const renderOrig = VistaConversas.prototype.render;
  const cartaoOrig = VistaConversas.prototype.cartao;

  async function alternarVisibilidadeSessao(vista, s, ocultar) {
    const sid = s && s.sessao;
    if (!sid) return;
    try {
      await chamar(`/api/v1/sessoes/${enc(sid)}/visibilidade`, {
        metodo: 'PUT',
        corpo: { oculta: Boolean(ocultar) },
      });
      if (ocultar) {
        estado.sessoes.delete(sid);
        estado.sessoesOcultasTotal = (Number(estado.sessoesOcultasTotal) || 0) + 1;
        if (vista._ocultasApps) {
          const clone = { ...s, orq: { ...(s.orq || {}), oculta: true } };
          vista._ocultasApps.set(sid, clone);
        }
        avisar('Chat ocultado da barra lateral.');
      } else {
        const clone = { ...s, orq: { ...(s.orq || {}), oculta: false } };
        estado.sessoes.set(sid, clone);
        if (vista._ocultasApps) vista._ocultasApps.delete(sid);
        estado.sessoesOcultasTotal = Math.max(0, (Number(estado.sessoesOcultasTotal) || 1) - 1);
        avisar('Chat visível novamente na barra lateral.');
      }
      emitir('sessoes-lista');
      vista.render();
    } catch (e) {
      avisar(mensagemAmigavel(e), true);
    }
  }

  async function carregarOcultasApps(vista) {
    if (vista._carregandoOcultas) return;
    vista._carregandoOcultas = true;
    vista.render();
    try {
      const qs = new URLSearchParams({ incluir_ocultas: '1', limite: '100' });
      if (estado.areaAtiva) qs.set('area', estado.areaAtiva);
      const { dados } = await chamar(`/api/v1/sessoes?${qs.toString()}`);
      const mapa = new Map();
      for (const s of Array.isArray(dados && dados.sessoes) ? dados.sessoes : []) {
        if (s && s.sessao && s.orq && s.orq.oculta) mapa.set(s.sessao, s);
      }
      vista._ocultasApps = mapa;
      estado.sessoesOcultasTotal = Number(dados && dados.ocultas_total) || mapa.size;
    } catch (e) {
      avisar(mensagemAmigavel(e), true);
    } finally {
      vista._carregandoOcultas = false;
      vista.render();
    }
  }

  VistaConversas.prototype.cartao = function cartaoEnriquecido(s) {
    const c = cartaoOrig.call(this, s);
    const espOk = sessaoEsperandoOk(s);
    const lemb = lembreteDaSessao(s);
    const fuso = obterFusoEmpresa();
    const origemApp = s && s.orq && typeof s.orq.origem_app === 'string' ? s.orq.origem_app : '';
    const ehOculta = Boolean(s && s.orq && s.orq.oculta);
    if (!c.n3aSeloOk) {
      c.n3aSeloOk = h('span.selo.vez.n3a-selo-ok', { hidden: true }, 'Esperando ok');
      c.n3aSeloLemb = h('span.selo.n3a-selo-lemb', { hidden: true });
      c.n3aSeloApp = h('span.selo.n3a-selo-app', { hidden: true });
      c.n3aSeloOculta = h('span.selo.n3a-selo-oculto', { hidden: true }, 'Oculto');
      const meta = c.bt.querySelector('.cs-meta');
      if (meta) meta.append(c.n3aSeloOk, c.n3aSeloLemb, c.n3aSeloApp, c.n3aSeloOculta);
      // Garante botão ⋯ fora de button.cartao-sessao (HTML válido + WCAG 2.5.1)
      if (!c.n3aLinha) {
        c.n3aBtMais = criarBotaoOpcoesSessao(s.sessao, c.bt, c.tit.textContent);
        c.n3aBtAprovarSubida = botao('Aprovar subida', {
          classe: 'primario pequeno n3a-conv-aprovar',
          'data-acao': 'conv-aprovar-subida',
          hidden: true,
        }, (e) => {
          e.stopPropagation();
          const cur = c._n3aSessaoAtual || s;
          aprovarSubidaOk({
            sessaoObj: cur,
            sessao: cur && cur.sessao,
            titulo: txt(cur && cur.titulo),
            espera: txt(cur && cur.orq && cur.orq.espera),
          });
        });
        c.n3aBtVis = botao('', { classe: 'pequeno fantasma', 'data-acao': 'alternar-visibilidade', hidden: true }, () => {
          const cur = c._n3aSessaoAtual || s;
          alternarVisibilidadeSessao(this, cur, !(cur && cur.orq && cur.orq.oculta));
        });
        c.n3aLinha = h('div.n3a-card-linha');
        c.li.classList.add('n3a-com-mais');
        inserirAntes(c.li, c.n3aLinha, c.bt);
        c.n3aLinha.append(c.bt, c.n3aBtAprovarSubida, c.n3aBtVis, c.n3aBtMais);
      }
    }
    c._n3aSessaoAtual = s;
    c.n3aSeloApp.hidden = !origemApp;
    if (origemApp) c.n3aSeloApp.textContent = `App · ${origemApp}`;
    c.n3aSeloOculta.hidden = !ehOculta;
    if (c.n3aBtAprovarSubida) {
      const mostrarAprovar = Boolean(espOk && motivoEsperaSessao(s) === 'subir' && podeAprovarSubidaOk());
      c.n3aBtAprovarSubida.hidden = !mostrarAprovar;
      c.li.classList.toggle('n3a-com-aprovar', mostrarAprovar);
    }
    if (c.n3aBtVis) {
      const mostrarBt = Boolean(origemApp || ehOculta);
      c.n3aBtVis.hidden = !mostrarBt;
      if (mostrarBt) c.n3aBtVis.textContent = ehOculta ? 'Mostrar na barra' : 'Ocultar';
    }
    c.n3aSeloOk.hidden = !espOk;
    if (espOk) {
      c.n3aSeloOk.textContent = 'Esperando ok';
      c.bt.classList.add('vez');
      if (c.env && c.env.classList.contains('cs-com-equipe')) c.env.classList.add('vez');
      c.bt.setAttribute('data-esperando-ok', '1');
    } else {
      c.bt.removeAttribute('data-esperando-ok');
      const temPend = pendentesDaSessao(s.sessao).length > 0;
      if (!temPend) {
        c.bt.classList.remove('vez');
        if (c.env && c.env.classList.contains('cs-com-equipe')) c.env.classList.remove('vez');
      }
    }
    c.n3aSeloLemb.hidden = !lemb;
    if (lemb) {
      limpar(c.n3aSeloLemb, icone('relogio'), formatarQuandoLembrete(lemb.quando, fuso) || 'Lembrete');
    }
    c.bt.classList.toggle('nao-lida', sessaoEhNaoLida(s));
    return c;
  };

  VistaConversas.prototype.irPagina = function irPagina(p) {
    this.pagina = Math.max(1, Number(p) || 1);
    this.render();
    if (this.raiz && typeof this.raiz.scrollIntoView === 'function') {
      try { this.raiz.scrollIntoView({ block: 'start' }); } catch {}
    }
  };

  VistaConversas.prototype.render = function renderEnriquecido() {
    instanciasConversas.add(this);
    listaNoLugar(this.lista); // #105383: cartão que fica não sai da página (o foco nele fica)
    const chaveFiltro = `${estado.areaAtiva || ''}\0${this.filtro || ''}\0${this.no || ''}\0${this.agente || ''}\0${this.busca || ''}`;
    if (this._chaveFiltro !== chaveFiltro) {
      this._chaveFiltro = chaveFiltro;
      this.pagina = 1;
    }
    this._ordenarSessoes = ordenarSessoesComLembrete;
    this._predicadosConversas = {
      ativas: (s) => ['rodando', 'livre', 'esperando_permissao', 'dormindo'].includes(s.estado) || sessaoEsperandoOk(s),
      paradas: (s) => sessaoParada(s),
      concluidas: (s) => s.estado === 'fechada' && !sessaoEsperandoOk(s),
      todas: () => true,
    };
    let infoPag = null;
    this._fatiar = (vis) => {
      const porPag = Math.max(1, Number(this.porPagina) || POR_PAGINA_CONVERSAS);
      const total = vis.length;
      const totalPaginas = Math.max(1, Math.ceil(total / porPag));
      if (!Number.isFinite(this.pagina) || this.pagina < 1) this.pagina = 1;
      if (this.pagina > totalPaginas) this.pagina = totalPaginas;
      const ini = (this.pagina - 1) * porPag;
      const fim = Math.min(ini + porPag, total);
      infoPag = { total, totalPaginas, ini, fim };
      return vis.slice(ini, fim);
    };
    renderOrig.call(this);

    if (!this._btOcultasApps) {
      this._btOcultasApps = botao('Ocultos de apps', {
        classe: 'pequeno fantasma',
        'data-acao': 'toggle-ocultas-apps',
        'aria-pressed': 'false',
      }, () => {
        this._mostrarOcultasApps = !this._mostrarOcultasApps;
        if (this._mostrarOcultasApps) carregarOcultasApps(this);
        else this.render();
      });
      const filtrosEl = this.raiz && this.raiz.querySelector('.filtros');
      if (filtrosEl) filtrosEl.append(this._btOcultasApps);
    }
    const nOcultas = Math.max(
      Number(estado.sessoesOcultasTotal) || 0,
      this._ocultasApps ? this._ocultasApps.size : 0,
    );
    this._btOcultasApps.textContent = nOcultas > 0 ? `Ocultos de apps (${nOcultas})` : 'Ocultos de apps';
    this._btOcultasApps.setAttribute('aria-pressed', this._mostrarOcultasApps ? 'true' : 'false');
    this._btOcultasApps.classList.toggle('primario', Boolean(this._mostrarOcultasApps));

    if (!this._secaoOcultasEl) {
      this._secaoOcultasEl = h('section.conv-ocultas-apps', { 'data-secao': 'ocultos-apps', hidden: true });
    }
    if (this._mostrarOcultasApps) {
      this._secaoOcultasEl.hidden = false;
      const itensOc = this._ocultasApps ? [...this._ocultasApps.values()] : [];
      const filtradosOc = itensOc.filter((s) => {
        if (!this.busca) return true;
        const app = (s.orq && s.orq.origem_app) || '';
        return `${s.titulo || ''} ${app} ${s.sessao || ''}`.toLowerCase().includes(this.busca);
      });
      limpar(this._secaoOcultasEl,
        h('h2.n3a-sub', `Chats ocultos de apps (${filtradosOc.length})`),
        this._carregandoOcultas
          ? h('p.apoio', 'Carregando chats ocultos…')
          : filtradosOc.length
            ? h('ul.lista.grade', filtradosOc.map((s) => this.cartao(s).li))
            : h('p.apoio', 'Nenhum chat oculto de app nesta área.'),
      );
      if (this.corpo && this._secaoOcultasEl.parentNode !== this.corpo) {
        this.corpo.append(this._secaoOcultasEl);
      }
    } else if (this._secaoOcultasEl.parentNode) {
      this._secaoOcultasEl.hidden = true;
      this._secaoOcultasEl.replaceChildren();
      this._secaoOcultasEl.remove();
    }

    if (!this._pagEl) {
      this._pagEl = h('nav.conv-paginacao', { 'aria-label': 'Paginação das conversas', 'data-paginacao': 'conversas', hidden: true });
    }
    const temMaisSrv = Boolean(estado.sessoesCursor);
    const mostrarPag = Boolean(infoPag && (infoPag.totalPaginas > 1 || temMaisSrv));
    this._pagEl.hidden = !mostrarPag;
    if (mostrarPag) {
      const btAnt = botao('Anterior', {
        classe: 'pequeno fantasma',
        'data-acao': 'conv-pag-anterior',
        disabled: this.pagina <= 1 ? true : undefined,
      }, () => this.irPagina(this.pagina - 1));
      const btProx = botao('Próxima', {
        classe: 'pequeno fantasma',
        'data-acao': 'conv-pag-proxima',
        disabled: this.pagina >= infoPag.totalPaginas ? true : undefined,
      }, () => this.irPagina(this.pagina + 1));
      const aoMais = typeof this.aoCarregarMais === 'function' ? this.aoCarregarMais : carregarMaisSessoes;
      const btMais = temMaisSrv && this.pagina >= infoPag.totalPaginas
        ? botao(carregandoMaisSessoes ? 'Carregando…' : 'Carregar mais antigas', {
          classe: 'pequeno',
          'data-acao': 'conv-carregar-mais',
          disabled: carregandoMaisSessoes ? true : undefined,
        }, () => aoMais())
        : null;
      limpar(this._pagEl,
        h('span.apoio', `Mostrando ${infoPag.ini + 1}–${infoPag.fim} de ${infoPag.total}${temMaisSrv ? '+' : ''} · Página ${this.pagina} de ${infoPag.totalPaginas}`),
        h('div.acoes', btAnt, btProx, btMais),
      );
      if (this.lista.parentNode === this.corpo && this._pagEl.parentNode !== this.corpo) {
        this.corpo.append(this._pagEl);
      }
    } else if (this._pagEl.parentNode) {
      this._pagEl.replaceChildren();
      this._pagEl.remove();
    }
  };
}

function envolverVistaCaixa() {
  if (VistaCaixa.prototype.__n3aLembreteEnvolvido) return;
  VistaCaixa.prototype.__n3aLembreteEnvolvido = true;
  const renderListaOrig = VistaCaixa.prototype.renderLista;
  const cartaoOrig = VistaCaixa.prototype.cartaoPedido;

  VistaCaixa.prototype.cartaoPedido = function cartaoPedidoEnriquecido(s) {
    const c = cartaoOrig.call(this, s);
    const espOk = sessaoEsperandoOk(s);
    const lemb = lembreteDaSessao(s);
    const fuso = obterFusoEmpresa();
    if (!c.n3aSeloOk) {
      c.n3aSeloOk = h('span.selo.vez.n3a-selo-ok', { hidden: true }, 'Esperando ok');
      const dir = c.bt.querySelector('.pedido-dir');
      if (dir) inserirAntes(dir, c.n3aSeloOk, dir.firstChild);
      c.n3aSeloLemb = h('span.selo.n3a-selo-lemb', { hidden: true });
      const meta = c.bt.querySelector('.pedido-meta');
      if (meta) meta.append(c.n3aSeloLemb);
      if (!c.n3aLinha && typeof c.li.insertBefore === 'function') {
        c.n3aBtMais = criarBotaoOpcoesSessao(s.sessao, c.bt, c.tit.textContent);
        c.n3aLinha = h('div.n3a-card-linha');
        c.li.classList.add('n3a-com-mais');
        c.li.insertBefore(c.n3aLinha, c.bt);
        c.n3aLinha.append(c.bt, c.n3aBtMais);
      }
    }
    c.n3aSeloOk.hidden = !espOk;
    if (espOk) {
      c.bt.classList.add('vez');
      if (c.env && c.env.classList.contains('pedido-com-equipe')) c.env.classList.add('vez');
      c.bt.setAttribute('data-esperando-ok', '1');
    } else {
      c.bt.removeAttribute('data-esperando-ok');
      const temPend = pendentesDaSessao(s.sessao).length > 0;
      if (!temPend) {
        c.bt.classList.remove('vez');
        if (c.env && c.env.classList.contains('pedido-com-equipe')) c.env.classList.remove('vez');
      }
    }
    c.n3aSeloLemb.hidden = !lemb;
    if (lemb) {
      limpar(c.n3aSeloLemb, icone('relogio'), formatarQuandoLembrete(lemb.quando, fuso) || 'Lembrete');
    }
    c.bt.classList.toggle('nao-lida', sessaoEhNaoLida(s));
    return c;
  };

  VistaCaixa.prototype.renderLista = function renderListaEnriquecida() {
    instanciasCaixa.add(this);
    listaNoLugar(this.lista); // #105383: idem na Caixa (e a rolagem não pula um cartão)
    renderListaOrig.call(this);
    const todas = ordenarSessoesComLembrete([...estado.sessoes.values()])
      .filter((s) => !ehFilhaAgrupada(s, estado.sessoes));
    const pendFn = (id) => pendentesDaSessao(id).length;
    const grupos = new Map(todas.map((s) => [s.sessao, resumoGrupoSessao(s, estado.sessoes, pendFn)]));
    const espOkGrupo = (s) => sessaoEsperandoOk(s) || filhasDoGrupo(s, estado.sessoes).some(sessaoEsperandoOk);
    const ehConcluido = (s) => {
      const g = grupos.get(s.sessao);
      return !g.ativo && !espOkGrupo(s) && (
        s.estado === 'fechada'
        || (s.orq && s.orq.situacao === 'concluida' && s.estado !== 'rodando' && !sessaoParada(s))
      );
    };
    const ehAberto = (s) => {
      const g = grupos.get(s.sessao);
      return (g.ativo || ['rodando', 'livre', 'esperando_permissao', 'dormindo'].includes(s.estado)) && !ehConcluido(s) || espOkGrupo(s);
    };
    const ehPorTi = (s) => grupos.get(s.sessao).esperandoPermissao || espOkGrupo(s);

    const cTodos = this.chips.get('todos');
    if (cTodos) cTodos.cont.textContent = String(todas.length);
    const cAb = this.chips.get('aberto');
    if (cAb) cAb.cont.textContent = String(todas.filter(ehAberto).length);
    const cRod = this.chips.get('rodando');
    if (cRod) cRod.cont.textContent = String(todas.filter((s) => grupos.get(s.sessao).rodando).length);
    const cPt = this.chips.get('porti');
    if (cPt) cPt.cont.textContent = String(todas.filter(ehPorTi).length);
    const cCo = this.chips.get('concluidos');
    if (cCo) cCo.cont.textContent = String(todas.filter(ehConcluido).length);

    const predMapa = {
      todos: () => true,
      aberto: ehAberto,
      rodando: (s) => grupos.get(s.sessao).rodando,
      porti: ehPorTi,
      parou: (s) => sessaoParada(s),
      concluidos: ehConcluido,
    };
    const pred = predMapa[this.filtro];
    if (pred && estado.sessoesSituacao !== 'carregando' && estado.sessoesSituacao !== 'erro' && todas.length) {
      const filtro = { quem: this.quem, busca: this.busca, textoBuscaFn: textoBusca };
      const vis = todas.filter((s) => pred(s) && casaGrupo(s, estado.sessoes, filtro));
      if (!vis.length) {
        limpar(this.corpoLista, h('div.vazio', h('h2', 'Nada encontrado'), h('p', 'Nenhum pedido combina com os filtros atuais.')));
        return;
      }
      const ids = new Set(vis.map((s) => s.sessao));
      const itens = vis.map((s) => this.cartaoPedido(s).li);
      if (this.lista.parentNode !== this.corpoLista) limpar(this.corpoLista, this.lista);
      if (!mesmosFilhos(this.lista, itens)) this.lista.replaceChildren(...itens);
      for (const [id, c] of this.cartoes) if (!ids.has(id)) c.li.remove();
      this.marcarAberta();
    }
  };
}

/** Entregáveis concluídos sem subida pendentes de conferência (n3aPorTi ou fallback orqEstado). */
export function contarEntregaveisPendentes(orq = estado.orqEstado) {
  if (estado.n3aPorTi && Number.isFinite(estado.n3aPorTi.entregaveis)) {
    return Math.max(0, estado.n3aPorTi.entregaveis);
  }
  const convs = orq && Array.isArray(orq.conversas) ? orq.conversas : [];
  let n = 0;
  for (const c of convs) {
    if (c && c.conferir === true && (c.subida === null || c.subida === undefined)) n++;
  }
  return n;
}

function envolverSidebar() {
  if (Sidebar.prototype.__n3aLembreteEnvolvido) return;
  Sidebar.prototype.__n3aLembreteEnvolvido = true;
  const orig = Sidebar.prototype.atualizarBadges;
  Sidebar.prototype.atualizarBadges = function atualizarBadgesEnriquecido() {
    instanciasSidebar.add(this);
    orig.call(this);
    const nAvisos = contarAvisosSinoUnificado();
    const cSino = typeof document !== 'undefined' ? document.getElementById('contador-sino') : null;
    if (cSino) {
      cSino.hidden = nAvisos === 0;
      cSino.textContent = String(nAvisos);
    }
    const extraDuv = estado.n3aPorTi && Number.isFinite(estado.n3aPorTi.duvidas) ? estado.n3aPorTi.duvidas : 0;
    const extraEnv = estado.n3aPorTi && Number.isFinite(estado.n3aPorTi.envios) ? estado.n3aPorTi.envios : 0;
    const extraEnt = contarEntregaveisPendentes();
    let sessoesOkSemPerm = 0;
    for (const s of estado.sessoes.values()) {
      if (s && orqEsperandoOk(s.orq) && pendentesDaSessao(s.sessao).length === 0) {
        sessoesOkSemPerm++;
      }
    }
    const nPorti = contarPendentes() + extraDuv + extraEnv + extraEnt + sessoesOkSemPerm;
    if (typeof document !== 'undefined') {
      const cPorti = document.getElementById('contador-porti');
      if (cPorti) {
        cPorti.hidden = nPorti === 0;
        cPorti.textContent = String(nPorti);
      }
      const abaPorti = document.getElementById('aba-porti');
      if (abaPorti) abaPorti.setAttribute('aria-label', nPorti ? `Por ti, ${nPorti} ${nPorti === 1 ? 'pendência' : 'pendências'}` : 'Por ti');
      const mPorti = document.getElementById('mob-cont-porti');
      if (mPorti) {
        mPorti.hidden = nPorti === 0;
        mPorti.textContent = String(nPorti);
      }
      // Conta também sessões com esperando_ok no selo de atenção da Caixa
      let nCaixa = contarAtencaoCaixa();
      for (const s of estado.sessoes.values()) {
        if (sessaoEsperandoOk(s) && s.estado !== 'esperando_permissao' && !sessaoParada(s) && pendentesDaSessao(s.sessao).length === 0) {
          nCaixa++;
        }
      }
      const cCaixa = document.getElementById('contador-caixa');
      if (cCaixa) {
        cCaixa.hidden = nCaixa === 0;
        cCaixa.textContent = String(nCaixa);
      }
      const cSubir = document.getElementById('contador-subir');
      if (cSubir) {
        const nSub = contarSubirEsperando();
        cSubir.hidden = nSub === 0;
        cSubir.textContent = String(nSub);
      }
      if (this.mobSinal) {
        this.mobSinal.hidden = nPorti === 0 && nAvisos === 0 && contarPendenciasOutrasAreas() === 0;
      }
    }
  };
}

function envolverConversaESse() {
  if (!Conversa.prototype.__n3aCamposExtras) {
    Conversa.prototype.__n3aCamposExtras = true;
    const cabOrig = Conversa.prototype.atualizarCabecalho;
    if (typeof cabOrig === 'function') {
      Conversa.prototype.atualizarCabecalho = function atualizarCabecalhoRastreado(...args) {
        if (!this.destruida) instanciasConversa.add(this);
        return cabOrig.apply(this, args);
      };
    }
    const fecharOrig = Conversa.prototype.fechar;
    if (typeof fecharOrig === 'function') {
      Conversa.prototype.fechar = function fecharRastreado(...args) {
        instanciasConversa.delete(this);
        return fecharOrig.apply(this, args);
      };
    }
    const defOrig = Conversa.prototype.definir;
    if (typeof defOrig === 'function') {
      Conversa.prototype.definir = async function definirComExtras(campo, sel) {
        if (!this.destruida) instanciasConversa.add(this);
        const antes = this.info && this.info.modo;
        const r = await defOrig.call(this, campo, sel);
        if (campo === 'modo' && this.info && this.info.modo && this.info.modo !== antes) {
          this.info.modo_herdado_de = null;
          aplicarExtrasSessao(this.sessao, { modo: this.info.modo, modo_herdado_de: null });
          if (this.n3aTopo) atualizarTopoConversa(this);
        }
        return r;
      };
    }
    const detOrig = Conversa.prototype.aplicarDetalhe;
    Conversa.prototype.aplicarDetalhe = function aplicarDetalheComExtras(det, opcoes) {
      if (!this.destruida) instanciasConversa.add(this);
      if (det && typeof det === 'object') {
        if (det.orq !== undefined) this.info.orq = det.orq;
        if (det.modo_herdado_de !== undefined) this.info.modo_herdado_de = det.modo_herdado_de;
        if (det.modo !== undefined) this.info.modo = det.modo;
        aplicarExtrasSessao(this.sessao, det, {
          limparHerdadoSemCampo: false,
          atualizarUi: !opcoes || opcoes.renderizar !== false,
        });
      }
      return detOrig.call(this, det, opcoes);
    };
    const aplOrig = Conversa.prototype.aplicar;
    Conversa.prototype.aplicar = function aplicarComExtras(env, aoVivo) {
      if (!this.destruida) instanciasConversa.add(this);
      const idEv = Number(env && env.evento_id);
      const jaAplicado = Number.isFinite(idEv) && idEv <= this.ultimoId;
      let tratouAqui = false;
      if (!jaAplicado && env && typeof env === 'object' && (!env.sessao || env.sessao === this.sessao)) {
        const d = env.dados && typeof env.dados === 'object' ? env.dados : {};
        const nome = env.nome;
        if (nome === 'sessao.situacao') {
          tratarEventoSituacao({ ...d, sessao: this.sessao }, env);
          tratouAqui = true;
        } else if (nome === 'sessao.lembrete') {
          tratarEventoLembrete({ ...d, sessao: this.sessao });
          tratouAqui = true;
        } else if (nome === 'sessao.aberta' || nome === 'sessao.estado' || nome === 'sessao.info') {
          if (d.orq && typeof d.orq === 'object') this.info.orq = { ...(this.info.orq || {}), ...d.orq };
          if (d.modo && typeof d.modo === 'object') this.info.modo = d.modo;
          if (d.modo_herdado_de !== undefined) {
            this.info.modo_herdado_de = d.modo_herdado_de;
          } else if (aoVivo && d.modo && typeof d.modo === 'object') {
            this.info.modo_herdado_de = null;
          }
          if (d.orq || d.modo || d.modo_herdado_de !== undefined) {
            aplicarExtrasSessao(this.sessao, d, { limparHerdadoSemCampo: Boolean(aoVivo), atualizarUi: Boolean(aoVivo) });
            tratouAqui = true;
          }
        }
      }
      if (tratouAqui) tratadoEmLinhaSse = true;
      const r = aplOrig.call(this, env, aoVivo);
      if (aoVivo && env && (env.nome === 'sessao.aberta' || env.nome === 'sessao.estado' || env.nome === 'sessao.info')) {
        if (this.n3aTopo) atualizarTopoConversa(this);
      }
      return r;
    };
  }

  if (!AnalisadorSSE.prototype.__n3aSseExtras) {
    AnalisadorSSE.prototype.__n3aSseExtras = true;
    const linhaOrig = AnalisadorSSE.prototype.linha;
    AnalisadorSSE.prototype.linha = function linhaComExtras(l) {
      let capturado = null;
      if (l === '' && (this.dados.length || this.evento)) {
        const bruto = this.dados.join('\n');
        const nomeEv = this.evento || 'message';
        const interessa = EVENTOS_SSE_EXTRAS.has(nomeEv)
          || bruto.includes('sessao.lembrete')
          || bruto.includes('sessao.situacao')
          || bruto.includes('sessao.aberta')
          || bruto.includes('sessao.estado')
          || bruto.includes('sessao.info')
          || bruto.includes('esperando_ok')
          || bruto.includes('modo_herdado_de');
        if (interessa) {
          try { capturado = { nomeEv, env: JSON.parse(bruto) }; } catch { capturado = null; }
        }
      }
      const prevTratado = tratadoEmLinhaSse;
      tratadoEmLinhaSse = false;
      let r;
      try {
        r = linhaOrig.call(this, l);
      } finally {
        const jaTratado = tratadoEmLinhaSse;
        tratadoEmLinhaSse = prevTratado;
        if (!jaTratado && capturado && capturado.env && typeof capturado.env === 'object') {
          const env = capturado.env;
          const nome = env.nome || capturado.nomeEv;
          const d = env.dados && typeof env.dados === 'object' ? env.dados : env;
          const sid = txt(env.sessao || d.sessao || d.sessao_id).trim();
          if (nome === 'sessao.lembrete') {
            tratarEventoLembrete({ ...d, sessao: sid || d.sessao });
          } else if (nome === 'sessao.situacao') {
            tratarEventoSituacao({ ...d, sessao: sid || d.sessao }, env);
          } else if ((nome === 'sessao.aberta' || nome === 'sessao.estado' || nome === 'sessao.info') && sid && (d.orq || d.modo || d.modo_herdado_de !== undefined)) {
            aplicarExtrasSessao(sid, d, { limparHerdadoSemCampo: true, atualizarUi: true });
          }
        }
      }
      return r;
    };
  }
}

export function ligarCasca() {
  if (cascaLigada) return false;
  cascaLigada = true;
  garantirCssLembrete();
  envolverPainelLateral();
  envolverVistaConversas();
  envolverVistaCaixa();
  envolverSidebar();
  envolverConversaESse();
  ligarGestoMobile();
  ligarLugarNaTela();

  const limparNaoLidaServidor = (sid) => {
    if (!sid) return;
    const s = estado.sessoes.get(sid);
    if (!s) return;
    let mudou = false;
    if (s.nao_lida === true) { s.nao_lida = false; mudou = true; }
    if (s.orq && typeof s.orq === 'object' && s.orq.nao_lida) { s.orq.nao_lida = false; mudou = true; }
    if (mudou) {
      atualizarInstanciasListas();
      persistirSessaoLida(sid);
    }
  };

  ouvir('n4t-evento', (ev) => {
    if (!ev) return;
    if (ev.nome === 'sessao.lembrete') {
      tratadoEmLinhaSse = true;
      tratarEventoLembrete(ev.dados);
    } else if (ev.nome === 'sessao.situacao') {
      tratadoEmLinhaSse = true;
      tratarEventoSituacao(ev.dados);
    }
  });
  ouvir('sessao-aberta', (sid) => limparNaoLidaServidor(sid));
  ouvir('sessao-prefs', (ev) => {
    if (ev && ev.naoLida === false && ev.sessao) limparNaoLidaServidor(ev.sessao);
  });
  ouvir('n3a-situacao', (ev) => {
    if (!ev || !ev.sessao || !ev.orq) return;
    sincronizarConversasAbertas(ev.sessao, { orq: ev.orq }, { atualizarUi: true });
    atualizarInstanciasListas();
  });
  ouvir('orq-estado', () => atualizarInstanciasListas());
  ouvir('estado-limpo', () => {
    fecharDialogoLembrete();
    fusoEmpresaCache = '';
    carregandoMaisSessoes = false;
    lembretesProcessados.clear();
    instanciasConversa.clear();
  });
  ouvir('area-trocada', () => {
    fecharDialogoLembrete();
    carregandoMaisSessoes = false;
  });
  // Dispara 1º refresh dos badges e listas já montadas (ex.: se o lazy ligou 1,2 s depois do entrar)
  emitir('sessoes-lista');
  emitir('contador');
  return true;
}
