// Identidade clara da conversa (#ID copiável, especialista/agente/modelo) e faixa de
// agentes trabalhando em conjunto (equipe + trocas). Módulo lazy compartilhado entre
// Chat (n3a-topo-conversa.js) e Por ti (n3a-porti.js) — 0 B na Faixa 1.
// CSP C-8 / Trusted Types: só h(), createElementNS, textContent e revelarEm; zero estilo inline.

import { h, icone, limpar } from '../dom.js';
import { estado, emitir } from '../estado.js';
import { avisar } from '../dialogos.js';
import {
  normalizarEquipe, normalizarEstadoMulti, PRIORIDADE_ESTADO, ROTULO_ESTADO_MULTI,
  ROTULO_PAPEL, rotuloParticipante,
} from '../multiAgente.js';
import { revelarEm } from '../revelar.js';
import { txt, rotuloAgenteModelo } from '../util.js';
import { simboloAgente } from './simbolos-agentes.js';

const limparSlug = (v) => String(v || '').trim().replace(/^@+/, '').toLowerCase();

function conversaIdNum(v) {
  if (v === null || v === undefined || v === '') return 0;
  const n = Number(String(v).replace(/^#+/, '').trim());
  return Number.isInteger(n) && n > 0 ? n : 0;
}

/** Copia texto para a área de transferência com fallback seguro (sem HTML nem estilo inline). */
export async function copiarTextoSeguro(texto) {
  const val = String(texto ?? '').trim();
  if (!val) return false;
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function') {
      await navigator.clipboard.writeText(val);
      return true;
    }
  } catch {
    // cai no fallback execCommand abaixo
  }
  try {
    if (typeof document === 'undefined' || !document.createElement || !document.body) return false;
    const ta = document.createElement('textarea');
    ta.value = val;
    ta.setAttribute('readonly', '');
    ta.className = 'so-leitor';
    document.body.append(ta);
    if (typeof ta.select === 'function') ta.select();
    const ok = typeof document.execCommand === 'function' ? document.execCommand('copy') : false;
    ta.remove();
    return Boolean(ok);
  } catch {
    return false;
  }
}

/** Cruza `sessaoId` e `conversaId` contra `estado.sessoes` e `estado.orqEstado`. */
export function resolverSessaoLigada({ sessaoId = '', conversaId = 0 } = {}) {
  const sid = txt(sessaoId).trim();
  const cid = conversaIdNum(conversaId);
  const orqEstado = estado.orqEstado && typeof estado.orqEstado === 'object' ? estado.orqEstado : null;
  const conversasOrq = orqEstado && Array.isArray(orqEstado.conversas) ? orqEstado.conversas : [];
  const funcsOrq = orqEstado && Array.isArray(orqEstado.funcionarios) ? orqEstado.funcionarios : [];

  let ses = sid ? (estado.sessoes.get(sid) || null) : null;
  let cidEf = cid || conversaIdNum(ses && ses.orq && ses.orq.conversa_id);
  if (!ses && cidEf) {
    for (const s of estado.sessoes.values()) {
      if (s && s.orq && conversaIdNum(s.orq.conversa_id) === cidEf) {
        ses = s;
        break;
      }
    }
  }

  let convOrq = null;
  if (cidEf) {
    convOrq = conversasOrq.find((c) => c && conversaIdNum(c.id) === cidEf) || null;
  }
  const sidEf = sid || txt(ses && ses.sessao).trim() || txt(convOrq && convOrq.sessao).trim();
  if (!convOrq && sidEf) {
    convOrq = conversasOrq.find((c) => c && txt(c.sessao).trim() === sidEf) || null;
    if (convOrq && !cidEf) cidEf = conversaIdNum(convOrq.id);
  }
  if (!ses && sidEf) ses = estado.sessoes.get(sidEf) || null;

  return { sessao: ses, sessaoId: sidEf, conversaId: cidEf, convOrq, funcsOrq, conversasOrq };
}

function buscarFuncionario(slugOuId, funcsOrq) {
  if (!slugOuId || !Array.isArray(funcsOrq) || !funcsOrq.length) return null;
  if (typeof slugOuId === 'number' || /^\d+$/.test(String(slugOuId).trim())) {
    const num = Number(slugOuId);
    const porId = funcsOrq.find((f) => f && Number(f.id) === num);
    if (porId) return porId;
  }
  const sl = limparSlug(slugOuId);
  if (!sl) return null;
  return funcsOrq.find((f) => f && limparSlug(f.slug) === sl) || null;
}

/**
 * Resolve identidade completa (ID copiável, especialista, agente e modelo curto)
 * combinando `info` da sessão/cartão com `estado.sessoes` e `estado.orqEstado`.
 */
export function resolverIdentidadeConversa(info = null, extras = {}) {
  const base = info && typeof info === 'object' ? info : {};
  const orq = base.orq && typeof base.orq === 'object' ? base.orq : {};
  const lig = resolverSessaoLigada({
    sessaoId: extras.sessaoId || base.sessao || '',
    conversaId: extras.conversaId || orq.conversa_id || base.conversa_id || 0,
  });
  const ses = lig.sessao || {};
  const convOrq = lig.convOrq || {};
  const sessaoId = lig.sessaoId || txt(base.sessao).trim();
  const conversaId = lig.conversaId || conversaIdNum(extras.conversaId);

  const funcObj = (base.funcionario && typeof base.funcionario === 'object' ? base.funcionario : null)
    || (ses.funcionario && typeof ses.funcionario === 'object' ? ses.funcionario : null)
    || buscarFuncionario(orq.funcionario_slug || convOrq.funcionario_id || extras.funcionario || extras.agente, lig.funcsOrq);

  const slugBruto = (funcObj && funcObj.slug)
    || (typeof base.funcionario === 'string' ? base.funcionario : '')
    || (typeof ses.funcionario === 'string' ? ses.funcionario : '')
    || orq.funcionario_slug
    || extras.funcionario
    || '';
  const especialistaSlug = limparSlug(slugBruto);
  const especialistaNome = txt(funcObj && funcObj.nome).trim();
  const especialistaCargo = txt(funcObj && funcObj.cargo).trim();

  const agente = txt(base.agente || ses.agente || convOrq.agente || extras.agente).trim();
  const modelo = txt(base.modelo || ses.modelo || convOrq.modelo || extras.modelo).trim();
  const rotMod = agente || modelo ? rotuloAgenteModelo(agente, modelo) : { texto: '', dica: '' };

  const idCopia = conversaId > 0 ? `#${conversaId}` : sessaoId;
  const idRotulo = conversaId > 0 ? `#${conversaId}` : (sessaoId ? sessaoId.slice(0, 8) : '');
  const titulo = txt(base.titulo || ses.titulo || convOrq.titulo || extras.titulo).trim();

  return {
    conversaId,
    sessaoId,
    idCopia,
    idRotulo,
    especialistaNome,
    especialistaSlug,
    especialistaCargo,
    agente,
    modelo,
    modeloCurto: rotMod.texto,
    modeloDica: rotMod.dica,
    titulo,
  };
}

function prioridadeColab(c) {
  return PRIORIDADE_ESTADO[c.estado] ?? 4;
}

/**
 * Reúne o agente principal (`equipe.mae` ou origem de troca) e colegas trabalhando
 * em conjunto (`equipe.delegados` + `estado.orqEstado.trocas`), deduplicados.
 */
export function resolverColaboradores(info = null, extras = {}) {
  const base = info && typeof info === 'object' ? info : {};
  const orq = base.orq && typeof base.orq === 'object' ? base.orq : {};
  const lig = resolverSessaoLigada({
    sessaoId: extras.sessaoId || base.sessao || '',
    conversaId: extras.conversaId || orq.conversa_id || base.conversa_id || 0,
  });
  const ses = lig.sessao || {};
  const eq = normalizarEquipe(base.equipe || ses.equipe);
  const meuSid = lig.sessaoId;
  const meuCid = lig.conversaId;
  const orqEstado = estado.orqEstado && typeof estado.orqEstado === 'object' ? estado.orqEstado : null;
  const trocas = orqEstado && Array.isArray(orqEstado.trocas) ? orqEstado.trocas : [];

  let principal = null;
  if (eq.mae && eq.mae.sessao !== meuSid) {
    const sesMae = estado.sessoes.get(eq.mae.sessao) || null;
    const cidMae = conversaIdNum(sesMae && sesMae.orq && sesMae.orq.conversa_id);
    principal = {
      papel: 'principal',
      sessao: eq.mae.sessao,
      conversaId: cidMae,
      slug: eq.mae.slug || '',
      nome: eq.mae.nome || (eq.mae.slug ? `@${eq.mae.slug}` : txt(eq.mae.titulo, 'Principal')),
      agente: txt(eq.mae.agente || (sesMae && sesMae.agente)),
      estado: sesMae ? normalizarEstadoMulti(sesMae.estado) : 'trabalhando',
      assunto: txt(eq.mae.titulo),
      parecer: '',
    };
  }

  const colegas = [];
  const vistos = new Set();
  if (meuSid) vistos.add(`s:${meuSid}`);
  if (meuCid) vistos.add(`c:${meuCid}`);
  if (principal && principal.sessao) vistos.add(`s:${principal.sessao}`);
  if (principal && principal.conversaId) vistos.add(`c:${principal.conversaId}`);

  const adicionar = (col) => {
    const kS = col.sessao ? `s:${col.sessao}` : '';
    const kC = col.conversaId ? `c:${col.conversaId}` : '';
    const kF = !kS && !kC && col.slug ? `f:${col.slug}` : '';
    if ((kS && vistos.has(kS)) || (kC && vistos.has(kC)) || (kF && vistos.has(kF))) return;
    if (kS) vistos.add(kS);
    if (kC) vistos.add(kC);
    if (kF) vistos.add(kF);
    colegas.push(col);
  };

  for (const d of eq.delegados) {
    adicionar({
      papel: d.papel || 'delegado',
      sessao: d.sessao || '',
      conversaId: 0,
      slug: d.slug || '',
      nome: d.nome || rotuloParticipante(d),
      agente: txt(d.agente),
      estado: d.estado || 'parou',
      assunto: txt(d.assunto),
      parecer: txt(d.parecer),
    });
  }

  if (meuCid && trocas.length) {
    for (const tr of trocas) {
      if (!tr || typeof tr !== 'object') continue;
      const origCid = conversaIdNum(tr.origem_conversa_id ?? tr.de_conversa);
      const destCid = conversaIdNum(tr.destino_conversa_id ?? tr.para_conversa);
      let alvoCid = 0;
      let alvoFuncId = null;
      let comoPrincipal = false;
      if (origCid === meuCid && (destCid || tr.destino_funcionario_id)) {
        alvoCid = destCid;
        alvoFuncId = tr.destino_funcionario_id;
      } else if (destCid === meuCid && (origCid || tr.origem_funcionario_id)) {
        alvoCid = origCid;
        alvoFuncId = tr.origem_funcionario_id;
        comoPrincipal = !principal;
      } else {
        continue;
      }
      const convAlvo = alvoCid ? lig.conversasOrq.find((c) => c && conversaIdNum(c.id) === alvoCid) : null;
      const sidAlvo = txt(convAlvo && convAlvo.sessao).trim();
      const sesAlvo = sidAlvo ? (estado.sessoes.get(sidAlvo) || null) : null;
      const fAlvo = buscarFuncionario(alvoFuncId || (convAlvo && convAlvo.funcionario_id), lig.funcsOrq);
      const slugAlvo = limparSlug((fAlvo && fAlvo.slug) || (sesAlvo && sesAlvo.funcionario && sesAlvo.funcionario.slug));
      const nomeAlvo = txt(fAlvo && fAlvo.nome).trim() || (slugAlvo ? `@${slugAlvo}` : (alvoCid ? `Conversa #${alvoCid}` : 'Especialista'));
      const est = normalizarEstadoMulti(tr.estado || (sesAlvo && sesAlvo.estado) || 'parou');
      const item = {
        papel: tr.tipo === 'revisao' ? 'revisor' : comoPrincipal ? 'principal' : 'delegado',
        sessao: sidAlvo,
        conversaId: alvoCid,
        slug: slugAlvo,
        nome: nomeAlvo,
        agente: txt((sesAlvo && sesAlvo.agente) || (convAlvo && convAlvo.agente)),
        estado: est,
        assunto: txt(tr.assunto || (convAlvo && convAlvo.titulo)),
        parecer: txt(tr.parecer),
      };
      if (comoPrincipal && !principal) {
        principal = item;
        if (item.sessao) vistos.add(`s:${item.sessao}`);
        if (item.conversaId) vistos.add(`c:${item.conversaId}`);
      } else {
        adicionar(item);
      }
    }
  }

  colegas.sort((a, b) => prioridadeColab(a) - prioridadeColab(b)
    || String(a.slug || a.nome).localeCompare(String(b.slug || b.nome)));

  return { principal, colegas };
}

/** Botão compacto clicável para copiar `#<conversa_id>` (ou UUID da sessão). */
export function criarBotaoCopiarId(ident, { compacto = false } = {}) {
  if (!ident || !ident.idCopia) return null;
  const rotuloEl = h('span.mono.n3a-id-txt', ident.idRotulo || ident.idCopia);
  const dica = ident.conversaId > 0
    ? `Copiar ${ident.idCopia} para citar ou corrigir`
    : `Copiar ID da sessão (${ident.idCopia})`;
  const bt = h(`button.n3a-id-copiar${compacto ? '.compacto' : ''}`, {
    type: 'button',
    'data-acao': 'copiar-id-conversa',
    'data-conversa-id': ident.conversaId > 0 ? String(ident.conversaId) : '',
    'data-sessao-id': ident.sessaoId || '',
    title: dica,
    'aria-label': dica,
  }, icone('copiar'), rotuloEl);
  let timer = null;
  bt.addEventListener('click', async (e) => {
    if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
    const ok = await copiarTextoSeguro(ident.idCopia);
    if (ok) {
      rotuloEl.textContent = 'Copiado';
      bt.classList.add('copiado');
      avisar(`ID ${ident.idCopia} copiado.`);
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        rotuloEl.textContent = ident.idRotulo || ident.idCopia;
        bt.classList.remove('copiado');
      }, 1500);
    } else {
      avisar(`Não deu para copiar ${ident.idCopia}.`, true);
    }
  });
  return bt;
}

/** Selo claro de identidade: ícone do provedor + nome do especialista + @slug + modelo curto. */
export function criarSeloAgenteIdent(ident) {
  if (!ident) return null;
  const temEsp = Boolean(ident.especialistaNome || ident.especialistaSlug);
  const temMod = Boolean(ident.modeloCurto);
  if (!temEsp && !temMod && !ident.agente) return null;
  const partes = [];
  if (ident.agente) {
    partes.push(h('span.n3a-ident-ico', { 'aria-hidden': 'true' }, simboloAgente(ident.agente, { tamanho: 16 })));
  }
  if (ident.especialistaNome) {
    const spNome = h('span.n3a-ident-esp');
    revelarEm(spNome, ident.especialistaNome);
    partes.push(spNome);
  }
  if (ident.especialistaSlug && ident.especialistaSlug !== limparSlug(ident.especialistaNome)) {
    partes.push(h('span.n3a-ident-slug.mono', `@${ident.especialistaSlug}`));
  }
  if (temMod) {
    partes.push(h('span.n3a-ident-mod', { title: ident.modeloDica || ident.modeloCurto }, ident.modeloCurto));
  }
  const dica = [
    ident.especialistaNome,
    ident.especialistaSlug ? `@${ident.especialistaSlug}` : '',
    ident.especialistaCargo,
    ident.modeloDica || ident.modeloCurto,
  ].filter(Boolean).join(' · ');
  return h('span.n3a-ident-ag', { 'data-n3a-ident': '1', title: dica || undefined }, partes);
}

const CLASSE_LED_MULTI = {
  trabalhando: 'estado-rodando',
  esperando: 'estado-esperando_permissao',
  enfileirado: 'estado-esperando_permissao',
  erro: 'estado-erro',
  travada: 'estado-erro',
  parou: 'estado-dormindo',
  concluido: 'estado-livre',
};

function chipColaborador(col, { ehPrincipal = false, aoAbrir = null } = {}) {
  const est = normalizarEstadoMulti(col.estado);
  const estTxt = ROTULO_ESTADO_MULTI[est] || est;
  const quem = col.nome && col.slug && limparSlug(col.nome) !== col.slug
    ? `${col.nome} (@${col.slug})`
    : (col.slug ? `@${col.slug}` : txt(col.nome, 'Agente'));
  const papelTxt = ehPrincipal
    ? 'Principal'
    : (col.papel === 'revisor' || col.papel === 'subchat' ? (ROTULO_PAPEL[col.papel] || '') : '');
  const dica = [
    papelTxt ? `${papelTxt}: ${quem}` : quem,
    estTxt,
    col.assunto,
  ].filter(Boolean).join(' · ');
  const filhos = [
    h(`span.led.${CLASSE_LED_MULTI[est] || 'estado-dormindo'}`, { 'aria-hidden': 'true' }),
    ehPrincipal ? h('span.n3a-colab-papel', 'Principal:') : (papelTxt ? h('span.n3a-colab-papel', `${papelTxt}:`) : null),
    (() => {
      const sp = h('span.n3a-colab-nome');
      revelarEm(sp, col.slug ? `@${col.slug}` : txt(col.nome, 'Agente'));
      return sp;
    })(),
    h('span.n3a-colab-est', estTxt),
  ];
  if (col.sessao) {
    const bt = h(`button.n3a-colab-chip${ehPrincipal ? '.principal' : ''}.${est}`, {
      type: 'button',
      'data-acao': 'abrir-colaborador',
      'data-abrir-sessao': col.sessao,
      title: `${dica} · Clique para abrir`,
      'aria-label': `${dica}. Abrir conversa`,
    }, filhos);
    bt.addEventListener('click', (e) => {
      if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
      if (typeof aoAbrir === 'function') aoAbrir(col.sessao, bt, e, ehPrincipal);
      else emitir('abrir-sessao', { sessao: col.sessao, origem: bt });
    });
    return bt;
  }
  return h(`span.n3a-colab-chip${ehPrincipal ? '.principal' : ''}.${est}`, { title: dica }, filhos);
}

/**
 * Faixa compacta de agentes trabalhando em conjunto (`principal` + `colegas`).
 * Retorna `null` quando não há colaboradores.
 */
export function criarFaixaColaboradores(
  { principal = null, colegas = [] } = {},
  { aoAbrir = null, aoExpandir = null, rotulo = 'Trabalhando junto', limite = 6 } = {},
) {
  const lista = Array.isArray(colegas) ? colegas : [];
  if (!principal && !lista.length) return null;
  const vis = lista.slice(0, Math.max(1, limite));
  const resto = lista.length - vis.length;
  const chips = [];
  if (principal) chips.push(chipColaborador(principal, { ehPrincipal: true, aoAbrir }));
  for (const col of vis) chips.push(chipColaborador(col, { ehPrincipal: false, aoAbrir }));
  if (resto > 0) {
    const btMais = h('button.n3a-colab-chip.mais', {
      type: 'button',
      'data-acao': 'colabs-mais',
      'aria-label': `Ver mais ${resto} agentes`,
    }, `+${resto}`);
    btMais.addEventListener('click', (e) => {
      if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
      if (typeof aoExpandir === 'function') aoExpandir(btMais, e);
    });
    chips.push(btMais);
  }
  return h('div.n3a-colabs-bar', { 'data-n3a-colabs': '1', role: 'group', 'aria-label': rotulo },
    h('span.n3a-colabs-rot', rotulo),
    h('div.n3a-colabs-lista', chips));
}

/** Limpa um slot preservando referência nula de forma segura. */
export function preencherSlot(slot, node) {
  if (!slot) return;
  if (node) {
    slot.hidden = false;
    limpar(slot, node);
  } else {
    slot.hidden = true;
    limpar(slot);
  }
}
