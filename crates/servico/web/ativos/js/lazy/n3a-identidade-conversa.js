// Identidade clara da conversa (#ID copiável, especialista/agente/modelo) e faixa de
// agentes trabalhando em conjunto (equipe + trocas). Módulo lazy compartilhado entre
// Chat (n3a-topo-conversa.js) e Por ti (n3a-porti.js) — 0 B na Faixa 1.
// CSP C-8 / Trusted Types: só h(), createElementNS, textContent e revelarEm; zero estilo inline.

import { h, icone, limpar } from '../dom.js';
import { estado, emitir } from '../estado.js';
import { avisar } from '../dialogos.js';
import { criarAvatar, definirEstadoAvatar, CHAVES_PALETA, OLHOS, ACESSORIOS } from '../avatar.js';
import {
  normalizarEquipe, normalizarEstadoMulti, PRIORIDADE_ESTADO, ROTULO_ESTADO_MULTI,
  ROTULO_PARECER, rotuloParticipante,
} from '../multiAgente.js';
import { revelarEm } from '../revelar.js';
import { txt, rotuloAgenteModelo } from '../util.js';
import { simboloAgente, garantirCssSimbolos, idDoAgente, GENERICO } from './simbolos-agentes.js';

const limparSlug = (v) => String(v || '').trim().replace(/^@+/, '').toLowerCase();

export function parseAparencia(ap) {
  if (!ap) return null;
  if (typeof ap === 'object') return ap;
  if (typeof ap === 'string' && ap.trim().startsWith('{')) {
    try {
      const o = JSON.parse(ap);
      return o && typeof o === 'object' ? o : null;
    } catch {
      return null;
    }
  }
  return null;
}

export function criarAvatarEspecialista(slug, estadoSessao = 'livre', tamanho = 'xs', ap = null, opcoes = {}) {
  const id = limparSlug(slug) || 'agente';
  const casulo = criarAvatar(id, estadoSessao, tamanho, undefined, opcoes);
  const parsed = parseAparencia(ap);
  const av = casulo && casulo._av;
  if (av && parsed) {
    const paleta = parsed.paleta || parsed.cor;
    const novo = { ...av.ap };
    if (CHAVES_PALETA.includes(paleta)) novo.paleta = paleta;
    if (OLHOS.includes(parsed.olhos)) novo.olhos = parsed.olhos;
    if (ACESSORIOS.includes(parsed.acessorio)) novo.acessorio = parsed.acessorio;
    av.ap = novo;
    definirEstadoAvatar(casulo, estadoSessao, opcoes);
  }
  return casulo;
}

function ehNomeSoProvedor(nome, agente) {
  const n = String(nome || '').trim().toLowerCase();
  if (!n) return true;
  const ag = String(agente || '').trim().toLowerCase();
  if (ag && n === ag) return true;
  const id = idDoAgente(n);
  return Boolean(id && id !== GENERICO);
}

function funcionarioDeTitulo(titulo, funcsOrq) {
  const m = String(titulo || '').trim().match(/^@([a-z0-9][a-z0-9_-]{0,63})(?=[\s·:,-]|$)/i);
  if (!m) return null;
  return buscarFuncionario(m[1], funcsOrq);
}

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
  const aparencia = parseAparencia(
    (funcObj && funcObj.aparencia)
    || (ses.funcionario && typeof ses.funcionario === 'object' ? ses.funcionario.aparencia : null),
  );

  return {
    conversaId,
    sessaoId,
    idCopia,
    idRotulo,
    especialistaNome,
    especialistaSlug,
    especialistaCargo,
    aparencia,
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

function enriquecerColab(col, lig) {
  const sid = txt(col.sessao).trim();
  let cid = conversaIdNum(col.conversaId);
  const sesAlvo = sid ? (estado.sessoes.get(sid) || null) : null;
  if (!cid && sesAlvo && sesAlvo.orq) cid = conversaIdNum(sesAlvo.orq.conversa_id);
  let convAlvo = cid ? lig.conversasOrq.find((c) => c && conversaIdNum(c.id) === cid) : null;
  if (!convAlvo && sid) {
    convAlvo = lig.conversasOrq.find((c) => c && txt(c.sessao).trim() === sid) || null;
    if (convAlvo && !cid) cid = conversaIdNum(convAlvo.id);
  }
  const sidEf = sid || txt(convAlvo && convAlvo.sessao).trim();
  const sesEf = sesAlvo || (sidEf ? (estado.sessoes.get(sidEf) || null) : null);

  const assunto = txt(col.assunto || (convAlvo && convAlvo.titulo) || (sesEf && sesEf.titulo)).trim();
  const funcSes = sesEf && sesEf.funcionario && typeof sesEf.funcionario === 'object' ? sesEf.funcionario : null;
  const funcObj = funcSes
    || buscarFuncionario(
      col.slug
      || (sesEf && sesEf.orq && sesEf.orq.funcionario_slug)
      || (convAlvo && convAlvo.funcionario_id)
      || col.funcionarioId,
      lig.funcsOrq,
    )
    || funcionarioDeTitulo(assunto, lig.funcsOrq);

  const slug = limparSlug(
    col.slug
    || (funcObj && funcObj.slug)
    || (typeof (sesEf && sesEf.funcionario) === 'string' ? sesEf.funcionario : '')
    || (sesEf && sesEf.orq && sesEf.orq.funcionario_slug)
    || '',
  );
  const agente = txt(col.agente || (sesEf && sesEf.agente) || (convAlvo && convAlvo.agente)).trim();
  const modelo = txt(col.modelo || (sesEf && sesEf.modelo) || (convAlvo && convAlvo.modelo)).trim();
  const nomeBruto = txt(col.nome).trim();
  const nomeFunc = txt(funcObj && funcObj.nome).trim();
  const nome = nomeFunc
    || (!ehNomeSoProvedor(nomeBruto, agente) ? nomeBruto : '')
    || (slug ? `@${slug}` : '');
  const aparencia = parseAparencia(
    col.aparencia
    || (funcObj && funcObj.aparencia)
    || (funcSes && funcSes.aparencia),
  );

  return {
    ...col,
    sessao: sidEf,
    conversaId: cid,
    slug,
    nome,
    agente,
    modelo,
    assunto,
    aparencia,
  };
}

function mesclarColab(alvo, extra) {
  if (!alvo || !extra) return alvo;
  if (!alvo.sessao && extra.sessao) alvo.sessao = extra.sessao;
  if (!alvo.conversaId && extra.conversaId) alvo.conversaId = extra.conversaId;
  if (!alvo.slug && extra.slug) alvo.slug = extra.slug;
  if ((!alvo.nome || ehNomeSoProvedor(alvo.nome, alvo.agente)) && extra.nome && !ehNomeSoProvedor(extra.nome, extra.agente)) {
    alvo.nome = extra.nome;
  } else if (!alvo.nome && extra.nome) {
    alvo.nome = extra.nome;
  }
  if (!alvo.agente && extra.agente) alvo.agente = extra.agente;
  if (!alvo.modelo && extra.modelo) alvo.modelo = extra.modelo;
  if (!alvo.assunto && extra.assunto) alvo.assunto = extra.assunto;
  if (!alvo.aparencia && extra.aparencia) alvo.aparencia = extra.aparencia;
  if (!alvo.parecer && extra.parecer) alvo.parecer = extra.parecer;
  if (extra.papel === 'revisor' && alvo.papel !== 'principal') alvo.papel = 'revisor';
  return alvo;
}

/**
 * Reúne o agente principal (`equipe.mae` ou origem de troca) e colegas trabalhando
 * em conjunto (`equipe.delegados` + `estado.orqEstado.trocas`), deduplicados e enriquecidos.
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
    principal = enriquecerColab({
      papel: 'principal',
      sessao: eq.mae.sessao,
      conversaId: cidMae,
      slug: eq.mae.slug || '',
      nome: eq.mae.nome || '',
      agente: txt(eq.mae.agente || (sesMae && sesMae.agente)),
      estado: sesMae ? normalizarEstadoMulti(sesMae.estado) : 'trabalhando',
      assunto: txt(eq.mae.titulo),
      parecer: '',
    }, lig);
  }

  const colegas = [];
  const porChave = new Map();
  const registrarIndices = (col) => {
    if (col.sessao) porChave.set(`s:${col.sessao}`, col);
    if (col.conversaId) porChave.set(`c:${col.conversaId}`, col);
    if (!col.sessao && !col.conversaId && col.slug) porChave.set(`f:${col.slug}`, col);
  };
  const ehPropria = (col) => Boolean((meuSid && col.sessao === meuSid) || (meuCid && col.conversaId === meuCid));
  const ehPrincipalItem = (col) => Boolean(
    principal && ((principal.sessao && col.sessao === principal.sessao) || (principal.conversaId && col.conversaId === principal.conversaId)),
  );

  const adicionar = (bruto) => {
    const col = enriquecerColab(bruto, lig);
    if (ehPropria(col)) return;
    if (ehPrincipalItem(col)) {
      mesclarColab(principal, col);
      return;
    }
    const existente = (col.sessao && porChave.get(`s:${col.sessao}`))
      || (col.conversaId && porChave.get(`c:${col.conversaId}`))
      || (!col.sessao && !col.conversaId && col.slug && porChave.get(`f:${col.slug}`))
      || null;
    if (existente) {
      mesclarColab(existente, col);
      registrarIndices(existente);
      return;
    }
    colegas.push(col);
    registrarIndices(col);
  };

  for (const d of eq.delegados) {
    adicionar({
      papel: d.papel || 'delegado',
      sessao: d.sessao || '',
      conversaId: 0,
      slug: d.slug || '',
      nome: d.nome || rotuloParticipante(d),
      agente: txt(d.agente),
      modelo: txt(d.modelo),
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
      const est = normalizarEstadoMulti(tr.estado || (sesAlvo && sesAlvo.estado) || 'parou');
      const item = enriquecerColab({
        papel: tr.tipo === 'revisao' ? 'revisor' : comoPrincipal ? 'principal' : 'delegado',
        sessao: sidAlvo,
        conversaId: alvoCid,
        funcionarioId: alvoFuncId || (convAlvo && convAlvo.funcionario_id) || null,
        slug: '',
        nome: '',
        agente: txt((sesAlvo && sesAlvo.agente) || (convAlvo && convAlvo.agente)),
        estado: est,
        assunto: txt(tr.assunto || (convAlvo && convAlvo.titulo)),
        parecer: txt(tr.parecer),
      }, lig);
      if (comoPrincipal && !principal) {
        if (!ehPropria(item)) principal = item;
      } else {
        adicionar(item);
      }
    }
  }

  colegas.sort((a, b) => prioridadeColab(a) - prioridadeColab(b)
    || String(a.slug || a.nome || a.assunto || '').localeCompare(String(b.slug || b.nome || b.assunto || '')));

  return { principal, colegas };
}

/** Botão compacto clicável para copiar `#<conversa_id>` (ou UUID da sessão). */
export function criarBotaoCopiarId(ident, { compacto = false } = {}) {
  if (!ident || !ident.idCopia) return null;
  const rotuloEl = h('span.mono.n3a-id-txt', ident.idRotulo || ident.idCopia);
  const dica = ident.conversaId > 0
    ? `Copiar ${ident.idCopia} para citar ou corrigir`
    : `Copiar ID da sessão (${ident.idCopia})`;
  const icoCopia = icone('copiar');
  const criarIcoCheck = () => {
    if (typeof document === 'undefined' || typeof document.createElementNS !== 'function') return h('span', '✓');
    const svg = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
    svg.setAttribute('viewBox', '0 0 24 24');
    svg.setAttribute('class', 'icone-svg');
    svg.setAttribute('aria-hidden', 'true');
    const path = document.createElementNS('http://www.w3.org/2000/svg', 'path');
    path.setAttribute('d', 'M5 13l4 4L19 7');
    svg.append(path);
    return svg;
  };
  const bt = h(`button.n3a-id-copiar${compacto ? '.compacto' : ''}`, {
    type: 'button',
    'data-acao': 'copiar-id-conversa',
    'data-conversa-id': ident.conversaId > 0 ? String(ident.conversaId) : '',
    'data-sessao-id': ident.sessaoId || '',
    title: dica,
    'aria-label': dica,
  }, icoCopia, rotuloEl);
  let timer = null;
  bt.addEventListener('click', async (e) => {
    if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
    const ok = await copiarTextoSeguro(ident.idCopia);
    if (ok) {
      rotuloEl.textContent = 'Copiado';
      bt.classList.add('copiado');
      bt.setAttribute('data-copiado', '1');
      const atualIco = bt.firstChild;
      if (atualIco && typeof atualIco.replaceWith === 'function') atualIco.replaceWith(criarIcoCheck());
      avisar(`ID ${ident.idCopia} copiado.`);
      if (timer) clearTimeout(timer);
      timer = setTimeout(() => {
        rotuloEl.textContent = ident.idRotulo || ident.idCopia;
        bt.classList.remove('copiado');
        bt.removeAttribute('data-copiado');
        const checkAtual = bt.firstChild;
        if (checkAtual && checkAtual !== icoCopia && typeof checkAtual.replaceWith === 'function') checkAtual.replaceWith(icoCopia);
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

const ESTADO_CANVAS_COLAB = {
  trabalhando: 'rodando',
  esperando: 'esperando_permissao',
  enfileirado: 'esperando_permissao',
  erro: 'erro',
  travada: 'erro',
  concluido: 'livre',
  parou: 'dormindo',
};

function rotuloChipColaborador(col) {
  if (col.slug) return `@${col.slug}`;
  const nome = txt(col.nome).trim();
  if (nome && !ehNomeSoProvedor(nome, col.agente)) return nome;
  const assunto = txt(col.assunto).trim();
  if (assunto) return assunto;
  if (col.conversaId > 0) return `Subchat #${col.conversaId}`;
  return nome || txt(col.agente, 'Agente');
}

function chipColaborador(col, { ehPrincipal = false, aoAbrir = null } = {}) {
  garantirCssSimbolos();
  const est = normalizarEstadoMulti(col.estado);
  const estTxt = (est === 'concluido' && col.parecer && ROTULO_PARECER[col.parecer])
    ? ROTULO_PARECER[col.parecer]
    : (ROTULO_ESTADO_MULTI[est] || est);
  const rotulo = rotuloChipColaborador(col);
  const quem = col.nome && col.slug && limparSlug(col.nome) !== col.slug
    ? `${col.nome} (@${col.slug})`
    : rotulo;
  const papelTxt = ehPrincipal
    ? 'Principal'
    : (col.papel === 'revisor' ? 'Revisor' : '');
  const assuntoDica = col.assunto && col.assunto !== rotulo ? col.assunto : '';
  const dica = [
    papelTxt ? `${papelTxt}: ${quem}` : quem,
    estTxt,
    assuntoDica,
  ].filter(Boolean).join(' · ');
  const avEl = col.slug
    ? h('span.n3a-colab-av', { 'aria-hidden': 'true' },
      criarAvatarEspecialista(col.slug, ESTADO_CANVAS_COLAB[est] || 'livre', 'xs', col.aparencia, { animar: false, semSelo: true }))
    : null;
  const simEl = col.agente
    ? h('span.n3a-colab-sim', { 'aria-hidden': 'true' }, simboloAgente(col.agente, { tamanho: 16 }))
    : null;
  const filhos = [
    h(`span.led.${CLASSE_LED_MULTI[est] || 'estado-dormindo'}`, { 'aria-hidden': 'true' }),
    avEl,
    simEl,
    ehPrincipal ? h('span.n3a-colab-papel', 'Principal:') : (papelTxt ? h('span.n3a-colab-papel', `${papelTxt}:`) : null),
    (() => {
      const sp = h('span.n3a-colab-nome');
      revelarEm(sp, rotulo);
      return sp;
    })(),
    h('span.n3a-colab-est', estTxt),
  ];
  if (col.sessao) {
    const bt = h(`button.n3a-colab-chip${ehPrincipal ? '.principal' : ''}.${est}`, {
      type: 'button',
      'data-acao': 'abrir-colaborador',
      'data-abrir-sessao': col.sessao,
      'data-colab-slug': col.slug || '',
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
  return h(`span.n3a-colab-chip${ehPrincipal ? '.principal' : ''}.${est}`, {
    'data-colab-slug': col.slug || '',
    title: dica,
  }, filhos);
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
  const maxVis = Math.max(1, limite);
  const contLista = h('div.n3a-colabs-lista');
  let expandido = false;

  const desenhar = () => {
    const vis = expandido ? lista : lista.slice(0, maxVis);
    const resto = lista.length - vis.length;
    const chips = [];
    if (principal) chips.push(chipColaborador(principal, { ehPrincipal: true, aoAbrir }));
    for (const col of vis) chips.push(chipColaborador(col, { ehPrincipal: false, aoAbrir }));
    if (resto > 0) {
      const btMais = h('button.n3a-colab-chip.mais', {
        type: 'button',
        'data-acao': 'colabs-mais',
        'aria-expanded': 'false',
        'aria-label': `Ver mais ${resto} ${resto === 1 ? 'agente' : 'agentes'}`,
      }, `+${resto}`);
      btMais.addEventListener('click', (e) => {
        if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
        if (typeof aoExpandir === 'function') {
          aoExpandir(btMais, e);
        } else {
          expandido = true;
          desenhar();
        }
      });
      chips.push(btMais);
    } else if (expandido && lista.length > maxVis) {
      const btMenos = h('button.n3a-colab-chip.mais', {
        type: 'button',
        'data-acao': 'colabs-menos',
        'aria-expanded': 'true',
        'aria-label': 'Mostrar menos agentes',
      }, 'Mostrar menos');
      btMenos.addEventListener('click', (e) => {
        if (e && typeof e.stopPropagation === 'function') e.stopPropagation();
        expandido = false;
        desenhar();
      });
      chips.push(btMenos);
    }
    limpar(contLista, chips);
  };

  desenhar();
  return h('div.n3a-colabs-bar', { 'data-n3a-colabs': '1', role: 'group', 'aria-label': rotulo },
    h('span.n3a-colabs-rot', rotulo),
    contLista);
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
