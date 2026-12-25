// Modo Mesa do Chefe · motor puro (sem DOM): limpeza de texto para fala, roteiro falado,
// montagem/deduplicação da fila (dúvidas, concluídos e opcionais) e interpretação determinística
// da fala da pessoa para responder dúvida, chat, marcar conferido ou mandar pra Caixa.
// CSP C-8 / TW-16: 0 bytes na Faixa 1, sem eval, sem console.*, sem localStorage.

import { txt } from '../util.js';

export const ESCOPOS_MESA = Object.freeze({
  DUVIDAS_CONCLUIDOS: 'duvidas_concluidos',
  COM_ESPERANDO_OK: 'com_esperando_ok',
  TUDO_PORTI: 'tudo_porti',
});

const NUMEROS_PT = new Map([
  ['1', 1], ['um', 1], ['uma', 1], ['primeiro', 1], ['primeira', 1],
  ['2', 2], ['dois', 2], ['duas', 2], ['segundo', 2], ['segunda', 2],
  ['3', 3], ['tres', 3], ['terceiro', 3], ['terceira', 3],
  ['4', 4], ['quatro', 4], ['quarto', 4], ['quarta', 4],
  ['5', 5], ['cinco', 5], ['quinto', 5], ['quinta', 5],
  ['6', 6], ['seis', 6], ['sexto', 6], ['sexta', 6],
  ['7', 7], ['sete', 7], ['setimo', 7], ['setima', 7],
  ['8', 8], ['oito', 8], ['oitavo', 8], ['oitava', 8],
  ['9', 9], ['nove', 9], ['nono', 9], ['nona', 9],
  ['10', 10], ['dez', 10], ['decimo', 10], ['decima', 10],
  ['11', 11], ['onze', 11], ['decimo primeiro', 11], ['decima primeira', 11],
  ['12', 12], ['doze', 12], ['decimo segundo', 12], ['decima segunda', 12],
]);

const COMANDOS_REPETIR = new Set([
  'repetir', 'repita', 'repete', 'fala de novo', 'fale de novo', 'ler de novo', 'leia de novo',
  'ouvir de novo', 'nao entendi', 'pode repetir', 'repita por favor', 'repete por favor',
]);

const COMANDOS_PULAR = new Set([
  'pular', 'pula', 'pule', 'proximo', 'proxima', 'passar', 'passa', 'depois', 'agora nao',
  'deixa pra depois', 'deixar pra depois', 'vai pro proximo', 'pode pular', 'avancar', 'avanca',
]);

const COMANDOS_PAUSAR = new Set([
  'pausar', 'pausa', 'pause', 'parar', 'para', 'silencio', 'espera ai', 'calma', 'segura',
]);

const COMANDOS_CONFERIR = new Set([
  'ok', 'okay', 'conferido', 'conferir', 'marcar conferido', 'marcar como conferido',
  'beleza', 'blz', 'valeu', 'show', 'fechou', 'certo', 'ta bom', 'esta bom', 'tudo certo',
  'pode fechar', 'visto', 'marcar visto', 'perfeito', 'otimo', 'massa', 'entendido',
  'entendi', 'ciente', 'combinado', 'excelente', 'joia', 'maravilha', 'boa', 'obrigado', 'obrigada',
]);

const PREFIXOS_CAIXA = [
  /^(?:mandar?|enviar?|jogar?|colocar?|anotar?|criar?|abrir?)\s+(?:pra|para|na)\s+(?:a\s+)?caixa\s*[:,-]?\s+/i,
  /^(?:pra|para)\s+(?:a\s+)?caixa\s*[:,-]?\s+/i,
  /^caixa\s*[:,-]\s*/i,
  /^caixa\s+/i,
  /^(?:novo\s+pedido|nova\s+tarefa|pedido\s+novo|tarefa\s+nova)\s*[:,-]?\s+/i,
];

/** Remove acentos, baixa caixa e normaliza espaços/pontuação nas pontas para comparação estável. */
export function normalizarFala(valor) {
  return String(valor || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[!?.,;:…"'`()[\]{}]+/g, ' ')
    .replace(/\s+/g, ' ')
    .trim();
}

/**
 * Converte markdown/texto técnico em prosa curta e natural para leitura em voz alta:
 * remove blocos de código, links crus, hashes hex longos e caminhos verbosos.
 */
export function limparTextoParaFala(texto, maxChars = 900) {
  let s = String(texto || '');
  if (!s.trim()) return '';
  // Blocos de código cercados não se leem em voz alta
  s = s.replace(/```[\s\S]*?```/g, ' ');
  // Links markdown [rotulo](url) -> rotulo
  s = s.replace(/\[([^\]]+)\]\((?:[^)]+)\)/g, '$1');
  // Imagens markdown ![alt](url) -> alt ou vazio
  s = s.replace(/!\[([^\]]*)\]\((?:[^)]+)\)/g, '$1');
  // URLs cruas
  s = s.replace(/https?:\/\/[^\s)]+/gi, 'link');
  // Caminhos longos do tipo /a/b/c/arquivo.js -> arquivo.js
  s = s.replace(/(?:\/[A-Za-z0-9._-]+){3,}/g, (m) => {
    const partes = m.split('/').filter(Boolean);
    return partes[partes.length - 1] || '';
  });
  // Hashes/SHAs hex longos (10+ hex) não ajudam na fala
  s = s.replace(/\b[0-9a-f]{10,64}\b/gi, '');
  // Marcações markdown (títulos, listas, negrito, itálico, código inline, tabelas)
  s = s.replace(/^#{1,6}\s+/gm, '');
  s = s.replace(/^\s*[-*•]\s+/gm, '');
  s = s.replace(/^\s*\|?[-:|\s]{3,}\|?\s*$/gm, ' ');
  s = s.replace(/\|/g, ', ');
  s = s.replace(/[`*_~]+/g, '');
  // Normaliza separadores visuais comuns nos cartões do CorpPane
  s = s.replace(/\s*·\s*/g, ', ');
  s = s.replace(/\s*—\s*/g, ', ');
  s = s.replace(/\s*→\s*/g, ' para ');
  s = s.replace(/\r/g, '\n');
  s = s.replace(/\n{2,}/g, '. ');
  s = s.replace(/\n+/g, '. ');
  s = s.replace(/\s+([.,;:!?])/g, '$1');
  s = s.replace(/([.,;:!?]){2,}/g, '$1');
  s = s.replace(/\s+/g, ' ').trim();

  const lim = Math.max(80, Number(maxChars) || 900);
  if (s.length <= lim) return s;
  const fatia = s.slice(0, lim);
  const fimFrase = Math.max(fatia.lastIndexOf('. '), fatia.lastIndexOf('! '), fatia.lastIndexOf('? '));
  if (fimFrase >= Math.floor(lim * 0.45)) return fatia.slice(0, fimFrase + 1).trim();
  const esp = fatia.lastIndexOf(' ');
  return `${(esp > 40 ? fatia.slice(0, esp) : fatia).trim()}…`;
}

function normalizarTsMs(v) {
  if (typeof v === 'number' && Number.isFinite(v) && v > 0) return v < 1e11 ? v * 1000 : v;
  if (typeof v === 'string' && v.trim()) {
    const t = v.trim();
    if (/^\d+(?:\.\d+)?$/.test(t)) {
      const n = Number(t);
      return Number.isFinite(n) && n > 0 ? (n < 1e11 ? n * 1000 : n) : 0;
    }
    const p = Date.parse(t);
    return Number.isFinite(p) ? p : 0;
  }
  return 0;
}

function mapaFuncionarios(lista) {
  const mapa = new Map();
  for (const f of Array.isArray(lista) ? lista : []) {
    if (!f || typeof f !== 'object') continue;
    const sl = txt(f.slug || f.identificador).replace(/^@/, '').toLowerCase();
    if (sl) mapa.set(sl, f);
  }
  return mapa;
}

function resolverAgenteInfo({ slugBruto, nomeBruto, agenteBruto, modeloBruto, mapaFunc }) {
  const slug = txt(slugBruto).replace(/^@/, '').trim();
  const func = slug ? mapaFunc.get(slug.toLowerCase()) : null;
  const nome = txt((func && func.nome) || nomeBruto || (slug ? `@${slug}` : '') || agenteBruto, 'Agente');
  const cargo = txt(func && (func.cargo || func.especialidade));
  return {
    slug: slug || txt(agenteBruto, 'agente'),
    nome,
    cargo,
    agente: txt(agenteBruto),
    modelo: txt(modeloBruto),
  };
}

function normalizarOpcoes(lista) {
  if (!Array.isArray(lista)) return [];
  const out = [];
  for (let i = 0; i < lista.length && out.length < 12; i++) {
    const o = lista[i];
    if (typeof o === 'string') {
      const limpo = o.trim();
      if (limpo) out.push({ id: limpo, rotulo: limpo, indice: out.length + 1 });
    } else if (o && typeof o === 'object') {
      const id = txt(o.id || o.rotulo).trim();
      const rotulo = txt(o.rotulo || o.id).trim();
      if (id && rotulo) out.push({ id, rotulo, indice: out.length + 1 });
    }
  }
  return out;
}

function resolverSessaoParaConversa(conversaId, sessaoDireta, sessoesLista, conversasOrq) {
  if (typeof sessaoDireta === 'string' && sessaoDireta.trim()) return sessaoDireta.trim();
  const cid = conversaId !== undefined && conversaId !== null ? String(conversaId).trim() : '';
  if (!cid || cid === '0') return '';
  for (const s of sessoesLista) {
    if (!s) continue;
    if (String(s.sessao || '') === cid) return String(s.sessao);
    const orqCid = s.orq && s.orq.conversa_id !== undefined && s.orq.conversa_id !== null
      ? String(s.orq.conversa_id)
      : '';
    if (orqCid && orqCid === cid && s.sessao) return String(s.sessao);
  }
  for (const c of conversasOrq) {
    if (c && String(c.id) === cid && typeof c.sessao === 'string' && c.sessao.trim()) {
      return c.sessao.trim();
    }
  }
  return '';
}

/**
 * Monta a fila unificada do Modo Mesa do Chefe a partir dos dados já carregados no CorpPane.
 * Retorna `{ itens, contagens: { duvidas, concluidos, esperandoOk, subir, envios } }`.
 */
export function coletarFilaMesa({
  duvidasV1 = [],
  orqEstado = null,
  sessoes = [],
  funcionarios = [],
  enviosV1 = [],
  escopo = ESCOPOS_MESA.DUVIDAS_CONCLUIDOS,
  tratados = new Set(),
  pulados = new Set(),
} = {}) {
  const mapaFunc = mapaFuncionarios(funcionarios);
  const sessoesLista = sessoes instanceof Map
    ? [...sessoes.values()].filter(Boolean)
    : (Array.isArray(sessoes) ? sessoes.filter(Boolean) : []);
  const conversasOrq = orqEstado && Array.isArray(orqEstado.conversas) ? orqEstado.conversas.filter(Boolean) : [];
  const entregasOrq = orqEstado && Array.isArray(orqEstado.entregas) ? orqEstado.entregas.filter(Boolean) : [];
  const duvidasOrq = orqEstado && Array.isArray(orqEstado.duvidas) ? orqEstado.duvidas.filter(Boolean) : [];

  const convPorId = new Map();
  for (const c of conversasOrq) {
    if (c && c.id !== undefined && c.id !== null) convPorId.set(String(c.id), c);
  }

  const duvidas = [];
  const duvidasVistas = new Set();

  // 1) Dúvidas do núcleo v1 (preferenciais por trazerem resumo S-24 e opcoes estruturadas)
  for (const d of Array.isArray(duvidasV1) ? duvidasV1 : []) {
    if (!d || d.respondida || (d.estado && d.estado !== 'aberta')) continue;
    const id = String(d.id ?? '').trim();
    if (!id) continue;
    const chave = `duvida:${id}`;
    if (tratados.has(chave) || duvidasVistas.has(id)) continue;
    duvidasVistas.add(id);
    const conv = d.conversa_id !== undefined && d.conversa_id !== null ? convPorId.get(String(d.conversa_id)) : null;
    const info = resolverAgenteInfo({
      slugBruto: d.funcionario || d.funcionario_slug || (conv && conv.funcionario) || d.origem || d.agente,
      nomeBruto: d.funcionario_nome || (conv && conv.funcionario_nome),
      agenteBruto: d.agente || (conv && conv.agente),
      modeloBruto: d.modelo || (conv && conv.modelo),
      mapaFunc,
    });
    const sessao = resolverSessaoParaConversa(d.conversa_id, d.sessao, sessoesLista, conversasOrq);
    duvidas.push({
      chave,
      tipo: 'duvida',
      origemApi: 'v1',
      id,
      conversaId: d.conversa_id !== undefined && d.conversa_id !== null ? String(d.conversa_id) : '',
      sessao,
      area: txt(d.area || (conv && conv.area)),
      titulo: txt(d.titulo || (conv && conv.titulo), 'Dúvida pendente'),
      corpo: txt(d.pergunta || d.titulo),
      contexto: txt(d.contexto),
      opcoes: normalizarOpcoes(d.opcoes),
      resumoS24: typeof d.resumo === 'string' ? d.resumo : null,
      vistoAteEventoId: typeof d.visto_ate_evento_id === 'string' ? d.visto_ate_evento_id : null,
      criadoEm: normalizarTsMs(d.criada_em || d.criado_em),
      pulado: pulados.has(chave),
      ...info,
    });
  }

  // 1b) Dúvidas do legado /api/orq/estado que não vieram no v1
  for (const d of duvidasOrq) {
    if (!d || d.respondida || d.respondida_em || (d.estado && d.estado !== 'aberta')) continue;
    const id = String(d.id ?? '').trim();
    if (!id || duvidasVistas.has(id)) continue;
    const chave = `duvida:${id}`;
    if (tratados.has(chave)) continue;
    duvidasVistas.add(id);
    const conv = d.conversa_id !== undefined && d.conversa_id !== null ? convPorId.get(String(d.conversa_id)) : null;
    const info = resolverAgenteInfo({
      slugBruto: d.funcionario || (conv && conv.funcionario) || d.origem,
      nomeBruto: d.funcionario_nome || (conv && conv.funcionario_nome),
      agenteBruto: d.agente || (conv && conv.agente),
      modeloBruto: d.modelo || (conv && conv.modelo),
      mapaFunc,
    });
    const sessao = resolverSessaoParaConversa(d.conversa_id, d.sessao, sessoesLista, conversasOrq);
    duvidas.push({
      chave,
      tipo: 'duvida',
      origemApi: 'orq',
      id,
      conversaId: d.conversa_id !== undefined && d.conversa_id !== null ? String(d.conversa_id) : '',
      sessao,
      area: txt(d.area || (conv && conv.area)),
      titulo: txt(d.titulo || (conv && conv.titulo), 'Dúvida pendente'),
      corpo: txt(d.pergunta || d.titulo),
      contexto: txt(d.contexto),
      opcoes: normalizarOpcoes(d.opcoes),
      resumoS24: typeof d.resumo === 'string' ? d.resumo : null,
      vistoAteEventoId: null,
      criadoEm: normalizarTsMs(d.criada_em || d.criado_em),
      pulado: pulados.has(chave),
      ...info,
    });
  }

  // 2) Trabalhos concluídos para conferir (conversas com conferir === true)
  const concluidos = [];
  const concluidosVistos = new Set();
  for (const c of conversasOrq) {
    if (!c || c.arquivada) continue;
    const ehConferir = Boolean(c.conferir);
    if (!ehConferir) continue;
    const cid = String(c.id ?? '').trim();
    if (!cid || concluidosVistos.has(cid)) continue;
    const chave = `concluido:${cid}`;
    if (tratados.has(chave)) continue;
    concluidosVistos.add(cid);
    const info = resolverAgenteInfo({
      slugBruto: c.funcionario || c.funcionario_slug || c.agente,
      nomeBruto: c.funcionario_nome,
      agenteBruto: c.agente,
      modeloBruto: c.modelo,
      mapaFunc,
    });
    const sessao = resolverSessaoParaConversa(cid, c.sessao, sessoesLista, conversasOrq);
    concluidos.push({
      chave,
      tipo: 'concluido',
      origemApi: 'orq',
      id: cid,
      conversaId: cid,
      sessao,
      area: txt(c.area),
      titulo: txt(c.titulo, 'Trabalho concluído'),
      corpo: txt(c.resumo || c.ultimo_resumo || c.titulo),
      contexto: '',
      opcoes: [],
      criadoEm: normalizarTsMs(c.atualizado_em || c.concluida_em || c.criado_em),
      pulado: pulados.has(chave),
      ...info,
    });
  }

  // 3) Sessões esperando ok / paradas em Por ti (opcional, conforme escopo)
  const esperandoOk = [];
  const convComDuvida = new Set(duvidas.map((d) => d.conversaId).filter(Boolean));
  const convComEntregaPronta = new Set(
    entregasOrq
      .filter((e) => e && e.estado === 'pronta' && e.conversa_id !== undefined && e.conversa_id !== null)
      .map((e) => String(e.conversa_id)),
  );
  for (const c of conversasOrq) {
    if (!c || c.arquivada || c.conferir) continue;
    const cid = String(c.id ?? '').trim();
    if (!cid || convComDuvida.has(cid) || convComEntregaPronta.has(cid)) continue;
    const espOk = typeof c.esperando_ok === 'boolean'
      ? c.esperando_ok
      : (c.situacao === 'esperando' || c.situacao === 'parou');
    if (!espOk) continue;
    const chave = `esperando:${cid}`;
    if (tratados.has(chave)) continue;
    const info = resolverAgenteInfo({
      slugBruto: c.funcionario || c.funcionario_slug || c.agente,
      nomeBruto: c.funcionario_nome,
      agenteBruto: c.agente,
      modeloBruto: c.modelo,
      mapaFunc,
    });
    const sessao = resolverSessaoParaConversa(cid, c.sessao, sessoesLista, conversasOrq);
    esperandoOk.push({
      chave,
      tipo: 'esperando_ok',
      origemApi: 'orq',
      id: cid,
      conversaId: cid,
      sessao,
      area: txt(c.area),
      titulo: txt(c.titulo, 'Aguardando resposta'),
      corpo: txt(c.espera || c.resumo || c.titulo),
      contexto: txt(c.resumo && c.espera && c.resumo !== c.espera ? c.resumo : ''),
      opcoes: [],
      criadoEm: normalizarTsMs(c.atualizado_em || c.criado_em),
      pulado: pulados.has(chave),
      ...info,
    });
  }

  // 4) Subir e Envios (nunca aprovados por voz; entram só como aviso quando escopo === TUDO_PORTI)
  const entregasProntas = entregasOrq.filter((e) => e && e.estado === 'pronta');
  const enviosPendentes = (Array.isArray(enviosV1) ? enviosV1 : [])
    .filter((ev) => ev && (!ev.situacao || ev.situacao === 'pendente'));

  const avisosCriticos = [];
  if (escopo === ESCOPOS_MESA.TUDO_PORTI) {
    for (const e of entregasProntas) {
      const id = String(e.id ?? '').trim();
      if (!id) continue;
      const chave = `aviso_subir:${id}`;
      if (tratados.has(chave)) continue;
      avisosCriticos.push({
        chave,
        tipo: 'aviso_subir',
        origemApi: 'orq',
        id,
        conversaId: e.conversa_id !== undefined && e.conversa_id !== null ? String(e.conversa_id) : '',
        sessao: resolverSessaoParaConversa(e.conversa_id, e.sessao, sessoesLista, conversasOrq),
        area: txt(e.produto || e.repo),
        titulo: txt(e.produto || e.repo, 'Entrega pronta na aba Subir'),
        corpo: txt(e.muda || e.branch, 'Entrega aguardando aprovação na aba Subir.'),
        contexto: '',
        opcoes: [],
        criadoEm: normalizarTsMs(e.criado_em || e.atualizado_em),
        pulado: pulados.has(chave),
        somenteClique: true,
        slug: 'subir',
        nome: 'Aba Subir',
        cargo: 'Aprovação exige clique',
        agente: '',
        modelo: '',
      });
    }
    for (const ev of enviosPendentes) {
      const id = String(ev.id ?? '').trim();
      if (!id) continue;
      const chave = `aviso_envio:${id}`;
      if (tratados.has(chave)) continue;
      avisosCriticos.push({
        chave,
        tipo: 'aviso_envio',
        origemApi: 'v1',
        id,
        conversaId: ev.conversa_id !== undefined && ev.conversa_id !== null ? String(ev.conversa_id) : '',
        sessao: resolverSessaoParaConversa(ev.conversa_id, ev.sessao, sessoesLista, conversasOrq),
        area: txt(ev.area || ev.canal),
        titulo: txt(ev.titulo || ev.acao, 'Envio externo aguardando confirmação'),
        corpo: txt(ev.previa || ev.destino || ev.acao, 'Confirme ou cancele este envio na aba Por ti.'),
        contexto: '',
        opcoes: [],
        criadoEm: normalizarTsMs(ev.criado_em),
        pulado: pulados.has(chave),
        somenteClique: true,
        slug: txt(ev.agente, 'envio'),
        nome: txt(ev.canal || 'Envio externo'),
        cargo: 'Confirmação exige clique',
        agente: txt(ev.agente),
        modelo: '',
      });
    }
  }

  const ordenarGrupo = (arr) => [...arr].sort((a, b) => {
    if (a.pulado !== b.pulado) return a.pulado ? 1 : -1;
    return b.criadoEm - a.criadoEm;
  });

  const itens = [
    ...ordenarGrupo(duvidas),
    ...(escopo === ESCOPOS_MESA.COM_ESPERANDO_OK || escopo === ESCOPOS_MESA.TUDO_PORTI
      ? ordenarGrupo(esperandoOk)
      : []),
    ...ordenarGrupo(concluidos),
    ...ordenarGrupo(avisosCriticos),
  ];

  return {
    itens,
    contagens: {
      duvidas: duvidas.length,
      concluidos: concluidos.length,
      esperandoOk: esperandoOk.length,
      subir: entregasProntas.length,
      envios: enviosPendentes.length,
    },
  };
}

/** Monta o texto falado para um item da Mesa do Chefe (curto, claro, sem markdown cru). */
export function montarRoteiroFalado(item) {
  if (!item || typeof item !== 'object') return '';
  const quem = txt(item.nome, 'Um agente').replace(/^@/, '');
  const titulo = limparTextoParaFala(item.titulo, 140);
  const corpo = limparTextoParaFala(item.corpo, 620);

  if (item.tipo === 'duvida') {
    const cab = titulo && normalizarFala(corpo).indexOf(normalizarFala(titulo).slice(0, 24)) < 0
      ? `${quem} tem uma dúvida sobre ${titulo}. ${corpo}`
      : `${quem} tem uma dúvida. ${corpo || titulo}`;
    if (Array.isArray(item.opcoes) && item.opcoes.length > 0) {
      const opsTxt = item.opcoes
        .slice(0, 6)
        .map((o, i) => `opção ${i + 1}, ${limparTextoParaFala(o.rotulo, 90)}`)
        .join('; ');
      return `${cab} As opções são: ${opsTxt}.`;
    }
    return cab;
  }

  if (item.tipo === 'concluido') {
    const corpoDif = corpo && normalizarFala(corpo) !== normalizarFala(titulo) ? ` ${corpo}` : '';
    return `${quem} concluiu ${titulo}.${corpoDif}`;
  }

  if (item.tipo === 'esperando_ok') {
    const corpoDif = corpo && normalizarFala(corpo) !== normalizarFala(titulo) ? ` ${corpo}` : '';
    return `${quem} está aguardando tua resposta em ${titulo}.${corpoDif}`;
  }

  if (item.tipo === 'aviso_subir') {
    return `Aviso da aba Subir: ${titulo} está pronto para subir. ${corpo}. Aprovação de subida exige clique na tela.`;
  }

  if (item.tipo === 'aviso_envio') {
    return `Aviso de envio externo: ${titulo}. Confirmação de envio exige clique na tela.`;
  }

  return `${quem}: ${corpo || titulo}`;
}

/** Frase de fechamento quando a fila termina (incluindo contagem de Subir/Envios se houver). */
export function montarResumoEncerramento(contagens) {
  const c = contagens && typeof contagens === 'object' ? contagens : {};
  const partes = [];
  if (c.subir > 0) {
    partes.push(`${c.subir} ${c.subir === 1 ? 'entrega pronta na aba Subir' : 'entregas prontas na aba Subir'}`);
  }
  if (c.envios > 0) {
    partes.push(`${c.envios} ${c.envios === 1 ? 'envio externo aguardando clique' : 'envios externos aguardando clique'}`);
  }
  if (!partes.length) return 'Fila encerrada. Tudo o que você falar agora vai direto para a Caixa.';
  return `Fila encerrada. Você ainda tem ${partes.join(' e ')}, que exigem clique na tela. O que falar agora vai para a Caixa.`;
}

function tentarExtrairOpcaoDuvida(norm, opcoes) {
  if (!Array.isArray(opcoes) || !opcoes.length) return null;
  // 1) Referência explícita por número/ordinal: "opção 2", "a segunda", "vai na 1", "escolho a 3", "2"
  const padroes = [
    /^(?:a\s+|o\s+)?(?:opcao|alternativa|numero|item)\s+([a-z0-9]+(?:\s+[a-z]+)?)$/,
    /^(?:vai\s+na|vai\s+de|escolho\s+a?|fico\s+com\s+a?|pode\s+ser\s+a?|manda\s+a?|seleciona\s+a?)\s+(?:opcao\s+|numero\s+)?([a-z0-9]+(?:\s+[a-z]+)?)$/,
    /^(?:a\s+|o\s+)?(primeira?|segunda?|terceira?|quarta?|quinta?|sexta?|setima?|oitava?|nona?|decima?|um|uma|dois|duas|tres|quatro|cinco|seis|sete|oito|nove|dez|\d{1,2})(?:\s+opcao)?$/,
  ];
  for (const re of padroes) {
    const m = re.exec(norm);
    if (!m) continue;
    const token = m[1].trim();
    const idx = NUMEROS_PT.get(token);
    if (idx && idx >= 1 && idx <= opcoes.length) return opcoes[idx - 1];
  }
  // 2) Match exato de rótulo curto (ex.: "sim", "nao", "aprovar")
  if (norm.length <= 48) {
    for (const op of opcoes) {
      const rNorm = normalizarFala(op.rotulo);
      if (rNorm && rNorm === norm) return op;
    }
  }
  return null;
}

/**
 * Classifica determinísticamente a fala transcrita no contexto do item atual na Mesa do Chefe.
 * Devolve `{ acao, texto, opcaoId?, opcaoRotulo?, rotuloDestino }`.
 */
export function interpretarFalaChefe(textoOriginal, itemAtual = null) {
  const original = String(textoOriginal || '').trim();
  if (!original) {
    return { acao: 'vazio', texto: '', rotuloDestino: 'Nada detectado' };
  }
  const norm = normalizarFala(original);

  // 1) Comandos universais de controle da Mesa
  if (itemAtual && COMANDOS_REPETIR.has(norm)) {
    return { acao: 'repetir', texto: original, rotuloDestino: 'Repetir leitura atual' };
  }
  if (itemAtual && COMANDOS_PULAR.has(norm)) {
    return { acao: 'pular', texto: original, rotuloDestino: 'Pular para o próximo' };
  }
  if (COMANDOS_PAUSAR.has(norm)) {
    return { acao: 'pausar', texto: original, rotuloDestino: 'Pausar Mesa do Chefe' };
  }

  // 2) Prefixo explícito para a Caixa (funciona mesmo com item aberto na mesa)
  for (const re of PREFIXOS_CAIXA) {
    const m = re.exec(original);
    if (m) {
      const resto = original.slice(m[0].length).trim();
      if (resto) {
        return { acao: 'caixa', texto: resto, rotuloDestino: 'Mandar pedido para a Caixa' };
      }
    }
  }

  // 3) Sem item aberto: tudo vai pra Caixa
  if (!itemAtual) {
    return { acao: 'caixa', texto: original, rotuloDestino: 'Mandar pedido para a Caixa' };
  }

  // 4) Itens somente-clique (Subir / Envio externo): nunca aprova por voz
  if (itemAtual.somenteClique) {
    return {
      acao: 'bloqueado_clique',
      texto: original,
      rotuloDestino: 'Aprovação exige clique (ou mandar pra Caixa)',
    };
  }

  // 5) Dúvida aberta
  if (itemAtual.tipo === 'duvida') {
    const op = tentarExtrairOpcaoDuvida(norm, itemAtual.opcoes);
    if (op) {
      return {
        acao: 'responder_duvida_opcao',
        texto: original,
        opcaoId: op.id,
        opcaoRotulo: op.rotulo,
        rotuloDestino: `Responder dúvida de ${itemAtual.nome} · opção ${op.indice}`,
      };
    }
    return {
      acao: 'responder_duvida_texto',
      texto: original,
      rotuloDestino: `Responder dúvida de ${itemAtual.nome}`,
    };
  }

  // 6) Trabalho concluído: confirmação curta marca conferido; fala substantiva vai pro chat do agente
  if (itemAtual.tipo === 'concluido') {
    if (COMANDOS_CONFERIR.has(norm)) {
      return {
        acao: 'conferir',
        texto: original,
        rotuloDestino: `Marcar concluído de ${itemAtual.nome} como conferido`,
      };
    }
    return {
      acao: 'responder_chat',
      texto: original,
      rotuloDestino: `Enviar resposta no chat de ${itemAtual.nome}`,
    };
  }

  // 7) Esperando ok / parada: vai como mensagem no chat daquele agente
  return {
    acao: 'responder_chat',
    texto: original,
    rotuloDestino: `Enviar resposta no chat de ${itemAtual.nome}`,
  };
}
