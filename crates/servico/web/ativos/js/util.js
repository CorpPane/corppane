// Rótulos e formatação (pt-BR). Tudo puro, sem DOM.

export const PRODUTO = 'CorpPane';

export const ROTULO_ESTADO = {
  rodando: 'Rodando',
  livre: 'Livre',
  esperando_permissao: 'Esperando permissão',
  dormindo: 'Dormindo',
  parada_no_limite: 'Parada no limite',
  erro: 'Erro',
  fechada: 'Fechada',
};
export const ROTULO_CONEXAO = {
  conectado: 'Conectado',
  desconectado: 'Desconectado',
  versao_incompativel: 'Versão incompatível',
  revogado: 'Revogado',
};
export const ROTULO_FERRAMENTA = { pendente: 'Pendente', rodando: 'Rodando', concluida: 'Concluída', falhou: 'Falhou' };
export const ROTULO_FIM = {
  fim: 'Turno concluído',
  cancelado: 'Turno cancelado',
  limite_de_tokens: 'Parou no limite de tokens',
  limite_de_passos: 'Parou no limite de passos',
  recusa: 'O agente recusou o pedido',
};
export const ROTULO_ORIGEM = { pessoa: 'pessoa', aplicativo: 'aplicativo', colega: 'colega', rotina: 'rotina' };
export const ROTULO_CLASSE_MODO = {
  pergunta_sempre: 'Pergunta sempre',
  aceita_edicoes: 'Aceita edições',
  planejamento: 'Planejamento',
  automatico: 'Automático',
  sem_permissao: 'Sem permissão',
  desconhecido: 'Desconhecido',
};
export const ROTULO_ENCERRADA = {
  respondida: 'Respondida',
  vencida: 'Prazo vencido',
  turno_cancelado: 'Turno cancelado',
  sessao_reiniciou: 'O agente reiniciou',
  teto_de_pedidos: 'Negada pelo teto de pedidos do turno',
};
export const ROTULO_SEM_EFEITO = {
  nao_encontrado: 'Pedido não encontrado.',
  sessao_diferente: 'O pedido não pertence a esta sessão.',
  turno_diferente: 'O pedido não pertence a este turno.',
  resumo_diferente: 'O conteúdo do pedido não confere com o original (resumo diferente).',
  turno_cancelado: 'O turno foi cancelado.',
  sessao_reiniciou: 'O processo do agente reiniciou.',
  vencida: 'O prazo do pedido venceu.',
  ja_respondida: 'Outra resposta já foi aceita.',
  opcao_invalida: 'Esta opção não vale para este pedido.',
  permitir_sempre_proibido: 'A política local deste nó proíbe "permitir sempre".',
  modo_aceita_edicoes_nao_permitido: 'A política local não permite o modo que aceita edições; "permitir sempre" não vale aqui.',
  teto_de_pedidos: 'O pedido foi negado pelo teto de pedidos do turno.',
};
// W-15: as três categorias de sem_efeito da revisão 4
export const MOTIVOS_TERMINAIS = ['vencida', 'turno_cancelado', 'sessao_reiniciou', 'ja_respondida', 'teto_de_pedidos', 'nao_encontrado'];
export const MOTIVOS_OPCAO_RECUSADA = ['permitir_sempre_proibido', 'modo_aceita_edicoes_nao_permitido', 'opcao_invalida'];
export const MOTIVOS_DIVERGENCIA = ['resumo_diferente', 'sessao_diferente', 'turno_diferente'];
// M-79: conjunto fechado de tipos de opção
export const TIPOS_OPCAO = ['permitir_uma_vez', 'permitir_sempre', 'negar_uma_vez', 'negar_sempre'];

export const ESTADOS_SESSAO = ['rodando', 'livre', 'esperando_permissao', 'dormindo', 'parada_no_limite', 'erro', 'fechada'];

/** Texto seguro para exibição: nunca "null", "undefined" nem "[object Object]". */
export function txt(v, padrao = '') {
  if (v === null || v === undefined) return padrao;
  if (typeof v === 'string') return v;
  if (typeof v === 'number' || typeof v === 'boolean') return String(v);
  return padrao;
}

// Leo: modelo curto na tela (o símbolo diz o agente), id inteiro na dica.
const NOMES_AG = { claude: 'Claude', codex: 'Codex', grok: 'Grok', opencode: 'opencode', antigravity: 'Antigravity', gemini: 'Gemini', deepseek: 'DeepSeek' };
export const nomeAgente = (a) => { const s = txt(a).trim(); return NOMES_AG[s.toLowerCase()] || s || 'Agente'; };
export function modeloCurto(a, mod) {
  const ag = txt(a).trim().toLowerCase();
  let m = txt(mod).trim();
  if (ag && '/.:'.includes(m.charAt(ag.length) || '_') && m.toLowerCase().startsWith(ag)) m = m.slice(ag.length + 1);
  m = m.split('/').pop();
  const l = m.toLowerCase();
  let r = l.match(/^(?:claude-)?(opus|sonnet|haiku|fable)(?:-(\d\d?(?:[-.]\d\d?)*))?(?:-\d{8})?(?:\[1m\])?$/);
  if (r) return r[1][0].toUpperCase() + r[1].slice(1) + (r[2] ? ` ${r[2].replace(/-/g, '.')}` : '');
  r = l.match(/^gemini-([\d.]+)-(.+)$/);
  if (!r) return m;
  const p = r[2].split('-');
  return p.every((x) => /^(flash|pro|lite|ultra|nano|mini|max|thinking|preview|exp)$/.test(x)) ? `${r[1]} ${p.join(' ')}` : p.join(' ');
}
export const rotuloAgenteModelo = (a, m) => ({ texto: modeloCurto(a, m) || nomeAgente(a), dica: [txt(a).trim(), txt(m).trim()].filter(Boolean).join(' · ') });

// TW-15 (rodada 005): formatadores Intl criados uma única vez no módulo.
// Os toLocale*String('pt-BR', …) montavam um formatador novo a cada chamada
// (centenas na abertura de uma sessão longa). A saída é idêntica.
export const FMT_NUMERO = new Intl.NumberFormat('pt-BR');
export const FMT_USD_2 = new Intl.NumberFormat('pt-BR', { minimumFractionDigits: 2, maximumFractionDigits: 2 });
export const FMT_USD_4 = new Intl.NumberFormat('pt-BR', { minimumFractionDigits: 4, maximumFractionDigits: 4 });
export const FMT_DATA = new Intl.DateTimeFormat('pt-BR');
export const FMT_HORA = new Intl.DateTimeFormat('pt-BR', { hour: '2-digit', minute: '2-digit' });
export const FMT_DATA_HORA = new Intl.DateTimeFormat('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });

export const ROTULO_ORIGEM_CUSTO = {
  informado: 'informado pelo agente',
  estimado: 'estimado pela tabela de preços',
  misto: 'informado + estimado',
  parcial: 'parcial (há turnos sem preço)',
  indisponivel: 'sem preço cadastrado',
  vazio: 'sem gasto',
};

export function tempoRelativo(hora, agora = Date.now()) {
  const t = Date.parse(hora);
  if (!Number.isFinite(t)) return '';
  const s = Math.round((agora - t) / 1000);
  if (s < 45) return 'agora';
  const m = Math.round(s / 60);
  if (m < 60) return `há ${m} min`;
  const hh = Math.round(m / 60);
  if (hh < 24) return `há ${hh} h`;
  const d = Math.round(hh / 24);
  if (d < 30) return `há ${d} d`;
  return FMT_DATA.format(t);
}

export function horaCurta(hora) {
  const t = Date.parse(hora);
  if (!Number.isFinite(t)) return '';
  return FMT_HORA.format(t);
}

export function dataHora(hora) {
  const t = Date.parse(hora);
  if (!Number.isFinite(t)) return '';
  return FMT_DATA_HORA.format(t);
}

/** Prazo legível (W-15 item 6). */
export function prazo(venceEm, agora = Date.now()) {
  const t = Date.parse(venceEm);
  if (!Number.isFinite(t)) return 'prazo desconhecido';
  const s = Math.floor((t - agora) / 1000);
  if (s <= 0) return 'prazo vencido';
  if (s < 60) return `vence em ${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `vence em ${m} min`;
  const h = Math.floor(m / 60);
  return `vence em ${h} h ${m % 60} min`;
}

export function bytes(n) {
  if (!Number.isFinite(n)) return '';
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1).replace('.', ',')} KiB`;
  if (n < 1024 ** 3) return `${(n / 1024 / 1024).toFixed(1).replace('.', ',')} MiB`;
  return `${(n / 1024 ** 3).toFixed(1).replace('.', ',')} GiB`;
}

export function milhar(n) {
  if (!Number.isFinite(n)) return '';
  return FMT_NUMERO.format(Math.round(n));
}

export function tokensCurto(n) {
  if (!Number.isFinite(n)) return '';
  if (n < 1000) return String(n);
  if (n < 1e6) return `${(n / 1000).toFixed(n < 10000 ? 1 : 0).replace('.', ',')} mil`;
  return `${(n / 1e6).toFixed(1).replace('.', ',')} mi`;
}

function casaDecimal(v) {
  return (v < 10 ? (Math.round(v * 10) / 10).toFixed(1) : String(Math.round(v))).replace('.', ',').replace(/,0$/, '');
}

/** Tokens do fim de turno: até 999 em número; depois "45 mil", "1,2 mil", "1,2 mi". */
export function tokensResumo(n) {
  if (!Number.isFinite(n) || n < 0) return '';
  const r = Math.round(n);
  // Uma chamada a FMT_NUMERO por divisor (TW-15 conta as formatações do lote montado).
  if (r < 1000) return FMT_NUMERO.format(r);
  const curto = (v) => (v < 10 ? Math.round(v * 10) / 10 : Math.round(v));
  const mil = curto(r / 1000);
  if (mil < 1000) return `${FMT_NUMERO.format(mil)} mil`;
  return `${FMT_NUMERO.format(curto(r / 1e6))} mi`;
}

/** Preço do fim de turno: sempre 2 casas; abaixo de 1 centavo, "<US$ 0,01". */
export function dolarTurno(usd, opcoes = {}) {
  const v = typeof usd === 'number' ? usd : Number(usd);
  if (!Number.isFinite(v) || v < 0) return '';
  if (v > 0 && v < 0.005) return '<US$ 0,01';
  return `${opcoes && opcoes.aproximado ? '~' : ''}US$ ${FMT_USD_2.format(v)}`;
}

/** `%` do semanal 20x: "<0,1%" abaixo de 0,1; vazio sem base (nunca "0%"). */
export function pctSemana(p) {
  const v = typeof p === 'number' ? p : (p === null || p === undefined || p === '' ? NaN : Number(p));
  if (!Number.isFinite(v) || v <= 0) return '';
  if (v < 0.1) return '<0,1%';
  return `${casaDecimal(v)}%`;
}

/** Formata valor em dólar (US$) no padrão pt-BR, com `~` quando estimado/parcial. */
export function dolar(usd, opcoes = {}) {
  const v = typeof usd === 'number' ? usd : Number(usd);
  if (!Number.isFinite(v) || v < 0) return '';
  const pref = opcoes && opcoes.aproximado ? '~' : '';
  if (v === 0) return `${pref}US$ 0,00`;
  if (v < 0.01) return `${pref}US$ ${FMT_USD_4.format(v)}`;
  return `${pref}US$ ${FMT_USD_2.format(v)}`;
}

export function rotuloOrigemCusto(origem) {
  return (typeof origem === 'string' && Object.hasOwn(ROTULO_ORIGEM_CUSTO, origem) && ROTULO_ORIGEM_CUSTO[origem]) || '';
}

export function custoAproximado(origem) {
  return origem === 'estimado' || origem === 'misto' || origem === 'parcial';
}

/**
 * Extrai os números efetivos de gasto (`total` quando há árvore de sessão, senão `proprio` ou o próprio objeto).
 * Devolve `null` quando não há tokens, custo nem turnos contabilizados.
 */
export function gastoEfetivo(gasto) {
  if (!gasto || typeof gasto !== 'object') return null;
  const n = (gasto.total && typeof gasto.total === 'object')
    ? gasto.total
    : (gasto.proprio && typeof gasto.proprio === 'object')
      ? gasto.proprio
      : gasto;
  const tk = Number(n.tokens_total) || 0;
  const micros = Number(n.custo_micros) || 0;
  const usd = Number(n.custo_usd) || 0;
  const turnos = Number(n.turnos) || 0;
  if (tk <= 0 && micros <= 0 && usd <= 0 && turnos <= 0) return null;
  return n;
}

/** `%` da semana de uma conta 20x: custo ÷ `semanal_20x.usd` que o servidor manda no `gasto`; vazio sem base. */
export function pctSemanaDe(gasto, base = gasto && gasto.semanal_20x) {
  const n = gastoEfetivo(gasto);
  const b = base && Number(base.usd);
  if (!n || !(b > 0) || n.origem_custo === 'indisponivel') return '';
  return pctSemana((Number.isFinite(Number(n.custo_usd)) ? Number(n.custo_usd) : (Number(n.custo_micros) || 0) / 1e6) / b * 100);
}

/** Resumo compacto para chips e cabeçalhos: `42,5 mil tok · US$ 0,18` (ou `~US$` / `sem preço`). */
export function textoGastoCurto(gasto, opcoes = {}) {
  const n = gastoEfetivo(gasto);
  if (!n) return opcoes && opcoes.mostrarZero ? '0 tok · US$ 0,00' : '';
  const partes = [];
  const tk = Number(n.tokens_total);
  if (Number.isFinite(tk) && tk > 0) partes.push(`${tokensCurto(tk)} tok`);
  const orig = txt(n.origem_custo);
  const usd = Number.isFinite(Number(n.custo_usd))
    ? Number(n.custo_usd)
    : Number.isFinite(Number(n.custo_micros))
      ? Number(n.custo_micros) / 1e6
      : NaN;
  if (orig === 'indisponivel') {
    partes.push('sem preço');
  } else if (Number.isFinite(usd) && (usd > 0 || orig === 'informado' || orig === 'estimado' || orig === 'misto' || orig === 'parcial')) {
    partes.push(dolar(usd, { aproximado: custoAproximado(orig) }));
  }
  const p = pctSemanaDe(gasto);
  if (p) partes.push(`${p} da semana (20x)`);
  if (!partes.length && opcoes && opcoes.mostrarZero) return '0 tok · US$ 0,00';
  return partes.join(' · ');
}

/** Descrição acessível (tooltip / aria-label) do gasto de uma sessão ou tarefa. */
export function dicaGasto(gasto) {
  const n = gastoEfetivo(gasto);
  if (!n) return 'Nenhum token ou custo registrado ainda';
  const partes = [];
  const tk = Number(n.tokens_total) || 0;
  if (tk > 0) {
    const det = [];
    if (Number(n.tokens_entrada) > 0) det.push(`${milhar(n.tokens_entrada)} entrada`);
    if (Number(n.tokens_saida) > 0) det.push(`${milhar(n.tokens_saida)} saída`);
    const cache = (Number(n.tokens_cache_lida) || 0) + (Number(n.tokens_cache_gravada) || 0);
    if (cache > 0) det.push(`${milhar(cache)} cache`);
    partes.push(det.length ? `${milhar(tk)} tokens (${det.join(', ')})` : `${milhar(tk)} tokens`);
  }
  const orig = txt(n.origem_custo);
  const usd = Number.isFinite(Number(n.custo_usd)) ? Number(n.custo_usd) : (Number(n.custo_micros) || 0) / 1e6;
  if (orig === 'indisponivel') {
    partes.push('custo indisponível (modelo sem preço)');
  } else if (Number.isFinite(usd) && (usd > 0 || orig === 'informado' || orig === 'estimado' || orig === 'misto' || orig === 'parcial')) {
    partes.push(dolar(usd, { aproximado: custoAproximado(orig) }));
    const rot = rotuloOrigemCusto(orig);
    if (rot) partes.push(rot);
  }
  const p = pctSemanaDe(gasto);
  if (p) partes.push(`equivale a ${p} da semana de uma conta 20x`);
  const deleg = gasto && Number.isFinite(Number(gasto.delegados_sessoes)) ? Number(gasto.delegados_sessoes) : 0;
  if (deleg > 0) partes.push(`inclui ${deleg} ${deleg === 1 ? 'subchat' : 'subchats'}`);
  return partes.join(' · ');
}

export function resumoPasta(pasta) {
  const p = txt(pasta);
  const partes = p.split(/[\\/]/).filter(Boolean);
  return partes.length ? partes.slice(-2).join('/') : p;
}

/** Impressão digital em grupos de 4 hex (S-13). Mantém o texto exato quando já agrupado. */
export function grupos4(hex) {
  const s = txt(hex);
  if (/^[0-9a-fA-F]{32}$/.test(s)) return s.match(/.{4}/g).join(' ');
  return s;
}

export function bytesUtf8(s) {
  return new TextEncoder().encode(String(s ?? '')).length;
}

export const LIMITE_TEXTO = 200000; // S-45
export const LIMITE_CORPO = 16 * 1024 * 1024; // S-45
