// Ações executáveis inline em dúvidas (subidas, lotes e entregas citadas no texto/opções).
// Clicar na opção da dúvida ou nos botões do bloco vinculado executa a operação real no servidor
// e só responde a dúvida depois que a execução confirma — nunca fecha a dúvida em falso.
// Carregado sob demanda (0 B na Faixa 1). CSP C-8 / Trusted Types: só h(), textContent e revelarEm.

import { h, botao, limpar } from '../dom.js';
import { chamar, novaChave, mensagemAmigavel, enc, ErroApi } from '../api.js';
import { avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { estado, emitir, ouvir, podeEscrever, podeMudarEmpresa } from '../estado.js';
import { txt } from '../util.js';
import { garantirCursorGlobal } from './n3a-duvida-permissoes.js';

const estadoLocalAcao = new Map();
let escutasLigadas = false;

function garantirEscutas() {
  if (escutasLigadas) return;
  escutasLigadas = true;
  ouvir('estado-limpo', () => estadoLocalAcao.clear());
  ouvir('area-trocada', () => estadoLocalAcao.clear());
}

const souPessoa = () => !estado.eu || !estado.eu.tipo_ator || estado.eu.tipo_ator === 'pessoa';

function normalizarAscii(s) {
  return txt(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();
}

function chaveItem(it) {
  return `${txt(it && it.tipo)}:${Number(it && it.id) || 0}`;
}

function estadoParaSelo(est) {
  switch (txt(est)) {
    case 'subindo': return { tom: 'marca', texto: 'Subindo' };
    case 'no_ar': return { tom: 'ok', texto: 'No ar' };
    case 'aprovada': return { tom: 'vez', texto: 'Aprovada' };
    case 'pronta': return { tom: 'vez', texto: 'Pronta' };
    case 'falhou': return { tom: 'erro', texto: 'Falhou' };
    case 'retirada': return { tom: 'neutro', texto: 'Retirada' };
    case 'expirado': return { tom: 'neutro', texto: 'Expirado' };
    case 'erro': return { tom: 'erro', texto: 'Erro' };
    default: return { tom: 'neutro', texto: txt(est, '—') };
  }
}

/**
 * Coleta as ações de subida vinculadas à dúvida `d` (`d.acoes_subidas` vindas do servidor),
 * mesclando o estado local já executado nesta sessão.
 */
export function coletarAcoesSubidasDaDuvida(d) {
  garantirEscutas();
  if (!d || typeof d !== 'object') return [];
  const bruto = Array.isArray(d.acoes_subidas) ? d.acoes_subidas : [];
  if (!bruto.length) return [];
  return bruto.filter((x) => x && x.tipo && Number(x.id) > 0).map((it) => {
    const loc = estadoLocalAcao.get(chaveItem(it));
    if (!loc) return it;
    return {
      ...it,
      estado: loc.estado || it.estado,
      lote: loc.loteId ?? it.lote,
      acoes: Array.isArray(loc.acoes) ? loc.acoes : [],
      _resumo: loc.resumo || '',
      _erro: loc.erro || '',
    };
  });
}

function itemTemAcao(it, nomes) {
  if (!it || it.pode_executar === false || it.nao_mexer || it.cautela) return false;
  const ac = Array.isArray(it.acoes) ? it.acoes : [];
  const lista = Array.isArray(nomes) ? nomes : [nomes];
  return lista.some((n) => ac.includes(n));
}

function textoOpcaoNegativa(norm) {
  return /\b(deixa|deixar|antes|investigar|nao\b|cancelar|manter|depois|aguardar|esperar|pausar|segurar)\b/.test(norm);
}

const RE_VERBO_PAUSAR_ROTINA = /\b(pausei|pausar|desliguei|desligar)\b/;
const RE_VERBO_LIGAR_ROTINA = /\b(liguei|ligar|retomei|retomar|reativei|reativar)\b/;
const RE_VERBO_ACAO_NAO_ROTINA = /\b(?:pausei|pausar|desliguei|desligar|liguei|ligar|retomei|retomar|reativei|reativar|atualizei|atualizar|troquei|trocar|mudei|mudar|alterei|alterar)(?:\s*\/\s*[a-z]+)?\s+(?:(?:so|apenas|todos?|todas?)\s+)?(?:(?:os?|as?|esses?|essas?|estes?|estas?|uns?|umas?)\s+)?(?:\d+\s+)?(?:workers?|bots?|cloudflare|wrangler|containers?|docker|apps?|servicos?|systemd|timers?|campanhas?|anuncios?|contas?|servidores?|prox(?:y|ies)|plugins?|sites?|webhooks?|filas?|entregas?|lotes?|deploys?|workflows?|daemons?|processos?)\b/;
const RE_ALVO_EXTERNO_OPCAO = /\b(workers?|cloudflare|wrangler|containers?|docker|campanhas?|anuncios?|systemd)\b/;
const RE_ESCOPO_ROTINA_OPCAO = /\b(rotina|rotinas|agenda|agendados|scripts?|so-[a-z0-9-]+)\b/;
const RE_SLUG_ALVO_DIRETO_OPCAO = /\b(?:pausei|pausar|desliguei|desligar|liguei|ligar|retomei|retomar|reativei|reativar)(?:\s*\/\s*[a-z]+)?\s+(?:(?:so|apenas)\s+)?(?:(?:o|a|os|as|esse|essa|este|esta)\s+)?`?([a-z][a-z0-9]*(?:-[a-z0-9]+)+)`?(?![./\\\w-])/gi;
const RE_SUFIXO_SLUG_NAO_ROTINA = /-(?:worker|bot|app|service|timer|api|mcp|site|proxy)$/;

function textoOpcaoNegativaRotina(norm) {
  if (/\b(deixa|deixar|mudei\s+de\s+ideia|nao\b|cancelar|antes|investigar|aguardar|esperar|segurar)\b/.test(norm)) {
    return true;
  }
  // Opção mista que exige trabalho de código, aprovação N3, remoção/aposentadoria ou deploy
  // além de alternar rotina não deve fingir execução completa em 1 clique (#103230, #103581).
  if (/\b(migrar|implementar|refatorar|reescrever|codar|aprovar|aprovei|recusar|recusei|aposentar|aposentei|descomissionar|excluir|deletar|remover|apagar|desinstalar|arquivar|deploy|deployar|publicar)\b/.test(norm)) {
    return true;
  }
  // "Manter como está" é negativa; "(manter só nos timers ...)" acompanhando
  // uma ação explícita de desligar/pausar/ligar não invalida a opção.
  const temAcaoExplicita = /\b(pausei|pausar|desliguei|desligar|liguei|ligar|retomei|retomar|reativei|reativar|atualiz|troqu|alter|aplicar)\b/.test(norm);
  if (/\bmanter\s+(?:como\s+esta|assim|por\s+enquanto|tudo\s+como\s+esta)\b/.test(norm)) {
    return true;
  }
  if (!temAcaoExplicita && /\bmanter\b/.test(norm)) {
    return true;
  }
  return false;
}

function acaoApontaParaNaoRotina(normOp) {
  // Verbo de alternar/editar seguido diretamente por recurso que não é rotina do CorpPane
  // (ex.: "pausar/aposentar o Worker amazon-cupom-bot", "desligar o container X").
  if (RE_VERBO_ACAO_NAO_ROTINA.test(normOp)) return true;
  // Opção que cita infraestrutura externa (Worker, Cloudflare, Docker, campanha, systemd)
  // sem citar explicitamente rotina/agenda/script não deve acionar rotinas da pergunta.
  if (RE_ALVO_EXTERNO_OPCAO.test(normOp) && !RE_ESCOPO_ROTINA_OPCAO.test(normOp)) return true;
  return false;
}

const RE_CRON_5 = /(?:^|[\s(`"':])((?:\*(?:\/[0-9]{1,2})?|[0-9]{1,2}(?:[-,/][0-9]{1,2})*)(?:\s+(?:\*(?:\/[0-9]{1,2})?|[0-9]{1,2}(?:[-,/][0-9]{1,2})*)){4})(?=$|[\s)`"',.;])/;

function extrairCronDe(texto) {
  const m = RE_CRON_5.exec(txt(texto));
  return m ? m[1].trim().replace(/\s+/g, ' ') : '';
}

function limparNomeRotina(s) {
  let v = txt(s).trim();
  for (let i = 0; i < 4; i++) {
    const ant = v;
    v = v
      .replace(/^[\s"'“”‘’«»`[{-]+/, '')
      .replace(/[\s"'“”‘’«»`\]}.,;:!?-]+$/, '')
      .trim();
    if (v.startsWith('(') && v.endsWith(')')) {
      v = v.slice(1, -1).trim();
    } else if (v.endsWith(')') && !v.includes('(')) {
      v = v.slice(0, -1).trim();
    }
    if (v === ant) break;
  }
  return v;
}

const SLUGS_NAO_ROTINA = new Set([
  'corppane-prod',
  'corppane-servico',
  'corppane-no',
  'dry-run',
  'read-only',
  'so-leitura',
  'artex-postgres-1',
  'securo-db-1',
  'vigia-backups',
]);

function ehSlugRotinaValido(raw) {
  const s = txt(raw).trim().toLowerCase();
  if (!s || s.length < 4 || s.length > 64) return false;
  if (!/^[a-z][a-z0-9]*(?:-[a-z0-9]+)+$/.test(s)) return false;
  if (SLUGS_NAO_ROTINA.has(s)) return false;
  if (s.startsWith('corppane-ops-') || s.startsWith('corppane-app-')) return false;
  if (/^\d{4}-\d{2}-\d{2}-/.test(s) || /^20\d{6}-/.test(s)) return false;
  return true;
}

const RE_PREFIXO_SLUG_NAO_ROTINA = /\b(?:branch|branches|repo|repositorio|worker|workers|bot|bots|servidor|servidores|host|hosts|container|containers|app|apps|timer|timers|service|unit|arquivo|arquivos|pasta|pastas|diretorio|tag|tags|pacote|pacotes)\s*[`"'«(]*\s*$/;

function slugPrecedidoPorNaoRotina(texto, indice) {
  if (!Number.isInteger(indice) || indice <= 0) return false;
  const antes = normalizarAscii(txt(texto).slice(Math.max(0, indice - 40), indice));
  return RE_PREFIXO_SLUG_NAO_ROTINA.test(antes);
}

function extrairSlugsCandidatosTexto(texto) {
  const vistos = new Set();
  const lista = [];
  const adicionar = (s) => {
    const k = txt(s).trim().toLowerCase();
    if (!ehSlugRotinaValido(k) || vistos.has(k)) return;
    vistos.add(k);
    lista.push(k);
  };
  const t = txt(texto);

  // 0. Loop explícito de `servico operar rotina pausar|ligar` (ex.: `for s in a b c; do ... rotina pausar ...`)
  const mLoop = /\bfor\s+\w+\s+in\s+([^\n;]{4,400});\s*do\b[^\n]*\brotina\s+(?:pausar|ligar)\b/i.exec(t);
  if (mLoop) {
    for (const tok of mLoop[1].matchAll(/(?<![./\\\w-])([a-z][a-z0-9]*(?:-[a-z0-9]+)+)(?![./\\\w-])/gi)) {
      adicionar(tok[1]);
    }
    if (lista.length) return lista;
  }

  // 1. Itens numerados ou em bullet (ex.: "1. **`backup-postgres-cruzado`** — ..." ou "backup-postgres-cruzado — ...")
  const linhas = t.split(/\r?\n/);
  const listados = [];
  for (const linha of linhas) {
    const m = /^\s*(?:\d+[.)]|[-*•])?\s*(?:\*\*|__)?`?([a-z][a-z0-9]*(?:-[a-z0-9]+)+)`?(?:\*\*|__)?\s*(?:[—–:-]|$)/i.exec(linha);
    if (m && ehSlugRotinaValido(m[1])) {
      const k = m[1].toLowerCase();
      if (!vistos.has(k)) {
        vistos.add(k);
        listados.push(k);
      }
    }
  }
  if (listados.length) return listados;

  // 2. Slugs explícitos `so-*` em qualquer posição (fora de caminhos/arquivos e fora de `branch so-...`)
  for (const m of t.matchAll(/(?<![./\\\w-])(so-[a-z0-9][a-z0-9_-]{2,60})(?![./\\\w-])/gi)) {
    if (slugPrecedidoPorNaoRotina(t, m.index)) continue;
    adicionar(m[1]);
  }
  // 3. Slugs em backticks que não são arquivos/paths/comandos nem nomes de branch/recurso externo
  for (const m of t.matchAll(/`([a-z][a-z0-9]*(?:-[a-z0-9]+)+)`/gi)) {
    if (slugPrecedidoPorNaoRotina(t, m.index)) continue;
    adicionar(m[1]);
  }
  // 4. Slugs entre parênteses (ex.: "(backup-postgres-cruzado e securo-backup)")
  for (const m of t.matchAll(/\(([^()\n]{3,140})\)/g)) {
    const baseIdx = (m.index || 0) + 1;
    for (const tok of m[1].matchAll(/(?<![./\\\w-])([a-z][a-z0-9]*(?:-[a-z0-9]+)+)(?![./\\\w-])/gi)) {
      if (slugPrecedidoPorNaoRotina(t, baseIdx + (tok.index || 0))) continue;
      adicionar(tok[1]);
    }
  }
  return lista;
}

function extrairRefsRotinasDe(pergunta, opTexto) {
  const slugsPerg = extrairSlugsCandidatosTexto(pergunta);
  const slugsPergSet = new Set(slugsPerg);

  // Primeiro: slugs citados explicitamente na própria opção (subconjunto específico,
  // ex.: "Desliguei só os 2 em alarme (backup-postgres-cruzado e securo-backup)").
  const slugsOp = [];
  const slugsDesconhecidosOp = [];
  const vistosOp = new Set();
  const opStr = txt(opTexto);
  for (const m of opStr.matchAll(/(?<![./\\\w-])([a-z][a-z0-9]*(?:-[a-z0-9]+)+)(?![./\\\w-])/gi)) {
    if (slugPrecedidoPorNaoRotina(opStr, m.index)) continue;
    const k = m[1].toLowerCase();
    if (!ehSlugRotinaValido(k) || vistosOp.has(k)) continue;
    // Se a pergunta lista slugs, aceita da opção os que estão na pergunta ou começam com `so-`
    // (evita pegar termos como "corppane-ops" ou nomes de exemplo).
    if (slugsPergSet.size === 0 || slugsPergSet.has(k) || k.startsWith('so-')) {
      vistosOp.add(k);
      slugsOp.push(k);
    } else {
      slugsDesconhecidosOp.push(k);
    }
  }
  if (slugsOp.length) {
    return slugsOp.map((slug) => ({ slug, nome: '' }));
  }

  // Se a opção nomeou explicitamente um slug fora das rotinas da pergunta (ex.: "Pausar amazon-cupom-bot")
  // como objeto direto do verbo ou com sufixo de recurso externo (-worker/-bot/-app/...),
  // nunca cair no fallback de agir sobre todas as rotinas citadas na pergunta (#103581).
  if (slugsDesconhecidosOp.length) {
    const normOp = normalizarAscii(opTexto);
    const alvosDiretos = new Set();
    for (const m of normOp.matchAll(RE_SLUG_ALVO_DIRETO_OPCAO)) {
      alvosDiretos.add(m[1].toLowerCase());
    }
    if (slugsDesconhecidosOp.some((k) => alvosDiretos.has(k) || RE_SUFIXO_SLUG_NAO_ROTINA.test(k))) {
      return [];
    }
  }

  if (slugsPerg.length) {
    return slugsPerg.map((slug) => ({ slug, nome: '' }));
  }

  const mNomeAspas = /(?:cartao|cartão|rotina|rotinas\s*[›>])\s*:?\s*["“”'‘’«»`]([^"“”'‘’«»`\n]{3,120})["“”'‘’«»`]/i.exec(txt(pergunta));
  const mNomeCaminho = /Rotinas\s*[›>]\s*([^\n(`]{3,80})/i.exec(txt(pergunta));
  const nome = limparNomeRotina((mNomeAspas && mNomeAspas[1]) || (mNomeCaminho && mNomeCaminho[1]) || '');
  return nome ? [{ slug: '', nome }] : [];
}

function resolverPlanoRotinaDuvida(d, opTexto) {
  const normOp = normalizarAscii(opTexto).trim();
  if (!normOp || textoOpcaoNegativaRotina(normOp) || acaoApontaParaNaoRotina(normOp)) return null;
  const pergunta = txt(d && (d.pergunta || d.texto || d.titulo));
  const normPerg = normalizarAscii(pergunta);
  const mencionaRotina = /\b(rotina|rotinas|agendados|agenda|cron|scripts?|so-[a-z0-9-]+)\b/.test(`${normPerg} ${normOp}`);
  if (!mencionaRotina) return null;

  const temPausar = RE_VERBO_PAUSAR_ROTINA.test(normOp);
  const temLigar = RE_VERBO_LIGAR_ROTINA.test(normOp);
  // Opção com ações opostas na mesma escolha (ex.: "Ligar X e pausar Y") não pode ser
  // reduzida a um único verbo sobre todos os alvos.
  if (temPausar && temLigar) return null;

  const refs = extrairRefsRotinasDe(pergunta, opTexto);
  if (!refs.length) return null;

  const cronOp = extrairCronDe(opTexto);
  const cronPerg = extrairCronDe(pergunta);
  const cron = cronOp || (/\b(atualiz|troqu|mud|apli|subi|alter|cron|executar|fazer)\b/.test(normOp) ? cronPerg : '');
  if (cron) {
    const mTeto = /\bteto_min\s*[:=]\s*([0-9]{1,4})\b/i.exec(pergunta);
    const teto_min = mTeto ? Number(mTeto[1]) : undefined;
    const fuso = /\bUTC\b/.test(`${opTexto} ${pergunta}`) ? 'UTC' : undefined;
    const { slug, nome } = refs[0];
    return {
      acao: 'rotina_editar',
      itens: [{ tipo: 'rotina', id: 0, slug, nome, cron, fuso, teto_min }],
    };
  }

  if (temPausar) {
    return {
      acao: 'rotina_pausar',
      itens: refs.map(({ slug, nome }) => ({ tipo: 'rotina', id: 0, slug, nome, ligada: false })),
    };
  }

  if (temLigar) {
    return {
      acao: 'rotina_ligar',
      itens: refs.map(({ slug, nome }) => ({ tipo: 'rotina', id: 0, slug, nome, ligada: true })),
    };
  }

  return null;
}

/**
 * Decide se clicar na opção `opTexto` de uma dúvida deve executar ações reais no servidor
 * (subidas, lotes, ou alteração/pausa de rotina citada na dúvida).
 * Itens marcados com `cautela` ou `nao_mexer` nunca entram em execução automática de opção.
 */
export function resolverPlanoOpcaoDuvida(d, opTexto) {
  if (!souPessoa() || !podeEscrever()) return null;
  const itens = coletarAcoesSubidasDaDuvida(d);
  if (itens.length) {
    const norm = normalizarAscii(opTexto).trim();
    if (norm && !textoOpcaoNegativa(norm)) {
      if (/\b(voltar\s+lote|devolver\s+lote|voltar\s+pra\s+fila|voltar\s+para\s+a?\s*fila)\b/.test(norm)) {
        const alvos = itens.filter((it) => itemTemAcao(it, 'voltar_lote'));
        if (alvos.length) return { acao: 'voltar_lote', itens: alvos };
      }

      if (/\b(retirar|dispensar)\b/.test(norm)) {
        const alvos = itens.filter((it) => itemTemAcao(it, 'retirar_entrega'));
        if (alvos.length) return { acao: 'retirar_entrega', itens: alvos };
      }

      if (/\b(mandar\s+subir|mandar\s+de\s+novo|subir\s+de\s+novo|subir\s+agora|reenviar|aprovar|pode\s+subir|mande\s+subir)\b/.test(norm)) {
        const alvos = itens.filter((it) => itemTemAcao(it, ['subir_entrega', 'mandar_lote']));
        if (alvos.length) return { acao: 'subir', itens: alvos };
      }
    }
  }
  return resolverPlanoRotinaDuvida(d, opTexto);
}

function casarRotinaPorRef(arr, item) {
  if (!Array.isArray(arr) || !arr.length) return null;
  if (item.slug) {
    const porSlug = arr.find((r) => r && txt(r.slug).trim().toLowerCase() === item.slug);
    if (porSlug) return porSlug;
  }
  if (item.nome) {
    const alvo = normalizarAscii(limparNomeRotina(item.nome)).trim();
    if (!alvo) return null;
    const exato = arr.find((r) => r && normalizarAscii(r.nome).trim() === alvo);
    if (exato) return exato;
    const parcial = arr.find((r) => r && normalizarAscii(r.nome).includes(alvo));
    if (parcial) return parcial;
  }
  return null;
}

async function localizarRotinaC6NoServidor(item, chamarImpl) {
  const qs = podeMudarEmpresa() ? '?todas=1&limite=200' : '?limite=200';
  const [rScripts, rRotinas] = await Promise.allSettled([
    chamarImpl(`/api/v1/agenda/scripts${qs}`, { metodo: 'GET' }),
    chamarImpl(`/api/v1/agenda/rotinas${qs}`, { metodo: 'GET' }),
  ]);
  const lista = [];
  const anexar = (res, seg) => {
    if (res.status !== 'fulfilled' || !res.value) return;
    const dados = res.value.dados;
    const bruto = Array.isArray(dados?.[seg]) ? dados[seg] : (Array.isArray(dados) ? dados : []);
    for (const r of bruto) {
      if (!r || !txt(r.id).trim()) continue;
      lista.push({
        id: txt(r.id).trim(),
        seg,
        slug: txt(r.slug).trim(),
        nome: txt(r.nome || r.slug || r.id).trim(),
        ligada: r.ligada !== false,
        etag: txt(r.etag).trim(),
      });
    }
  };
  anexar(rScripts, 'scripts');
  anexar(rRotinas, 'rotinas');
  return casarRotinaPorRef(lista, item);
}

async function localizarRotinaNoServidor(item, chamarImpl, { fresco = false } = {}) {
  let lista = !fresco && Array.isArray(estado.orqEstado?.rotinas_so) ? estado.orqEstado.rotinas_so : [];
  let achou = casarRotinaPorRef(lista, item);
  if (!achou) {
    const { dados } = await chamarImpl('/api/orq/rotinas-so', { metodo: 'GET' });
    lista = Array.isArray(dados?.rotinas) ? dados.rotinas : (Array.isArray(dados) ? dados : []);
    achou = casarRotinaPorRef(lista, item);
  }
  if (!achou || !Number(achou.id)) {
    throw new Error(`Rotina ${item.slug || item.nome || '(desconhecida)'} não encontrada.`);
  }
  return achou;
}

function hashCasRotina(rot) {
  const c = {};
  if (typeof rot.hash_revisao === 'string' && rot.hash_revisao) c.hash_revisao = rot.hash_revisao;
  if (rot.atualizado_em != null && Number.isFinite(Number(rot.atualizado_em))) {
    c.esperado_atualizado_em = Number(rot.atualizado_em);
  }
  return c;
}

function rotinaPendenteAprovacao(rot) {
  if (!rot || typeof rot !== 'object') return false;
  const sit = txt(rot.situacao || rot.estado).toLowerCase();
  if (sit === 'pendente') return true;
  if (rot.pendente === true || rot.aprovada === false) return true;
  if (rot.proposta && typeof rot.proposta === 'object') return true;
  return false;
}

async function executarItemAcaoRotina(item, acao, { chamarImpl = chamar } = {}) {
  if (acao === 'rotina_aprovar' || acao === 'rotina_recusar') {
    const rot = await localizarRotinaNoServidor(item, chamarImpl, { fresco: true });
    const rotulo = rot.nome ? `${rot.nome} (${rot.slug})` : rot.slug;
    const cas = hashCasRotina(rot);
    if (acao === 'rotina_aprovar') {
      if (!rotinaPendenteAprovacao(rot) && rot.ligada === true) {
        return {
          ok: true,
          id: rot.id,
          tipo: 'rotina',
          resumo: `Rotina ${rotulo} já estava aprovada e ativa`,
        };
      }
      await chamarImpl(`/api/orq/rotinas-so/${enc(rot.id)}/aprovar`, {
        metodo: 'POST',
        corpo: { ligar: true, ...cas },
        chave: novaChave(),
      });
      return {
        ok: true,
        id: rot.id,
        tipo: 'rotina',
        resumo: `Rotina ${rotulo} aprovada e ligada`,
      };
    }
    await chamarImpl(`/api/orq/rotinas-so/${enc(rot.id)}/recusar`, {
      metodo: 'POST',
      corpo: cas,
      chave: novaChave(),
    });
    return {
      ok: true,
      id: rot.id,
      tipo: 'rotina',
      resumo: `Rotina ${rotulo} recusada`,
    };
  }
  if (acao === 'rotina_editar') {
    const rot = await localizarRotinaNoServidor(item, chamarImpl);
    const rotulo = rot.nome ? `${rot.nome} (${rot.slug})` : rot.slug;
    const corpo = { cron: item.cron };
    if (item.fuso) corpo.fuso = item.fuso;
    if (Number.isInteger(item.teto_min) && item.teto_min >= 1 && item.teto_min <= 1440) {
      corpo.teto_min = item.teto_min;
    }
    await chamarImpl(`/api/orq/rotinas-so/${enc(rot.id)}`, {
      metodo: 'PATCH',
      corpo,
      chave: novaChave(),
    });
    return {
      ok: true,
      id: rot.id,
      tipo: 'rotina',
      resumo: `Rotina ${rotulo} atualizada para cron ${item.cron}${item.fuso ? ` (${item.fuso})` : ''}`,
    };
  }
  const ligar = acao === 'rotina_ligar';
  const c6 = await localizarRotinaC6NoServidor(item, chamarImpl);
  if (c6) {
    const rotulo = c6.nome && c6.slug && c6.nome !== c6.slug ? `${c6.nome} (${c6.slug})` : (c6.nome || c6.slug || c6.id);
    if (c6.ligada === ligar) {
      return {
        ok: true,
        id: c6.id,
        tipo: 'rotina',
        resumo: `Rotina ${rotulo} já estava ${ligar ? 'ligada' : 'pausada'}`,
      };
    }
    const qsEtag = c6.etag ? `?etag_base=${enc(c6.etag)}` : '';
    await chamarImpl(`/api/v1/agenda/${c6.seg}/${enc(c6.id)}/${ligar ? 'ligar' : 'pausar'}${qsEtag}`, {
      metodo: 'POST',
      corpo: {},
      chave: novaChave(),
    });
    return {
      ok: true,
      id: c6.id,
      tipo: 'rotina',
      resumo: `Rotina ${rotulo} ${ligar ? 'ligada' : 'pausada'}`,
    };
  }

  const rot = await localizarRotinaNoServidor(item, chamarImpl);
  const rotulo = rot.nome ? `${rot.nome} (${rot.slug})` : rot.slug;
  if (typeof rot.ligada === 'boolean' && rot.ligada === ligar) {
    return {
      ok: true,
      id: rot.id,
      tipo: 'rotina',
      resumo: `Rotina ${rotulo} já estava ${ligar ? 'ligada' : 'pausada'}`,
    };
  }
  await chamarImpl(`/api/orq/rotinas-so/${enc(rot.id)}/alternar`, {
    metodo: 'POST',
    corpo: { ligada: ligar },
    chave: novaChave(),
  });
  return {
    ok: true,
    id: rot.id,
    tipo: 'rotina',
    resumo: `Rotina ${rotulo} ${ligar ? 'ligada' : 'pausada'}`,
  };
}

/** Executa uma única ação de subida (entrega ou lote) usando as rotas reais do Orquestrador. */
export async function executarItemAcaoSubida(item, acao, { chamarImpl = chamar } = {}) {
  garantirEscutas();
  const id = Number(item && item.id) || 0;
  if (id <= 0) throw new Error('Item de subida sem identificador.');
  const k = chaveItem(item);

  if (acao === 'subir_entrega' || (acao === 'subir' && item.tipo === 'entrega' && Array.isArray(item.acoes) && item.acoes.includes('subir_entrega'))) {
    const sha = txt(item.sha).trim();
    const viaDona = txt(item.sobe) === 'dona' || Boolean(txt(item.migracao));
    if (viaDona) {
      const corpo = sha ? { sha_esperado: sha, commit_confirmado: sha } : {};
      await chamarImpl(`/api/orq/subidas/entregas/${enc(id)}/aprovar`, {
        metodo: 'POST',
        corpo,
        chave: novaChave(),
      });
      const resumo = `#${id} (${txt(item.produto, 'entrega')}) aprovada para subir pela conversa dona`;
      estadoLocalAcao.set(k, { estado: 'subindo', loteId: null, acoes: [], resumo, erro: '' });
      return { ok: true, id, tipo: item.tipo, loteId: 0, estado: 'subindo', resumo };
    }
    const corpo = { entregas: [id] };
    if (sha) {
      corpo.sha_esperado = { [id]: sha };
      corpo.commit_confirmado = sha;
    }
    const { dados: dApr } = await chamarImpl('/api/orq/subidas/lotes/aprovar', {
      metodo: 'POST',
      corpo,
      chave: novaChave(),
    });
    const loteId = Number(dApr && (dApr.lote_id ?? dApr.lote ?? dApr.id)) || 0;
    if (loteId > 0) {
      await chamarImpl(`/api/orq/subidas/lotes/${enc(loteId)}/mandar`, {
        metodo: 'POST',
        corpo: {},
        chave: novaChave(),
      });
    }
    const resumo = loteId > 0
      ? `#${id} (${txt(item.produto, 'entrega')}) enviada para subida (lote #${loteId})`
      : `#${id} (${txt(item.produto, 'entrega')}) aprovada para subida`;
    estadoLocalAcao.set(k, { estado: 'subindo', loteId: loteId || item.lote, acoes: [], resumo, erro: '' });
    return { ok: true, id, tipo: item.tipo, loteId, estado: 'subindo', resumo };
  }

  if (acao === 'mandar_lote' || (acao === 'subir' && (item.tipo === 'lote' || (Array.isArray(item.acoes) && item.acoes.includes('mandar_lote'))))) {
    const loteId = item.tipo === 'lote' ? id : (Number(item.lote) || 0);
    if (loteId <= 0) throw new Error(`Entrega #${id} sem lote associado para enviar.`);
    await chamarImpl(`/api/orq/subidas/lotes/${enc(loteId)}/mandar`, {
      metodo: 'POST',
      corpo: {},
      chave: novaChave(),
    });
    const resumo = `Lote #${loteId} (${txt(item.produto, 'produto')}) enviado para subida`;
    estadoLocalAcao.set(k, { estado: 'subindo', loteId, acoes: [], resumo, erro: '' });
    return { ok: true, id: loteId, tipo: 'lote', loteId, estado: 'subindo', resumo };
  }

  if (acao === 'voltar_lote') {
    const loteId = item.tipo === 'lote' ? id : (Number(item.lote) || 0);
    if (loteId <= 0) throw new Error(`Item #${id} sem lote associado para devolver.`);
    await chamarImpl(`/api/orq/subidas/lotes/${enc(loteId)}/voltar`, {
      metodo: 'POST',
      corpo: {},
      chave: novaChave(),
    });
    const resumo = `Lote #${loteId} (${txt(item.produto, 'produto')}) devolvido para a fila`;
    estadoLocalAcao.set(k, { estado: 'pronta', loteId: null, acoes: [], resumo, erro: '' });
    return { ok: true, id: loteId, tipo: 'lote', estado: 'pronta', resumo };
  }

  if (acao === 'retirar_entrega') {
    await chamarImpl(`/api/orq/subidas/entregas/${enc(id)}/retirar`, {
      metodo: 'POST',
      corpo: {},
      chave: novaChave(),
    });
    const resumo = `#${id} (${txt(item.produto, 'entrega')}) retirada da fila`;
    estadoLocalAcao.set(k, { estado: 'retirada', acoes: [], resumo, erro: '' });
    return { ok: true, id, tipo: 'entrega', estado: 'retirada', resumo };
  }

  throw new Error(`Ação de subida desconhecida: ${acao}`);
}

async function responderDuvidaComRecibo(d, texto, { preferirV1 = false, chamarImpl = chamar } = {}) {
  const id = txt(d && d.id).trim();
  if (!id || !texto) return false;
  if (preferirV1 && typeof d.resumo === 'string' && d.resumo) {
    const corpo = { texto, resumo: d.resumo, origem_entrada: 'app' };
    const cursor = await garantirCursorGlobal(chamarImpl);
    if (cursor) corpo.visto_ate_evento_id = cursor;
    await chamarImpl(`/api/v1/por-ti/duvidas/${enc(id)}/responder`, {
      metodo: 'POST',
      corpo,
      chave: novaChave(),
    });
    return true;
  }
  await chamarImpl(`/api/orq/duvidas/${enc(id)}/responder`, {
    metodo: 'POST',
    corpo: { resposta: texto },
    chave: novaChave(),
  });
  return true;
}

function textoErroExecucao(e) {
  if (e instanceof ErroApi) return mensagemAmigavel(e);
  const msg = txt(e && e.message).trim();
  return msg || mensagemAmigavel(e);
}

/**
 * Executa em sequência (um por vez) os itens do plano vinculado a uma opção ou botão de lote
 * da dúvida e, se todos concluírem sem falha, responde a dúvida com o recibo exato.
 */
export async function executarPlanoOpcaoDuvida(d, plano, opTexto, {
  preferirV1 = false,
  responderAoConcluir = true,
  chamarImpl = chamar,
} = {}) {
  if (!plano || !Array.isArray(plano.itens) || !plano.itens.length) {
    return { ok: false, duvidaRespondida: false, sucessos: [], falhas: ['Nenhuma ação executável disponível.'] };
  }
  const sucessos = [];
  const falhas = [];
  for (const it of plano.itens) {
    try {
      const r = it.tipo === 'rotina'
        ? await executarItemAcaoRotina(it, plano.acao, { chamarImpl })
        : await executarItemAcaoSubida(it, plano.acao, { chamarImpl });
      sucessos.push(r.resumo);
    } catch (e) {
      const rotuloItem = it.tipo === 'rotina'
        ? `Rotina ${it.slug || it.nome || ''}`.trim()
        : (it.tipo === 'lote' ? `Lote #${it.id}` : `#${it.id}`);
      const detalhe = textoErroExecucao(e);
      const msg = `${rotuloItem}: ${detalhe}`;
      if (it.tipo !== 'rotina') {
        estadoLocalAcao.set(chaveItem(it), {
          estado: it.estado,
          acoes: Array.isArray(it.acoes) ? it.acoes : [],
          resumo: '',
          erro: detalhe,
        });
      }
      falhas.push(msg);
    }
  }

  emitir('orq-estado');
  emitir('contador');

  if (falhas.length > 0 || !sucessos.length) {
    return { ok: false, duvidaRespondida: false, sucessos, falhas };
  }

  const todos = coletarAcoesSubidasDaDuvida(d);
  const cautelas = todos
    .filter((x) => (x.cautela || x.nao_mexer) && !plano.itens.some((p) => p.tipo === x.tipo && p.id === x.id))
    .map((x) => (x.tipo === 'lote' ? `lote #${x.id}` : `#${x.id}`));
  const prefixo = txt(opTexto).trim() || 'Ações executadas pela dúvida';
  const notaCautela = cautelas.length ? ` Mantidos sem envio (cautela): ${cautelas.join(', ')}.` : '';
  const recibo = `${prefixo} — executado direto pela dúvida: ${sucessos.join('; ')}.${notaCautela}`;

  let duvidaRespondida = false;
  if (responderAoConcluir) {
    try {
      duvidaRespondida = await responderDuvidaComRecibo(d, recibo, { preferirV1, chamarImpl });
      if (duvidaRespondida) {
        d.respondida = true;
        d.estado = 'respondida';
        emitir('orq-estado');
        emitir('contador');
      }
    } catch (e) {
      falhas.push(`Ações executadas, mas falhou ao fechar a dúvida: ${mensagemAmigavel(e)}`);
      return { ok: false, duvidaRespondida: false, sucessos, falhas, recibo };
    }
  }
  return { ok: true, duvidaRespondida, sucessos, falhas: [], recibo };
}

function assinarAcoes(lista) {
  return JSON.stringify(lista.map((x) => [
    x.tipo, x.id, x.estado, x.lote || 0, x.cautela ? 1 : 0, x.nao_mexer ? 1 : 0,
    x.pode_executar ? 1 : 0, (x.acoes || []).join(','), x._resumo || '', x._erro || '',
  ]));
}

function cartaoAcaoSubida(it, d, ctx, redesenhar) {
  const selo = estadoParaSelo(it.estado);
  const titulo = it.tipo === 'lote'
    ? `Lote #${it.id}${it.produto ? ` · ${it.produto}` : ''}`
    : `#${it.id}${it.produto ? ` · ${it.produto}` : ''}`;
  const shaCurto = txt(it.sha).slice(0, 10);
  const detalhes = [];
  if (it.branch) detalhes.push(txt(it.branch));
  if (shaCurto) detalhes.push(shaCurto);
  if (it.tipo === 'lote' && Array.isArray(it.entregas) && it.entregas.length) {
    detalhes.push(`entregas ${it.entregas.map((e) => `#${e.id}`).join(', ')}`);
  }
  const erroEl = h('p.alerta', { role: 'alert', hidden: !it._erro }, txt(it._erro));
  const resEl = it._resumo ? h('p.perm-nota', { role: 'status' }, it._resumo) : null;
  const acoesDisp = Array.isArray(it.acoes) ? it.acoes : [];
  const pode = souPessoa() && podeEscrever() && it.pode_executar !== false && !it.nao_mexer;
  const bts = [];
  let ocupado = false;

  const rodar = async (acao) => {
    if (ocupado) return;
    ocupado = true;
    erroEl.hidden = true;
    for (const b of bts) b.disabled = true;
    try {
      const r = await executarItemAcaoSubida(it, acao);
      avisar(r.resumo);
      emitir('orq-estado');
      emitir('contador');
      redesenhar();
      if (typeof ctx.aoMudar === 'function') ctx.aoMudar();
    } catch (e) {
      const msg = mensagemAmigavel(e);
      erroEl.textContent = msg;
      erroEl.hidden = false;
      avisar(msg, true);
      for (const b of bts) b.disabled = false;
    } finally {
      ocupado = false;
    }
  };

  if (pode && acoesDisp.includes('subir_entrega')) {
    bts.push(botao('Mandar subir', {
      classe: it.cautela ? 'pequeno' : 'primario pequeno',
      'data-acao': 'duvida-subida-exec',
      'data-subida-acao': 'subir_entrega',
      'data-subida-id': String(it.id),
    }, () => rodar('subir_entrega')));
  }
  if (pode && acoesDisp.includes('mandar_lote')) {
    bts.push(botao('Mandar subir lote', {
      classe: it.cautela ? 'pequeno' : 'primario pequeno',
      'data-acao': 'duvida-subida-exec',
      'data-subida-acao': 'mandar_lote',
      'data-subida-id': String(it.tipo === 'lote' ? it.id : (it.lote || it.id)),
    }, () => rodar('mandar_lote')));
  }
  if (pode && acoesDisp.includes('voltar_lote')) {
    bts.push(botao('Voltar lote', {
      classe: 'pequeno',
      'data-acao': 'duvida-subida-exec',
      'data-subida-acao': 'voltar_lote',
      'data-subida-id': String(it.tipo === 'lote' ? it.id : (it.lote || it.id)),
    }, () => rodar('voltar_lote')));
  }
  if (pode && acoesDisp.includes('retirar_entrega')) {
    bts.push(botao('Retirar', {
      classe: 'fantasma pequeno',
      'data-acao': 'duvida-subida-exec',
      'data-subida-acao': 'retirar_entrega',
      'data-subida-id': String(it.id),
    }, () => rodar('retirar_entrega')));
  }

  const titEl = h('strong');
  revelarEm(titEl, titulo);

  return h('div.n3a-duv-perm.n3a-duv-subida', {
    'data-duvida-subida': `${it.tipo}:${it.id}`,
    'data-duvida-subida-estado': txt(it.estado),
    'data-duvida-subida-cautela': it.cautela ? '1' : '0',
  },
    h('div.n3a-duv-perm-cab',
      titEl,
      h(`span.selo.${selo.tom}`, selo.texto),
      it.cautela ? h('span.selo.vez', it.nao_mexer ? 'Não mexer' : 'Cautela') : null,
      detalhes.length ? h('span.apoio.mono', detalhes.join(' · ')) : null),
    it.motivo_cautela ? h('p.apoio.n3a-duv-perm-desc', it.motivo_cautela) : null,
    resEl,
    bts.length ? h('div.acoes.n3a-duv-perm-acoes', bts) : null,
    erroEl);
}

/**
 * Monta ou atualiza o bloco `.n3a-duv-acoes-subidas` dentro de um cartão de dúvida (`article.duvida`),
 * oferecendo ações 1-clique por item e um botão de lote seguro para as recomendadas.
 */
export function sincronizarAcoesNaDuvida(art, d, ctx = {}) {
  if (!art || typeof art.querySelector !== 'function' || !d) return 0;
  const lista = coletarAcoesSubidasDaDuvida(d);
  let slot = art.querySelector('.n3a-duv-acoes-subidas');
  if (!lista.length) {
    if (slot) slot.remove();
    return 0;
  }
  const assin = assinarAcoes(lista);
  if (slot && slot.getAttribute('data-n3a-subidas-assin') === assin) return lista.length;
  if (!slot) {
    slot = h('section.n3a-duv-perms.n3a-duv-acoes-subidas', {
      'aria-label': 'Ações de subida vinculadas a esta dúvida',
      'data-n3a-acoes-subidas': '1',
    });
    const ancora = art.querySelector('.n3a-duv-perms:not(.n3a-duv-acoes-subidas)')
      || art.querySelector('.duv-contexto')
      || art.querySelector('.duv-pergunta')
      || art.querySelector('.perm-cab');
    if (ancora && typeof ancora.after === 'function') ancora.after(slot);
    else art.append(slot);
  }
  slot.setAttribute('data-n3a-subidas-assin', assin);

  const redesenhar = () => {
    slot.removeAttribute('data-n3a-subidas-assin');
    sincronizarAcoesNaDuvida(art, d, ctx);
  };

  const recomendadas = lista.filter((it) => itemTemAcao(it, ['subir_entrega', 'mandar_lote']));
  const btLote = (souPessoa() && podeEscrever() && recomendadas.length >= 1)
    ? botao(
      recomendadas.length === 1
        ? `Mandar subir ${recomendadas[0].tipo === 'lote' ? `lote #${recomendadas[0].id}` : `#${recomendadas[0].id}`} e responder`
        : `Mandar subir recomendadas (${recomendadas.length}) e responder`,
      { classe: 'primario pequeno', 'data-acao': 'duvida-subidas-todas' },
      async (ev) => {
        const bt = ev && ev.currentTarget;
        if (bt) bt.disabled = true;
        const r = await executarPlanoOpcaoDuvida(
          d,
          { acao: 'subir', itens: recomendadas },
          'Mandar subir recomendadas',
          { preferirV1: Boolean(ctx.preferirV1) },
        );
        if (r.ok) {
          avisar(`${r.sucessos.length} ação(ões) executada(s) e dúvida respondida.`);
          if (typeof ctx.aoDuvidaRespondida === 'function') ctx.aoDuvidaRespondida();
        } else {
          avisar(r.falhas[0] || 'Alguma ação falhou; confira os detalhes no cartão.', true);
          redesenhar();
        }
      },
    )
    : null;

  limpar(slot,
    h('div.n3a-duv-subidas-cab',
      h('div.n3a-duv-perms-tit', lista.length === 1 ? 'Subida vinculada a esta dúvida' : `Subidas vinculadas (${lista.length})`),
      btLote),
    ...lista.map((it) => cartaoAcaoSubida(it, d, ctx, redesenhar)));
  return lista.length;
}
