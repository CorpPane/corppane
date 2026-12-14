// Abas de palco de Servidores ligadas ao GerenciadorAbas (CADERNO-TELA-SERVIDORES W-149, W-150, W-144 ações 1–3).
// Terminal SSH: tipo `terminal`, chave `term-ssh:<servidor_id>:<terminal_id>`.
// SFTP: chave `sftp:<servidor_id>` (aba de app com slug próprio, corpo montado aqui e não pelo palco de apps).
// Persistência: o arranjo só guarda tipo, chave e título; a aba restaurada não reconecta sozinha (pede "Reabrir").
import { h, botao, limpar } from '../dom.js';
import { avisar } from '../dialogos.js';
import { ouvir } from '../estado.js';
import { storeServidores, revelarTexto, ambienteCritico, EVENTOS_SSE_SERVIDORES } from './servidores-api.js';

export const PREFIXO_TERM = 'term-ssh:';
export const PREFIXO_SFTP = 'sftp:';
const ID_OK = /^[A-Za-z0-9_-]{1,64}$/;
const montadas = new Map(); // abaId -> instância (terminal ou SFTP)
const soltas = new Map(); // abaId -> soltar o repasse SSE
// R2 A-3: marca da montagem (ou do "Reabrir") em curso por aba; quem perdeu a marca depois de um await desiste.
const vezes = new Map();
let seqMont = 0;
const marcar = (abaId) => { const v = ++seqMont; vezes.set(abaId, v); return v; };
const vale = (abaId, v) => vezes.get(abaId) === v;
let seq = 0;
let pedirNaCaixa = null; // vem de Conexões (main.js não ganha bytes por isso)

// ---------- Repasse servidor.* do SSE da casca (/api/v1/fluxo, já aberto pelo main.js) ----------
// Sem segunda conexão: assina o barramento `n4t-evento` só enquanto houver dono
// (painel de Servidores na tela ou aba de terminal/SFTP montada) e solta no último.
let donosSse = 0;
let soltarSse = null;

export function assinarRepasseSse(store = storeServidores) {
  donosSse += 1;
  if (!soltarSse) {
    soltarSse = ouvir('n4t-evento', (ev) => {
      const n = ev && ev.nome;
      if (EVENTOS_SSE_SERVIDORES.includes(n)) store.aplicarEventoSse(n, ev.dados || {});
    });
  }
  let solto = false;
  return () => {
    if (solto) return;
    solto = true;
    donosSse = Math.max(0, donosSse - 1);
    if (!donosSse && soltarSse) { soltarSse(); soltarSse = null; }
  };
}

export const repasseSseAtivo = () => !!soltarSse;

export const ehAbaServidor = (aba) => !!aba && typeof aba.chave === 'string'
  && (aba.chave.startsWith(PREFIXO_TERM) || aba.chave.startsWith(PREFIXO_SFTP));

/** Lê a chave da aba; devolve null se não for de Servidores ou vier torta. */
export function lerChaveServidor(chave) {
  const s = String(chave || '');
  if (s.startsWith(PREFIXO_SFTP)) {
    const id = s.slice(PREFIXO_SFTP.length);
    return ID_OK.test(id) ? { tipo: 'sftp', servidor_id: id, terminal_id: null } : null;
  }
  if (!s.startsWith(PREFIXO_TERM)) return null;
  const [id, tid, ...resto] = s.slice(PREFIXO_TERM.length).split(':');
  if (resto.length || !ID_OK.test(id || '') || !ID_OK.test(tid || '')) return null;
  return { tipo: 'term', servidor_id: id, terminal_id: tid.startsWith('novo-') ? null : tid };
}

const nomeSrv = (it) => revelarTexto(it && it.nome, it && it.id);
const prod = (it) => (it && ambienteCritico(it.ambiente) ? ' · PROD' : '');

export function abrirTerminalSsh(abas, item, { split = false, terminal_id = null, pasta_inicial } = {}) {
  if (!abas || !item || !ID_OK.test(String(item.id || ''))) return null;
  const tid = terminal_id && ID_OK.test(String(terminal_id)) ? String(terminal_id) : `novo-${Date.now().toString(36)}${++seq}`;
  return abas.abrir({
    tipo: 'terminal',
    chave: `${PREFIXO_TERM}${item.id}:${tid}`,
    titulo: `${nomeSrv(item)}${prod(item)}`,
    meta: { servidor: item, pasta_inicial },
  }, { dividir: !!split });
}

export function abrirSftp(abas, item, { ehNo = false } = {}) {
  if (!abas || !item) return null;
  // Nó do Núcleo: "Arquivos" abre a vista Arquivos (W-144 ação 2).
  if (ehNo) return abas.abrir({ tipo: 'arquivo', vista: 'arquivos', chave: 'arquivo:arquivos', titulo: 'Arquivos' });
  if (!ID_OK.test(String(item.id || ''))) return null;
  return abas.abrir({
    tipo: 'app',
    slug: `sftp-${item.id}`,
    chave: `${PREFIXO_SFTP}${item.id}`,
    titulo: `SFTP · ${nomeSrv(item)}${prod(item)}`,
    meta: { servidor: item },
  });
}

/** Ações 1–3 do cartão/árvore (Terminal, Arquivos, Nova conversa) para `montarPainelServidores`. */
export function depsAbasServidores({ obterAbas, aoNovoPedido, aoNovaSessao } = {}) {
  const abas = () => (typeof obterAbas === 'function' ? obterAbas() : null);
  if (aoNovoPedido) pedirNaCaixa = aoNovoPedido;
  return {
    aoAbrirTerminal: (item, opc) => abrirTerminalSsh(abas(), item, opc),
    aoAbrirSftp: (item, opc) => abrirSftp(abas(), item, opc),
    aoNovaConversa: (item, { ehNo = false } = {}) => {
      if (!item) return;
      if (ehNo) { if (aoNovaSessao) aoNovaSessao(null, item.no || item.id); return; }
      // Sem envio automático: só pré-preenche o compositor citando o servidor.
      if (aoNovoPedido) aoNovoPedido(`No servidor ${nomeSrv(item)} (servidor_id ${item.id}): `);
    },
  };
}

function desenharReabrir(aba, box, ref, ctx) {
  limpar(box, h('div.vista', h('div.cartao.em-breve',
    h('h2', aba.titulo || (ref.tipo === 'sftp' ? 'SFTP' : 'Terminal SSH')),
    h('p.apoio', 'Aba restaurada. A conexão não reabre sozinha.'),
    botao('Reabrir', { classe: 'primario', 'data-acao': 'reabrir-servidor' }, async (e) => {
      const bt = e && e.currentTarget;
      if (bt && bt.disabled) return;
      if (bt) bt.disabled = true; // duplo clique não abre dois terminais
      const v = marcar(aba.id);
      const st = storeServidores.estado;
      try {
        if (!st.totais._carregado) await storeServidores.carregarPainel();
        if (!vale(aba.id, v)) return; // aba fechada, sair ou troca de área durante a busca
        const srv = st.servidores_ssh.find((x) => x.id === ref.servidor_id);
        if (!srv) { if (bt) bt.disabled = false; avisar('Servidor não encontrado ou sem acesso.', true); return; }
        aba.meta = { servidor: srv };
        await montarAbaServidor(aba, box, ctx);
      } catch {
        // R3 N-6: falha ao baixar o pedaço lazy (ou na carga) não deixa o botão preso.
        if (bt) bt.disabled = false;
        avisar('Não deu para reabrir. Tente de novo.', true);
      }
    }),
  )));
}

export async function montarAbaServidor(aba, box, ctx = {}) {
  desmontarAbaServidor(aba.id);
  const v = marcar(aba.id);
  const ref = lerChaveServidor(aba.chave);
  if (!ref) return;
  const meta = aba.meta || {};
  const srv = meta.servidor && meta.servidor.id === ref.servidor_id ? meta.servidor : null;
  if (!srv) { desenharReabrir(aba, box, ref, ctx); return; }
  const abas = ctx.abas;
  if (ref.tipo === 'sftp') {
    const { montarNavegadorSftp } = await import('./servidores-sftp.js');
    if (!vale(aba.id, v) || (!box.isConnected && abas && !abas.iframesApp.has(aba.id))) return;
    const inst = montarNavegadorSftp(box, {
      servidor: srv,
      aoAbrirTerminal: (s, o) => abrirTerminalSsh(abas, s, o),
      aoAnalisarComAgente: pedirNaCaixa
        ? (p) => pedirNaCaixa(`No servidor ${nomeSrv(srv)} (servidor_id ${srv.id}), arquivo ${revelarTexto(p && p.caminho)}: `)
        : null,
    });
    montadas.set(aba.id, inst);
    soltas.set(aba.id, assinarRepasseSse());
    inst.carregar().catch(() => {});
    return;
  }
  const { montarTerminalSsh } = await import('./servidores-terminal.js');
  if (!vale(aba.id, v) || (!box.isConnected && abas && !abas.corposTerm.has(aba.id))) return;
  const inst = montarTerminalSsh(box, {
    servidor: srv,
    terminal_id: ref.terminal_id || undefined,
    pasta_inicial: meta.pasta_inicial,
    aoAtualizarTitulo: (t) => abas && t && abas.definirTituloAba(aba.id, `${nomeSrv(srv)}${prod(srv)} · ${t}`),
    aoAbrirSftp: (s) => abrirSftp(abas, s),
    aoDividir: () => {
      if (!abas || !abas.ehDesktopLargo()) return;
      abas.garantirSplit('h');
      const d = abas.paineis[1];
      if (d && !d.abas.some((x) => x.id === aba.id)) abas.moverAba(aba.id, d.id, null);
    },
  });
  montadas.set(aba.id, inst);
  soltas.set(aba.id, assinarRepasseSse());
  await inst.abrir();
  if (!vale(aba.id, v) || montadas.get(aba.id) !== inst) return; // desmontada durante o abrir(): já destruída
  // Troca o "novo-…" da chave pelo terminal_id real (W-149: persiste só tipo, servidor_id e terminal_id).
  const tid = inst.obterEstado && inst.obterEstado().terminalId;
  if (tid && ID_OK.test(tid) && tid !== ref.terminal_id) {
    aba.chave = `${PREFIXO_TERM}${srv.id}:${tid}`;
    if (abas) abas.salvar();
  }
}

/** Devolve true quando a aba era de Servidores (o chamador não precisa tentar os outros donos). */
export function desmontarAbaServidor(abaId) {
  const emCurso = vezes.delete(abaId);
  const inst = montadas.get(abaId);
  if (!inst) return emCurso;
  montadas.delete(abaId);
  const soltar = soltas.get(abaId);
  soltas.delete(abaId);
  if (soltar) soltar();
  try { inst.destruir(); } catch { /* noop */ }
  return true;
}

export function limparAbasServidor() {
  for (const id of new Set([...montadas.keys(), ...vezes.keys()])) desmontarAbaServidor(id);
}

/** W-95: sair/401 encerra terminais e SFTP e esvazia o store (o painel busca de novo ao voltar). */
export function zerarServidores() {
  limparAbasServidor();
  storeServidores.zerar();
}

export const contarAbasServidor = () => montadas.size;
