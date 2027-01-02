// N3-A · Por ti completo (CADERNO-TELA-N3b W-83 + EM-N3b/EM-T5), fatiado em submódulos coesos:
// - n3a-porti-avisos.js (Avisos, Markdown de dúvidas, Push e Preferências)
// - n3a-porti-acoes.js (Entregáveis, Esperando ok, Permissões coleta, Rotinas e Envios)
// CSP C-8 / Trusted Types: só h() e textContent.

import { h, botao, limpar } from '../dom.js';
import { chamar, Intencao, ErroApi, mensagemAmigavel, enc } from '../api.js';
import { rascunhosDuvida, duvidasDescartadas, descartarDuvidaOtimista } from '../vistas.js';
import { avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { estado, emitir, ouvir, vistaVisivel, pendente, sessaoParada, duvidaAberta, podeEscrever, respostaDuvida } from '../estado.js';
import { criarAvatar } from '../avatar.js';
import { txt } from '../util.js';
import { garantirCss, inserirAntes, dialogoSegredo, ligarAlertaSegredo } from './n3a-compositor.js';
import { marcarLeitura } from './n3a-leituras.js';
import { secaoCoordenacao, contarPrecisaAcao, limparEnvios, itensComCoordenacao } from './n3a-coordenacao.js';
import { criarContagemDesfazer, DESFAZER_MS } from './n3a-conversa.js';
import { ligarSimbolos } from './simbolos-agentes.js';
import { garantirCssLembrete, ligarCasca } from './n3a-lembrete.js';
import { iniciarTextoChat } from './n3a-texto-chat.js';
import { ligarAudioNoCampo } from './n3a-ditado.js';
import { ouvirTexto } from './n3a-narrador.js';
import { garantirCssTopo } from './n3a-topo-conversa.js';
import { listaNoLugar, desenharNoLugar, lugarNaTela, voltarAoLugar } from './lugar-na-tela.js';
import {
  resolverIdentidadeConversa, resolverColaboradores, criarBotaoCopiarId,
  criarSeloAgenteIdent, criarFaixaColaboradores, criarAvatarEspecialista,
} from './n3a-identidade-conversa.js';
import { sincronizarPermissoesNaDuvida } from './n3a-duvida-permissoes.js';
import { acoesFiscaisDaDuvida, executarAcaoFiscalDuvida, conflitoDuvidaJaEncerrada } from './n3a-duvida-conversa.js';
import {
  resolverPlanoOpcaoDuvida,
  executarPlanoOpcaoDuvida,
  sincronizarAcoesNaDuvida,
} from './n3a-duvida-acoes.js';
import { sincronizarChavesNaDuvida } from './n3a-duvida-chaves.js';
import { animarSaida } from './motion.js';
import {
  RECARGA_MS, LIMITE_AVISOS, MAX_LIMITE_AVISOS, DETALHE_AVISO_MAX_CURTO, FILTROS_AVISOS,
  formatarHoraAviso, gravidadeAviso, avisoPrecisaAtencao, detalheEhLongo, rotaDestinoSegura,
  resolverSessaoDoAviso, resolverDestinoAviso, urlAvisos, filtrarAvisosLocal, fundirRecargaAvisos,
  ajustarVerMaisAvisos, agendarAjusteVerMais, prepararMarkdownDuvida, renderizarTextoDuvida,
  totalNaoLidosServidor, contadoresDaLista, normalizarListaAvisos, carregarAvisos,
  resumoNaoLidos, textoMarcarTodos, secaoAvisos, cartaoAviso, dialogoPreferencias,
  proximoSeqAvisos, estadoCarga, cortarPontas, configurarAvisosDeps,
} from './n3a-porti-avisos.js';
import {
  coletarEntregaveis, marcarDuvidaEncerradaLocal, duvidasVisiveis,
  mesclarPermissoesDuvida, coletarPermissoesPorTi, secaoPermissoesNucleo,
  coletarEsperandoOk, secaoEsperandoOk, secaoEntregaveis,
  rotinaPendenteAprovacao, rotinasPendentesAprovacao,
  criarBotaoAbrirChat, criarBotaoAbrirChatRotina, sincronizarBotaoAbrirChatNoCab,
  duvidaDeRotina, TEXTO_CHAT_ROTINA, ESPERA_CHAT_ROTINA_MS,
  sessaoDoPedido, seguirPedidoAteOChat, resolverSessaoDaDuvida,
  secaoEnvios, cartaoEnvio, okConcluidos, pendenteEnvio, limparEstadoAcoes, configurarAcoesDeps,
} from './n3a-porti-acoes.js';

export {
  RECARGA_MS, LIMITE_AVISOS, MAX_LIMITE_AVISOS, DETALHE_AVISO_MAX_CURTO, FILTROS_AVISOS,
  formatarHoraAviso, gravidadeAviso, avisoPrecisaAtencao, detalheEhLongo, rotaDestinoSegura,
  resolverSessaoDoAviso, resolverDestinoAviso, urlAvisos, filtrarAvisosLocal, fundirRecargaAvisos,
  ajustarVerMaisAvisos, prepararMarkdownDuvida, renderizarTextoDuvida,
  totalNaoLidosServidor, contadoresDaLista, carregarAvisos,
  resumoNaoLidos, textoMarcarTodos, cartaoAviso, dialogoPreferencias,
  coletarEntregaveis, coletarPermissoesPorTi, coletarEsperandoOk,
  rotinaPendenteAprovacao, rotinasPendentesAprovacao,
  duvidaDeRotina, TEXTO_CHAT_ROTINA, ESPERA_CHAT_ROTINA_MS,
  sessaoDoPedido, seguirPedidoAteOChat, resolverSessaoDaDuvida,
};

const SUBS = ['duvidas', 'avisos', 'envios'];
const souPessoa = () => !estado.eu || !estado.eu.tipo_ator || estado.eu.tipo_ator === 'pessoa';
const revelado = (tag, texto) => { const el = h(tag); revelarEm(el, texto); return el; };


/** Estado do módulo por vista (dados do núcleo, situação de carga, filtro e paginação de avisos). */
function novoEstado() {
  return {
    dados: { duvidas: [], avisos: [], envios: [], rotinas: [] },
    situacao: { duvidas: 'nunca', avisos: 'nunca', envios: 'nunca' }, // nunca | carregando | ok | erro | ausente
    rotinasTeto: null,
    rotinasTotalPendentes: 0,
    erro: {},
    em: 0,
    filtroAvisos: 'nao_lidos',
    avisosCursor: null,
    avisosContadores: null,
    avisosSeq: 0,
    avisosMaisSeq: 0, // pedido da página seguinte em voo (0 = nenhum)
    avisosRecargaPendente: false,
    avisosFiltroLista: null, // filtro da lista que está na tela: a recarga só funde com a lista do mesmo filtro
    avisosExpandidos: new Set(),
    avisosMarcando: false, // "Marcar todos como lidos" em voo
    carregando: null,
  };
}

function garantirCssPorTi() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-n3a-porti')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = h('link', { id: 'css-lazy-n3a-porti', rel: 'stylesheet', href: new URL('../../css/lazy/n3a-porti.css', import.meta.url).href });
  if (document.head) document.head.append(link);
}

/**
 * "Limpar chats antigos" (#102844) no cabeçalho de Por ti e no de Conversas (no celular, só em Por ti: ver o CSS). A
 * vista Conversas mora na Faixa 1, que não cresce: o botão dela entra daqui. O diálogo (orq-conversas.js) só é
 * baixado no clique.
 */
function ligarLimpezaChats(v) {
  const botoes = [];
  for (const raiz of [v.raiz, document.getElementById('vista-conversas')]) {
    const cab = raiz && raiz.querySelector('.vista-cab');
    if (!cab) continue;
    const bt = botao('Limpar chats antigos', { classe: 'fantasma pequeno', 'data-acao': 'limpar-chats' }, async () => {
      const m = await import('./orq-conversas.js');
      m.abrirLimpezaChats({ aoConcluir: () => v.atualizar() });
    });
    inserirAntes(cab, bt, cab.querySelector('.botao'));
    botoes.push(bt);
  }
  const mostrar = () => { for (const b of botoes) b.hidden = !(souPessoa() && podeEscrever()); };
  mostrar();
  for (const e of ['areas-lista', 'area-trocada']) ouvir(e, mostrar);
}

export function ligar(v) {
  if (!v || v.n3a) return;
  garantirCss();
  garantirCssTopo();
  ligarSimbolos(estado.sessoes);
  garantirCssLembrete();
  garantirCssPorTi();
  ligarCasca();
  iniciarTextoChat();
  const st = novoEstado();
  v.n3a = st;
  v.enriquecerDuvida = renderizarTextoDuvida;
  // VistaPorTi já expõe os 4 grupos primários (Ações, Paradas, Avisos, Histórico) + chips de subfiltro.
  const definirOrig = v.definirSubvista.bind(v);
  v.definirSubvista = (id) => {
    if (id !== v.subvista && typeof v.confirmarDesfazeres === 'function') v.confirmarDesfazeres();
    marcarAbertura(v);
    return definirOrig(id);
  };
  pararLista(v);
  ligarLimpezaChats(v);
  // #105383: a lista troca no lugar, e o corpo também (a base o esvazia e refaz a cada desenho)
  listaNoLugar(v.lista);
  const renderOrig = v.render.bind(v);
  v.render = () => {
    const lugar = lugarNaTela(v.raiz, v.corpo);
    const doc = typeof document !== 'undefined' ? document : null;
    const focoAntes = doc && doc.activeElement && v.corpo && typeof v.corpo.contains === 'function' && v.corpo.contains(doc.activeElement)
      ? doc.activeElement
      : null;
    const selIni = focoAntes && typeof focoAntes.selectionStart === 'number' ? focoAntes.selectionStart : null;
    const selFim = focoAntes && typeof focoAntes.selectionEnd === 'number' ? focoAntes.selectionEnd : null;
    if (v.subvista === 'envios' || v.subvista === 'entregaveis' || v.subvista === 'esperando_ok') {
      // a base não conhece Envios nem Entregáveis: a contagem dela roda, mas o corpo é só nosso
      const sub = v.subvista;
      v.subvista = 'permissoes';
      renderOrig();
      v.subvista = sub;
      limpar(v.corpo);
    } else desenharNoLugar(v.corpo, renderOrig);
    depoisDoRender(v);
    if (focoAntes && focoAntes.isConnected && doc && doc.activeElement !== focoAntes && typeof focoAntes.focus === 'function') {
      focoAntes.focus({ preventScroll: true });
      if (selIni !== null && selFim !== null && typeof focoAntes.setSelectionRange === 'function') {
        try { focoAntes.setSelectionRange(selIni, selFim); } catch { /* campo sem seleção */ }
      }
    }
    guardarTela(v);
    voltarAoLugar(lugar);
  };
  ouvir('n3a-porti', () => {
    if (v.raiz && v.raiz.isConnected === false) return;
    carregar(v, true);
  });
  ouvir('n4t-evento', (ev) => {
    if (v.raiz && v.raiz.isConnected === false) return;
    if (!ev || ev.nome !== 'orq.atualizado' || !ev.dados) return;
    const tipo = txt(ev.dados.tipo);
    if (tipo === 'rotina.criada' || tipo === 'rotina.proposta' || tipo === 'rotina.aprovada' || tipo === 'rotina.recusada') {
      carregar(v, true);
    }
  });
  ouvir('n3a-situacao', () => {
    if (v.raiz && v.raiz.isConnected === false) return;
    deFora(v);
  });
  // a largura (e a fonte, quando termina de carregar) muda quantas linhas o detalhe do aviso ocupa
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('resize', () => agendarAjusteVerMais(v));
  }
  if (typeof document !== 'undefined' && document.fonts && document.fonts.ready && typeof document.fonts.ready.then === 'function') {
    document.fonts.ready.then(() => agendarAjusteVerMais(v), () => {});
  }
  const cancelarDesfazeres = () => {
    if (!st.desfazeres) return;
    for (const item of [...st.desfazeres]) {
      if (typeof item === 'function') item(false);
      else if (item && typeof item.cancelar === 'function') item.cancelar(false);
    }
    st.desfazeres.clear();
  };
  const confirmarDesfazeres = () => {
    if (!st.desfazeres || !st.desfazeres.size) return;
    for (const item of [...st.desfazeres]) {
      if (item && typeof item.confirmar === 'function') item.confirmar();
    }
    st.desfazeres.clear();
  };
  v.confirmarDesfazeres = confirmarDesfazeres;
  if (typeof v.podar === 'function') {
    const podarOrig = v.podar.bind(v);
    v.podar = () => {
      confirmarDesfazeres();
      return podarOrig();
    };
  }
  if (typeof window !== 'undefined' && typeof window.addEventListener === 'function') {
    window.addEventListener('pagehide', () => confirmarDesfazeres());
  }
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'hidden') confirmarDesfazeres();
    });
  }
  ouvir('estado-limpo', () => {
    cancelarDesfazeres();
    limparEstadoAcoes();
    limparEnvios();
    estado.n3aPorTiAvisos = null;
    estado.n3aPorTi = null;
    Object.assign(st, novoEstado());
    if (st.secao) st.secao.replaceChildren();
    esquecerTela(v, true);
  });
  ouvir('area-trocada', () => {
    cancelarDesfazeres();
    limparEstadoAcoes();
    estado.n3aPorTiAvisos = null;
    estado.n3aPorTi = null;
    Object.assign(st, novoEstado());
    // nada da área anterior fica na tela: vazia, a vista desenha o que a área nova trouxer
    if (v.corpo) limpar(v.corpo);
    esquecerTela(v);
  });
  // P2 · "Desfazer" de 3 s também nas dúvidas de clique único do Orquestrador (/api/orq) — nunca em permissao.js.
  if (typeof v.cartaoDuvida === 'function') {
    const cartaoOrqOrig = v.cartaoDuvida.bind(v);
    v.cartaoDuvida = (d) => {
      const li = cartaoOrqOrig(d);
      const art = li && li.querySelector ? li.querySelector('article[data-duvida]') : null;
      if (!art) return li;
      const sidOrq = resolverSessaoDaDuvida(d);
      sincronizarBotaoAbrirChatNoCab(art, sidOrq,
        !sidOrq && duvidaDeRotina(d) && duvidaAberta(d) && souPessoa() && podeEscrever() ? { v, d, card: () => art } : null);
      if (art.getAttribute('data-n3a-duvida-wrap') === '1') return li;
      art.setAttribute('data-n3a-duvida-wrap', '1');
      const acoesEl = art.querySelector('.duv-acoes');
      const campo = acoesEl && acoesEl.querySelector('input.campo');
      const btResp = acoesEl && acoesEl.querySelector('button.primario');
      if (acoesEl && campo && btResp && souPessoa() && podeEscrever() && !acoesEl.querySelector('[data-acao="duvida-salvar-chave"]')) {
        const btCofre = botao('Chave', {
          classe: 'fantasma pequeno',
          'data-acao': 'duvida-salvar-chave',
          title: 'Guardar token/credencial no cofre e citar nesta dúvida sem expor o valor',
        }, () => dialogoSegredo({
          campo,
          aoInserir: () => rascunhosDuvida.set(String(d.id), campo.value),
        }));
        inserirAntes(acoesEl, btCofre, btResp);
        ligarAlertaSegredo(campo, art, { antesDe: acoesEl });
      }
      const acoesBts = acoesEl ? [...acoesEl.querySelectorAll('button')] : [];
      let ativo = null;
      const travarLivre = (tr) => {
        if (campo) campo.disabled = tr;
        for (const b of acoesBts) b.disabled = tr;
      };
      if (campo && btResp) {
        campo.addEventListener('keydown', (e) => {
          if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && !ativo && !btResp.disabled) {
            e.preventDefault();
            if (typeof btResp.click === 'function') btResp.click();
          }
        });
      }
      const opsWrap = art.querySelector('.perm-opcoes');
      if (!opsWrap) return li;
      const bts = [...opsWrap.querySelectorAll('button')];
      if (!bts.length) return li;
      const slotDesf = h('div.n3a-desfazer-slot', { hidden: true });
      opsWrap.after(slotDesf);
      const acoesFiscais = acoesFiscaisDaDuvida(d);
      bts.forEach((bOrig, idx) => {
        const opTexto = bOrig.textContent || '';
        const acaoFiscal = acoesFiscais.find((a) => a.rotulo === opTexto) || acoesFiscais[idx] || null;
        const planoSubida = !acaoFiscal ? resolverPlanoOpcaoDuvida(d, opTexto) : null;
        const bNovo = botao(opTexto, {
          classe: planoSubida ? 'primario pequeno' : 'pequeno',
          'data-opcao-orq': opTexto,
          'data-executa-acao': planoSubida ? '1' : undefined,
          title: planoSubida ? `Executa agora (${planoSubida.itens.length} item(ns)) e responde a dúvida` : undefined,
        }, () => {
          if (ativo) return;
          for (const b of opsWrap.querySelectorAll('button')) b.disabled = true;
          travarLivre(true);
          if (art && art.setAttribute) art.setAttribute('data-desfazer-ativo', '1');
          st.desfazeres ||= new Set();
          ativo = criarContagemDesfazer({
            rotulo: planoSubida ? `${opTexto} (executar agora)` : opTexto,
            duracaoMs: v.n3aDesfazerMs ?? DESFAZER_MS,
            cont: slotDesf,
            aoConfirmar: async () => {
              if (ativo) st.desfazeres.delete(ativo);
              ativo = null;
              if (art && art.removeAttribute) art.removeAttribute('data-desfazer-ativo');
              try {
                if (acaoFiscal) {
                  const res = await executarAcaoFiscalDuvida(d, acaoFiscal);
                  marcarDuvidaEncerradaLocal(v, d, 'entregue', opTexto);
                  avisar((res && res.resumo) || 'Ação executada.');
                } else if (planoSubida) {
                  const res = await executarPlanoOpcaoDuvida(d, planoSubida, opTexto, { preferirV1: false });
                  if (!res.ok || !res.duvidaRespondida) {
                    for (const b of opsWrap.querySelectorAll('button')) b.disabled = false;
                    travarLivre(false);
                    avisar(res.falhas[0] || 'Alguma ação falhou; confira os detalhes.', true);
                    v.render();
                    return;
                  }
                  marcarDuvidaEncerradaLocal(v, d, 'respondida', opTexto);
                  avisar(`${res.sucessos.length} ação(ões) executada(s) e dúvida respondida.`);
                } else {
                  const corpo = d.modo === 'fiscal-acao' ? { resposta: opTexto, jeito: 'pedido' } : { resposta: opTexto };
                  await chamar(`/api/orq/duvidas/${enc(d.id)}/responder`, { metodo: 'POST', corpo, chave: `orq-duv-${d.id}-${Date.now()}` });
                  marcarDuvidaEncerradaLocal(v, d, 'respondida', opTexto);
                  avisar('Dúvida respondida.');
                }
                emitir('orq-estado');
                emitir('contador');
                v.render();
              } catch (e) {
                const jaEncerrada = e && e.status === 409 && conflitoDuvidaJaEncerrada(e);
                if (jaEncerrada) {
                  marcarDuvidaEncerradaLocal(v, d, acaoFiscal ? 'entregue' : 'respondida', opTexto);
                  avisar('Dúvida já respondida.');
                  emitir('orq-estado');
                  emitir('contador');
                  v.render();
                  return;
                }
                for (const b of opsWrap.querySelectorAll('button')) b.disabled = false;
                travarLivre(false);
                avisar(mensagemAmigavel(e), true);
              }
            },
            aoDesfazer: () => {
              if (ativo) st.desfazeres.delete(ativo);
              ativo = null;
              if (art && art.removeAttribute) art.removeAttribute('data-desfazer-ativo');
              for (const b of opsWrap.querySelectorAll('button')) b.disabled = false;
              travarLivre(false);
              avisar('Envio cancelado.');
            },
          });
          st.desfazeres.add(ativo);
        });
        if (planoSubida) bNovo.append(' ', h('span.n3a-op-exec-tag', '· executa agora'));
        bOrig.replaceWith(bNovo);
      });
      return li;
    };
  }
  if (estado.subvista && (estado.subvista.porti === 'envios' || estado.subvista.porti === 'entregaveis' || estado.subvista.porti === 'esperando_ok')) {
    v.definirSubvista(estado.subvista.porti);
  }
  else abrirVista(v);
}

// ── Por ti aberto não muda sozinho (Leo, #104982) ────────────────────────────────────────────────
// Redesenhar embaixo de quem escreve ou vai clicar apaga o texto ou faz clicar no item errado. Com a
// aba aberta e itens na tela, o que chega de fora (SSE, recarga, outro aparelho) só acende o
// "Atualizar" com o número de itens novos da sub-aba. A lista muda no "Atualizar" (botão ou
// "Recarregar" do menu da aba), ao reabrir a aba, ao trocar de sub-aba e quando a pessoa age num
// item. Escondida ou vazia, a vista segue em dia. Logo depois de abrir, o que a abertura pediu ainda
// entra, se a pessoa não mexeu na aba nesse meio-tempo (passar o mouse sobre ela já conta). O selo do
// menu e o sino seguem ao vivo. Ação velha (item que mudou noutro lugar) o servidor recusa (S-24).
export const JANELA_ABERTURA_MS = 3000;
const ATUALIZAR_TETO_MS = 15000; // busca do "Atualizar" que não volta não segura o aviso de novidade para sempre
const EVENTOS_AGIR = ['pointerdown', 'touchstart', 'keydown', 'input', 'focusin', 'wheel', 'scroll'];
const NAO_ESCREVE = /^(button|checkbox|radio|submit|reset|file|range|color|image)$/i;

/** Campo de texto com foco dentro de `raiz`: a pessoa está escrevendo ali. */
export function escrevendoEm(raiz) {
  const ae = typeof document !== 'undefined' ? document.activeElement : null;
  if (!ae || !raiz || typeof raiz.contains !== 'function' || !raiz.contains(ae)) return false;
  if (ae.isContentEditable === true) return true;
  const tag = String(ae.tagName || '').toUpperCase();
  return tag === 'TEXTAREA' || tag === 'SELECT' || (tag === 'INPUT' && !NAO_ESCREVE.test(String(ae.type || '')));
}

/** Botão "Atualizar" no cabeçalho e lista parada: `v.fora()` (vistas.js) só desenha se não estiver parada. */
function pararLista(v) {
  if (!v.raiz || typeof v.fora !== 'function') return;
  const p = { vistas: new Set(), abertaEm: Date.now(), mexeuEm: 0, agiuEm: 0, ate: 0, seq: 0 };
  v.parada = p;
  v.contNovas = h('span.contador-vez', { hidden: true, 'aria-hidden': 'true', 'data-porti-novas': '' });
  v.btAtualizar = botao('Atualizar', {
    classe: 'pequeno',
    icone: 'recarregar',
    'data-acao': 'porti-atualizar',
    title: 'Enquanto está aberta, esta aba não muda sozinha. Atualizar mostra o que chegou.',
  }, () => v.atualizar());
  v.btAtualizar.append(v.contNovas);
  const cab = v.raiz.querySelector('.vista-cab');
  if (cab) cab.append(v.btAtualizar);
  if (typeof v.raiz.addEventListener === 'function') {
    const opc = { capture: true, passive: true };
    // agir: clique, toque, tecla, rolagem ou foco; mexer: isso ou só passar o mouse
    for (const ev of EVENTOS_AGIR) v.raiz.addEventListener(ev, () => { p.agiuEm = p.mexeuEm = Date.now(); }, opc);
    v.raiz.addEventListener('pointermove', () => { p.mexeuEm = Date.now(); }, opc);
  }
  const foraOrig = v.fora.bind(v);
  v.fora = () => (congelada(v) ? notarParada(v) : foraOrig());
  const buscarBase = typeof v.atualizar === 'function' ? v.atualizar.bind(v) : () => null;
  v.atualizar = () => atualizar(v, buscarBase);
}

/** Aberta, com itens e fora da janela de abertura (ou a pessoa já mexeu nela): a lista não muda sozinha. */
export function congelada(v) {
  const p = v.parada;
  if (!p || !vistaVisivel(v.raiz) || !v.corpo || !v.corpo.querySelector('.porti-item')) return false;
  if (p.mexeuEm > p.abertaEm || escrevendoEm(v.raiz)) return true;
  return Date.now() - p.abertaEm > JANELA_ABERTURA_MS;
}

/** Mudança que veio de fora (evento, recarga): na VistaPorTi aberta e com itens, só acende o "Atualizar". */
function deFora(v) {
  return typeof v.fora === 'function' ? v.fora() : v.render();
}

/** Lista parada e novidade chegando: o selo e o sino seguem, e o "Atualizar" conta o que é novo. */
function notarParada(v) {
  const st = v.n3a;
  publicarContagens(v, contarNucleo(v));
  // a recarga de 10 s vinha de cada desenho; parada, ela segue pelo que chega de fora
  if (vistaVisivel(v.raiz) && Date.now() - st.em > RECARGA_MS) carregar(v);
  // durante o "Atualizar" o fim da busca decide (sem o número piscar no botão que a pessoa acabou de clicar)
  if (Date.now() < v.parada.ate) return;
  let n = 0;
  for (const k of new Set(chavesNaTela(v))) if (!v.parada.vistas.has(k)) n++;
  mostrarNovidades(v, n);
}

/**
 * Chaves do que a sub-aba aberta mostra (o que a render desenha nela). O que não estava na tela quando ela
 * foi desenhada é novidade; o que saiu (respondido noutro lugar) fica até atualizar e não conta.
 */
export function chavesNaTela(v) {
  const st = v.n3a;
  const sub = v.subvista;
  const tudo = sub === 'tudo';
  const out = [];
  if (tudo || sub === 'permissoes') for (const r of estado.permissoes.values()) if (r && r.p && pendente(r)) out.push(`p:${r.p.pedido}`);
  if (sub === 'permissoes') {
    const pe = coletarPermissoesPorTi(v);
    for (const d of pe.duvidasOrq) out.push(`pd:${d.id}`);
    for (const d of pe.duvidasN3a) out.push(`pnd:${d.id}`);
    for (const e of pe.enviosSsh) out.push(`pne:${e.id}`);
  }
  if (tudo || sub === 'paradas') {
    for (const s of estado.sessoes.values()) if (s && sessaoParada(s)) out.push(`s:${s.sessao}`);
    for (const it of itensComCoordenacao(estado.orqEstado)) out.push(`co:${it.id}`);
  }
  if (tudo || sub === 'duvidas') {
    for (const d of Array.isArray(estado.orqDuvidas) ? estado.orqDuvidas : []) {
      if (d && duvidaAberta(d) && !duvidasDescartadas.has(String(d.id))) out.push(`d:${d.id}`);
    }
    for (const d of duvidasVisiveis(st)) out.push(`nd:${d.id}`);
  }
  const envs = st ? st.dados.envios.filter(pendenteEnvio) : [];
  if (tudo || sub === 'envios') {
    for (const r of rotinasPendentesAprovacao(st)) out.push(`rot:${r.id}:${r.atualizado_em ?? ''}`);
    for (const e of envs) out.push(`ne:${e.id}`);
  }
  if (tudo || sub === 'entregaveis') {
    const ents = coletarEntregaveis({ orqEstado: estado.orqEstado, sessoes: [...estado.sessoes.values()] });
    for (const it of ents) out.push(`ent:${it.id}`);
  }
  if (tudo) {
    const oks = coletarEsperandoOk({ orqEstado: estado.orqEstado, sessoes: [...estado.sessoes.values()], enviosPendentes: envs });
    for (const it of oks) if (!okConcluidos.has(it.chave)) out.push(`ok:${it.chave}`);
  }
  if (sub === 'avisos') {
    for (const a of Array.isArray(estado.orqAvisos) ? estado.orqAvisos : []) if (a) out.push(`a:${a.id ?? txt(a.titulo || a.mensagem)}`);
    if (st) for (const a of filtrarAvisosLocal(st.dados.avisos.filter(Boolean), st.filtroAvisos)) out.push(`na:${a.id}`);
  }
  return out;
}

/** Fim de cada desenho: o que ficou na tela é o visto, e o "Atualizar" apaga o número. */
function guardarTela(v) {
  if (!v.parada) return;
  v.parada.vistas = new Set(chavesNaTela(v));
  mostrarNovidades(v, 0);
}

function mostrarNovidades(v, n) {
  v.contNovas.hidden = !n;
  v.contNovas.textContent = n ? String(n) : '';
  v.btAtualizar.setAttribute('aria-label', n ? `Atualizar: ${n} ${n === 1 ? 'item novo' : 'itens novos'}` : 'Atualizar');
}

/** Sair, 401 ou troca de área: nada visto, e nenhum "Atualizar" em voo decide mais nada. */
function esquecerTela(v, sair = false) {
  const p = v.parada;
  if (!p) return;
  p.vistas.clear();
  p.ate = 0;
  p.seq++;
  if (sair) p.mexeuEm = p.agiuEm = 0;
  v.btAtualizar.removeAttribute('aria-busy');
  mostrarNovidades(v, 0);
}

function marcarAbertura(v) {
  if (v.parada) v.parada.abertaEm = Date.now();
}

/** Abrir (ou reabrir) a aba ou uma sub-aba: desenha e abre a janela em que o que a abertura pediu ainda entra. */
function abrirVista(v) {
  marcarAbertura(v);
  return v.render();
}

/**
 * "Atualizar" (botão ou "Recarregar" do menu da aba): desenha já com o que chegou, busca de novo e, se a
 * pessoa não começou a usar a aba enquanto isso (passar o mouse não conta), mostra o que a busca trouxe.
 */
function atualizar(v, buscarBase) {
  const p = v.parada;
  abrirVista(v);
  const inicio = p.abertaEm;
  const seq = ++p.seq;
  p.ate = inicio + ATUALIZAR_TETO_MS;
  v.btAtualizar.setAttribute('aria-busy', 'true');
  return Promise.allSettled([Promise.resolve().then(buscarBase), carregar(v, true)]).then(() => {
    if (seq !== p.seq) return; // um "Atualizar" mais novo (ou a troca de área) decide
    p.ate = 0;
    v.btAtualizar.removeAttribute('aria-busy');
    if (!vistaVisivel(v.raiz)) return;
    if (p.agiuEm > inicio || escrevendoEm(v.raiz)) deFora(v);
    else v.render();
  });
}

function depoisDoRender(v) {
  const st = v.n3a;
  const vis = vistaVisivel(v.raiz);
  if (vis && Date.now() - st.em > RECARGA_MS) carregar(v);
  contadores(v);
  const sub = v.subvista;
  if (vis) setTimeout(() => marcarVistos(v), 0);
  if (sub === 'envios') return limpar(v.corpo, secaoEnvios(v));
  if (sub === 'entregaveis') {
    limpar(v.corpo, secaoEntregaveis(v, false));
    enriquecerIdentidadeEColaboradoresPorTi(v);
    return;
  }
  if (sub === 'esperando_ok') {
    const secOk = secaoEsperandoOk(v);
    limpar(v.corpo, secOk || h('div.estado-vazio', { 'data-vazio': 'n3a-esperando-ok' }, h('h2', 'Nada esperando teu ok'), h('p', 'Entregas prontas ou conversas aguardando confirmação aparecem aqui.')));
    enriquecerIdentidadeEColaboradoresPorTi(v);
    return;
  }
  if (sub === 'permissoes') {
    anexarSecao(v, secaoPermissoesNucleo(v));
    enriquecerIdentidadeEColaboradoresPorTi(v);
    return;
  }
  if (sub === 'duvidas') {
    anexarSecao(v, secaoDuvidas(v, false));
    enriquecerIdentidadeEColaboradoresPorTi(v);
    return;
  }
  if (sub === 'avisos') {
    anexarSecao(v, secaoAvisos(v));
    return agendarAjusteVerMais(v);
  }
  // Fatia R: coordenadora com erro, retornos guardados e passagem de bastão (fluxo.coordenacao)
  if (sub === 'paradas') {
    anexarSecao(v, secaoCoordenacao(() => v.render()));
    enriquecerIdentidadeEColaboradoresPorTi(v);
    return;
  }
  if (sub === 'tudo') {
    anexarSecao(v, secaoCoordenacao(() => v.render()));
    const partes = [];
    const secOk = secaoEsperandoOk(v);
    if (secOk) partes.push(secOk);
    const secEnt = secaoEntregaveis(v, true);
    if (secEnt) partes.push(secEnt);
    if (duvidasVisiveis(st).length) partes.push(secaoDuvidas(v, true));
    const envs = st.dados.envios.filter(pendenteEnvio);
    const rotsPend = rotinasPendentesAprovacao(st);
    if (envs.length || rotsPend.length) partes.push(secaoEnvios(v, true));
    if (partes.length) anexarSecao(v, h('div.n3a-porti-tudo', partes));
    enriquecerIdentidadeEColaboradoresPorTi(v);
    return;
  }
  enriquecerIdentidadeEColaboradoresPorTi(v);
}

function aplicarIdentidadeNoCartao(art, { sessaoId = '', conversaId = 0, funcionario = '', agente = '' } = {}) {
  if (!art || typeof art.querySelector !== 'function') return;
  const info = sessaoId ? (estado.sessoes.get(sessaoId) || null) : null;
  const ident = resolverIdentidadeConversa(info, { sessaoId, conversaId, funcionario, agente });
  const colabs = resolverColaboradores(info, { sessaoId: ident.sessaoId || sessaoId, conversaId: ident.conversaId || conversaId });
  if (!ident.idCopia && !ident.especialistaNome && !ident.especialistaSlug && !ident.modeloCurto && !colabs.principal && !colabs.colegas.length) {
    return;
  }
  const assinIdent = JSON.stringify([ident, colabs]);
  if (art.getAttribute && art.getAttribute('data-n3a-ident-assin') === assinIdent) return;
  if (art.setAttribute) art.setAttribute('data-n3a-ident-assin', assinIdent);

  const permCabEl = art.querySelector('.perm-cab');
  if (permCabEl && ident.especialistaSlug) {
    const avAtual = permCabEl.querySelector('.av-casulo');
    const chaveAv = `${ident.especialistaSlug}|${JSON.stringify(ident.aparencia || null)}`;
    if (avAtual && typeof avAtual.replaceWith === 'function' && avAtual.getAttribute('data-n3a-av-seed') !== chaveAv) {
      const novoAv = criarAvatarEspecialista(ident.especialistaSlug, 'esperando_permissao', 'm', ident.aparencia, { animar: false });
      novoAv.setAttribute('data-n3a-av-seed', chaveAv);
      avAtual.replaceWith(novoAv);
    }
  }

  const permId = art.querySelector('.perm-id') || art.querySelector('.n3a-ok-cab');
  if (permId) {
    const seloAg = criarSeloAgenteIdent(ident);
    const btId = criarBotaoCopiarId(ident, { compacto: true });
    let wrap = permId.querySelector('.n3a-porti-ident');
    if (seloAg || btId) {
      if (!wrap) {
        wrap = h('div.n3a-porti-ident', { 'data-n3a-porti-ident': '1' });
        permId.append(wrap);
      }
      limpar(wrap, seloAg, btId);
    } else if (wrap) {
      wrap.remove();
    }
  }

  let slotColabs = art.querySelector('.n3a-porti-colabs');
  const faixaColabs = criarFaixaColaboradores(colabs, {
    aoAbrir: (sid, origem) => emitir('abrir-sessao', { sessao: sid, origem }),
  });
  if (faixaColabs) {
    if (!slotColabs) {
      slotColabs = h('div.n3a-porti-colabs', { 'data-n3a-porti-colabs': '1' });
      const permCab = art.querySelector('.perm-cab') || art.querySelector('.n3a-ok-cab');
      if (permCab && typeof permCab.after === 'function') permCab.after(slotColabs);
      else art.append(slotColabs);
    }
    slotColabs.hidden = false;
    limpar(slotColabs, faixaColabs);
  } else if (slotColabs) {
    slotColabs.remove();
  }
}

/**
 * Injeta selo claro do agente/especialista, botão copiar #ID e faixa de colaboradores
 * nos cartões de Por ti (permissões, dúvidas, paradas e esperando ok), sem perder foco.
 */
export function enriquecerIdentidadeEColaboradoresPorTi(v) {
  if (!v || !v.corpo || typeof v.corpo.querySelectorAll !== 'function') return;
  for (const art of v.corpo.querySelectorAll('article.permissao[data-pedido]')) {
    const pedId = art.getAttribute('data-pedido');
    const reg = pedId ? estado.permissoes.get(pedId) : null;
    const sessaoId = reg && reg.p ? txt(reg.p.sessao).trim() : '';
    if (sessaoId) {
      aplicarIdentidadeNoCartao(art, { sessaoId });
      sincronizarBotaoAbrirChatNoCab(art, sessaoId);
      for (const bt of [...art.querySelectorAll('button[data-abrir-sessao]')]) {
        const pai = bt.parentNode;
        if (pai && pai.classList && pai.classList.contains('acoes') && bt.getAttribute('data-abrir-sessao') === sessaoId) {
          bt.remove();
          if (!pai.children.length) pai.remove();
        }
      }
    }
  }
  const duvOrq = Array.isArray(estado.orqDuvidas) ? estado.orqDuvidas : [];
  const duvN3a = v.n3a && v.n3a.dados && Array.isArray(v.n3a.dados.duvidas) ? v.n3a.dados.duvidas : [];
  const envPendentes = v.n3a && v.n3a.dados && Array.isArray(v.n3a.dados.envios)
    ? v.n3a.dados.envios.filter(pendenteEnvio)
    : [];
  const marcarDuvidaRespondidaLocal = (id) => {
    const idStr = String(id);
    for (const x of duvOrq) if (x && String(x.id) === idStr) { x.respondida = true; x.estado = 'respondida'; }
    for (const x of duvN3a) if (x && String(x.id) === idStr) { x.respondida = true; x.estado = 'respondida'; }
    if (v.duvEls) v.duvEls.delete(idStr);
    if (v.n3a && v.n3a.cartoes) v.n3a.cartoes.delete(`d:${idStr}`);
  };
  for (const art of v.corpo.querySelectorAll('article.permissao.duvida[data-duvida]')) {
    const did = art.getAttribute('data-duvida');
    const dBase = duvOrq.find((x) => x && String(x.id) === String(did)) || null;
    if (dBase) {
      const dAlt = duvN3a.find((x) => x && String(x.id) === String(did)) || null;
      const d = mesclarPermissoesDuvida(dBase, dAlt);
      const sid = resolverSessaoDaDuvida(d);
      aplicarIdentidadeNoCartao(art, {
        sessaoId: sid,
        conversaId: d.conversa_id || d.conversaId || 0,
        funcionario: d.funcionario || '',
        agente: d.agente || '',
      });
      sincronizarPermissoesNaDuvida(art, d, {
        sessaoId: sid,
        enviosPendentes: envPendentes,
        preferirV1: false,
        lerTextoLivre: () => {
          const inp = art.querySelector('.duv-acoes input.campo');
          return inp ? inp.value : '';
        },
        aoDuvidaRespondida: () => {
          marcarDuvidaRespondidaLocal(d.id);
          v.render();
        },
        aoMudar: () => v.render(),
      });
      sincronizarAcoesNaDuvida(art, d, {
        preferirV1: false,
        aoDuvidaRespondida: () => {
          marcarDuvidaRespondidaLocal(d.id);
          v.render();
        },
        aoMudar: () => v.render(),
      });
      sincronizarChavesNaDuvida(art, d, {
        sessaoId: sid,
        aoChaveGuardada: (nome) => {
          const inp = art.querySelector('.duv-acoes input.campo');
          if (inp && !inp.value.trim()) {
            inp.value = `Chave <${nome}> guardada no cofre.`;
            rascunhosDuvida.set(String(d.id), inp.value);
          }
        },
        aoMudar: () => v.render(),
      });
    }
  }
  for (const art of v.corpo.querySelectorAll('article.permissao.duvida[data-duvida-n3a]')) {
    const did = art.getAttribute('data-duvida-n3a');
    const dBase = duvN3a.find((x) => x && String(x.id) === String(did)) || null;
    if (dBase) {
      const dAlt = duvOrq.find((x) => x && String(x.id) === String(did)) || null;
      const d = mesclarPermissoesDuvida(dBase, dAlt);
      const sid = resolverSessaoDaDuvida(d);
      aplicarIdentidadeNoCartao(art, {
        sessaoId: sid,
        conversaId: d.conversa_id || d.conversaId || 0,
        funcionario: d.funcionario || '',
        agente: d.agente || '',
      });
      sincronizarPermissoesNaDuvida(art, d, {
        sessaoId: sid,
        enviosPendentes: envPendentes,
        preferirV1: true,
        lerTextoLivre: () => {
          const inp = art.querySelector('.duv-acoes input.campo');
          return inp ? inp.value : '';
        },
        aoDuvidaRespondida: () => {
          marcarDuvidaRespondidaLocal(d.id);
          v.render();
        },
        aoMudar: () => v.render(),
      });
      sincronizarAcoesNaDuvida(art, d, {
        preferirV1: true,
        aoDuvidaRespondida: () => {
          marcarDuvidaRespondidaLocal(d.id);
          v.render();
        },
        aoMudar: () => v.render(),
      });
      sincronizarChavesNaDuvida(art, d, {
        sessaoId: sid,
        aoChaveGuardada: (nome) => {
          const inp = art.querySelector('.duv-acoes input.campo');
          if (inp && !inp.value.trim()) {
            inp.value = `Chave <${nome}> guardada no cofre.`;
            rascunhosDuvida.set(`n3a:${txt(d.id)}`, inp.value);
          }
        },
        aoMudar: () => v.render(),
      });
    }
  }
  for (const art of v.corpo.querySelectorAll('article.porti-parada[data-sessao]')) {
    const sessaoId = art.getAttribute('data-sessao') || '';
    if (sessaoId) aplicarIdentidadeNoCartao(art, { sessaoId });
  }
}

/**
 * M1-WIRE-2a (CM-25.3): o que está na tela visível vira leitura (dúvida, entrega, permissão), uma vez
 * por item, com o cursor global de agora; assim os outros aparelhos tiram o aviso. Só pessoa marca.
 */
export function marcarVistos(v) {
  const cursor = estado.cursorGlobal;
  if (!souPessoa() || !vistaVisivel(v.raiz) || !/^g1:\d+$/.test(cursor || '')) return 0;
  const st = v.n3a;
  const sub = v.subvista;
  const itens = [];
  if (sub === 'duvidas' || sub === 'tudo') for (const d of duvidasVisiveis(st)) itens.push(['duvida', d.id]);
  if (sub === 'envios' || sub === 'tudo') for (const e of st.dados.envios.filter(pendenteEnvio)) itens.push(['entrega', e.id]);
  if (sub === 'permissoes' || sub === 'tudo') for (const el of v.corpo.querySelectorAll('[data-pedido]')) itens.push(['permissao', el.getAttribute('data-pedido')]);
  if (sub === 'permissoes') {
    const pe = coletarPermissoesPorTi(v);
    for (const d of pe.duvidasOrq) itens.push(['duvida', d.id]);
    for (const d of pe.duvidasN3a) itens.push(['duvida', d.id]);
    for (const e of pe.enviosSsh) itens.push(['entrega', e.id]);
  }
  const fila = [];
  const vistosLote = new Set();
  for (const [tipo, id] of itens) {
    if (id === null || id === undefined) continue;
    const chave = `${tipo}:${id}`;
    if (vistosLote.has(chave)) continue;
    vistosLote.add(chave);
    fila.push([tipo, String(id)]);
  }
  if (!fila.length) return 0;
  let pos = 0;
  const correr = async () => {
    while (pos < fila.length) {
      const [tipo, id] = fila[pos++];
      try { await marcarLeitura(tipo, id, cursor, { soUmaVez: true }); } catch { /* segue */ }
    }
  };
  const paralelo = Math.min(3, fila.length);
  for (let i = 0; i < paralelo; i++) correr();
  return fila.length;
}

/** Seção do núcleo vai depois do que a base desenhou; o estado vazio da base sai se houver itens. */
function anexarSecao(v, secao) {
  if (!secao) return;
  const temItens = secao.querySelector && secao.querySelector('.porti-item');
  if (temItens) {
    for (const vazio of [...v.corpo.querySelectorAll('.estado-vazio'), ...v.corpo.querySelectorAll('.vazio')]) vazio.remove();
  } else if (v.corpo.querySelector('.porti-item') || v.corpo.querySelector('.estado-vazio') || v.corpo.querySelector('.vazio')) {
    // a base já mostra algo (itens ou vazio): a seção do núcleo só entra se tiver o que mostrar ou estado próprio
    if (!secao.hasAttribute('data-estado-n3a')) return;
  }
  v.corpo.append(secao);
}


/** Contagens do núcleo (dúvidas, avisos não lidos, envios, entregáveis e "esperando teu ok"), sem mexer na tela. */
function contarNucleo(v) {
  const st = v.n3a;
  const nDuv = duvidasVisiveis(st).length;
  const totalServidor = totalNaoLidosServidor(st);
  const nAv = totalServidor === null
    ? st.dados.avisos.filter((a) => a && !a.lido && !a.lido_em).length
    : totalServidor;
  const envPendentes = st.dados.envios.filter(pendenteEnvio);
  const nEnv = envPendentes.length + rotinasPendentesAprovacao(st).length;
  const nEnt = coletarEntregaveis({
    orqEstado: estado.orqEstado,
    sessoes: [...estado.sessoes.values()],
  }).length;
  const nOk = coletarEsperandoOk({
    orqEstado: estado.orqEstado,
    sessoes: [...estado.sessoes.values()],
    enviosPendentes: envPendentes,
  }).filter((it) => !okConcluidos.has(it.chave)).length;
  const nPerm = coletarPermissoesPorTi(v).total;
  return { nDuv, nAv, nEnv, nEnt, nOk, nPerm, totalServidor };
}

/** Selo do menu e sino: seguem ao vivo mesmo com a lista do Por ti parada. */
function publicarContagens(v, { nDuv, nAv, nEnv, nEnt, nOk, totalServidor }) {
  const st = v.n3a;
  // Sino (n3a-lembrete.js, contarAvisosSinoUnificado): com o total do servidor vai só o número, que é da
  // pessoa; a lista carregada depende do filtro escolhido e das páginas já trazidas (dava 50 no sino com
  // 56 não lidos, ou 3 em "Precisa de ti"). Sem contador, a lista segue indo para a contagem com dedupe.
  estado.n3aPorTiAvisos = totalServidor === null ? st.dados.avisos : null;
  const assinCont = `${nDuv}|${nAv}|${nEnv}|${nEnt}|${nOk}`;
  if (assinCont !== st.assinContAnterior) {
    st.assinContAnterior = assinCont;
    estado.n3aPorTi = { duvidas: nDuv, avisos: nAv, envios: nEnv, entregaveis: nEnt, esperandoOk: nOk };
    emitir('contador');
  }
}

function contadores(v) {
  const n = contarNucleo(v);
  const somarAba = (id, x) => {
    const a = v.abas.get(id);
    if (a) a.cont.textContent = String((Number(a.cont.textContent) || 0) + x);
  };
  somarAba('avisos', n.nAv);
  somarAba('tudo', n.nDuv + n.nEnv + n.nEnt + n.nOk + contarPrecisaAcao(estado.orqEstado));
  somarAba('respondidas', n.nEnv);
  if (v._ultConts) {
    v._ultConts.permissoes = (Number(v._ultConts.permissoes) || 0) + n.nPerm;
    v._ultConts.duvidas = (Number(v._ultConts.duvidas) || 0) + n.nDuv;
    v._ultConts.esperando_ok = n.nOk;
    v._ultConts.entregaveis = n.nEnt;
    v._ultConts.envios = n.nEnv;
    if (typeof v._renderChips === 'function') v._renderChips(v._ultConts);
  }
  publicarContagens(v, n);
}

/**
 * Busca as 3 listas do núcleo. Rota ausente (404/501) vira "ausente", sem erro na tela. O que chega só
 * redesenha a VistaPorTi aberta se ela não estiver parada (pararLista); `daPessoa` (o "Tentar novamente")
 * redesenha sempre, porque foi ela quem pediu.
 */
export async function carregar(v, forcar = false, { daPessoa = false } = {}) {
  const st = v.n3a;
  if (!st || (st.carregando && !forcar)) return st && st.carregando;
  st.em = Date.now();
  const area = estado.areaAtiva ? `?area=${enc(estado.areaAtiva)}` : '';
  const ger = estado.geracaoArea;
  for (const k of SUBS) if (st.situacao[k] === 'nunca') st.situacao[k] = 'carregando';
  st.carregando = Promise.all(SUBS.map(async (k) => {
    if (st.situacao[k] === 'ausente' && !forcar) return;
    if (k === 'avisos') {
      // página seguinte em voo: esta rodada não a atropela (a resposta dela seria descartada); roda quando ela fechar
      if (st.avisosMaisSeq) {
        st.avisosRecargaPendente = true;
        return;
      }
      const seq = proximoSeqAvisos();
      st.avisosSeq = seq;
      // recarrega o que a pessoa já tinha na tela (até o teto do servidor), não só a primeira página
      // a lista na tela pode ser de outro filtro (a troca ainda em voo): aí não se funde nem se mede por ela
      const filtroPedido = st.filtroAvisos;
      const mesmoFiltro = st.avisosFiltroLista === filtroPedido;
      const limite = mesmoFiltro ? Math.max(LIMITE_AVISOS, Math.min(MAX_LIMITE_AVISOS, st.dados.avisos.length)) : LIMITE_AVISOS;
      try {
        const { dados } = await chamar(urlAvisos({ filtro: st.filtroAvisos, limite }));
        if (ger !== estado.geracaoArea || st.avisosSeq !== seq) return;
        const recebidos = normalizarListaAvisos(dados);
        const fundida = fundirRecargaAvisos(mesmoFiltro ? st.dados.avisos : [], recebidos, dados.proximo_cursor, mesmoFiltro ? st.avisosCursor : null);
        st.avisosFiltroLista = filtroPedido;
        st.dados.avisos = fundida.avisos;
        st.avisosCursor = fundida.cursor;
        st.avisosContadores = contadoresDaLista(dados, filtroPedido, recebidos) || st.avisosContadores;
        st.situacao.avisos = 'ok';
      } catch (e) {
        if (ger !== estado.geracaoArea || st.avisosSeq !== seq) return;
        if (e instanceof ErroApi && (e.status === 404 || e.status === 501)) st.situacao.avisos = 'ausente';
        else if (!(e instanceof ErroApi && e.status === 401)) {
          st.situacao.avisos = 'erro';
          st.erro.avisos = e;
        }
      }
      return;
    }
    try {
      const { dados } = await chamar(`/api/v1/por-ti/${k}${area}`);
      if (ger !== estado.geracaoArea) return;
      st.dados[k] = Array.isArray(dados[k]) ? dados[k] : Array.isArray(dados.itens) ? dados.itens : [];
      if (k === 'envios') {
        st.dados.rotinas = Array.isArray(dados.rotinas) ? dados.rotinas : [];
        const tetoNum = dados.rotinas_teto == null ? null : Number(dados.rotinas_teto);
        st.rotinasTeto = tetoNum != null && Number.isFinite(tetoNum) && tetoNum > 0 ? tetoNum : null;
        st.rotinasTotalPendentes = Number.isFinite(Number(dados.rotinas_total_pendentes))
          ? Math.max(0, Number(dados.rotinas_total_pendentes))
          : st.dados.rotinas.length;
      }
      st.situacao[k] = 'ok';
    } catch (e) {
      if (e instanceof ErroApi && (e.status === 404 || e.status === 501)) st.situacao[k] = 'ausente';
      else if (!(e instanceof ErroApi && e.status === 401)) {
        st.situacao[k] = 'erro';
        st.erro[k] = e;
      }
    }
  })).finally(() => {
    st.carregando = null;
    // sempre pela render: a base zera os contadores e só então somamos os do núcleo (sem contar em dobro);
    // com a lista parada, a render não vem e os contadores do selo e do sino saem por notarParada
    if (daPessoa) v.render();
    else deFora(v);
  });
  return st.carregando;
}



// ---------------------------------------------------------------------------
// Dúvidas
// ---------------------------------------------------------------------------
function secaoDuvidas(v, compacta) {
  const st = v.n3a;
  const lista = duvidasVisiveis(st);
  if (!lista.length) return compacta ? null : estadoCarga(v, 'duvidas', '', '');
  return h('section.n3a-porti-sec', { 'aria-label': 'Dúvidas dos agentes (núcleo)' },
    h('ul.lista', lista.map((d) => h('li.porti-item', cartaoDuvida(v, d)))));
}

function cartaoDuvida(v, d) {
  st0(v).cartoes ||= new Map();
  const chave = `d:${d.id}`;
  const rascunhoChave = String(d.id);
  const sessaoId = resolverSessaoDaDuvida(d);
  const antigaOuRespondida = Boolean(d.respondida || (d.estado && d.estado !== 'aberta'));
  const assinatura = `${assin(d)}|${sessaoId}`;
  const antigo = v.n3a.cartoes.get(chave);
  // sem conversa (dúvida de rotina), o chat começa no clique
  const chatRotina = (card) => (!sessaoId && duvidaDeRotina(d) && !antigaOuRespondida && souPessoa() && d.pode_responder !== false
    ? { v, d, card } : null);
  const temFoco = typeof document !== 'undefined' && document.activeElement && antigo && antigo.el && typeof antigo.el.contains === 'function' && antigo.el.contains(document.activeElement);
  const temDesfazer = Boolean(antigo && antigo.el && antigo.el.getAttribute && antigo.el.getAttribute('data-desfazer-ativo') === '1');
  // anti-clobbering: o cartão (com o que já foi digitado, foco ou contagem ativa) é reaproveitado entre recargas
  if (antigo && (temFoco || temDesfazer || antigo.assin === assinatura)) {
    sincronizarBotaoAbrirChatNoCab(antigo.el, sessaoId, chatRotina(() => antigo.el));
    if (!temFoco && rascunhosDuvida.has(rascunhoChave) && antigo.campo.value !== rascunhosDuvida.get(rascunhoChave)) {
      antigo.campo.value = rascunhosDuvida.get(rascunhoChave);
    }
    return antigo.el;
  }
  const campo = h('input.campo', { type: 'text', maxlength: '20000', placeholder: 'Responder…', 'aria-label': `Resposta para a dúvida ${txt(d.titulo || d.pergunta)}` });
  if (rascunhosDuvida.has(rascunhoChave)) campo.value = rascunhosDuvida.get(rascunhoChave);
  else if (antigo) campo.value = antigo.campo.value;
  campo.addEventListener('input', () => rascunhosDuvida.set(rascunhoChave, campo.value));
  const erro = h('div.alerta', { role: 'alert', hidden: true });
  const int = new Intencao();
  const responder = async (corpoExtra) => {
    if (!souPessoa()) return mostrar(erro, 'Só uma pessoa responde dúvidas (S-24).');
    const corpo = { ...corpoExtra, origem_entrada: 'app' };
    if (typeof d.resumo === 'string') corpo.resumo = d.resumo;
    if (typeof d.visto_ate_evento_id === 'string') corpo.visto_ate_evento_id = d.visto_ate_evento_id;
    try {
      const r = await int.executar(`/api/v1/por-ti/duvidas/${enc(d.id)}/responder`, { metodo: 'POST', corpo });
      if (r) {
        const respTxt = corpoExtra && typeof corpoExtra.texto === 'string' && corpoExtra.texto.trim()
          ? corpoExtra.texto.trim()
          : (Array.isArray(corpoExtra && corpoExtra.opcoes) && corpoExtra.opcoes.length ? corpoExtra.opcoes.join(', ') : 'respondida');
        marcarDuvidaEncerradaLocal(v, d, 'respondida', respTxt);
        avisar('Dúvida respondida.');
        emitir('orq-estado');
        emitir('contador');
        v.render();
      }
    } catch (e) {
      // resumo divergente ou conflito de pré-condição: não foi respondida, fica com o recado do servidor
      if (e && e.status === 409 && !resumoDivergente(e) && conflitoDuvidaJaEncerrada(e)) {
        marcarDuvidaEncerradaLocal(v, d, 'respondida');
        avisar('Dúvida já respondida.');
        emitir('orq-estado');
        emitir('contador');
        v.render();
        return;
      }
      if (!(e instanceof ErroApi && e.status === 401)) {
        const msgErro = `${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`;
        mostrar(erro, msgErro);
        avisar(msgErro, true);
      }
    }
  };
  const ops = Array.isArray(d.opcoes) ? d.opcoes.filter((o) => o && (typeof o === 'string' || typeof o.id === 'string')).slice(0, 12) : [];
  const acoesFiscais = acoesFiscaisDaDuvida(d);
  const slotDesfazer = h('div.n3a-desfazer-slot', { hidden: true });
  let desfazerAtivo = null;
  let opsEl = null;
  const btResponder = botao('Responder', { classe: 'primario pequeno', 'data-acao': 'duvida-responder' }, () => enviarLivre());
  const travarOpcoes = (tr) => {
    if (opsEl) for (const bt of opsEl.querySelectorAll('button')) bt.disabled = tr;
    campo.disabled = tr;
    btResponder.disabled = tr;
  };
  const escolherOpcao = (id, rotulo, idx) => {
    if (!souPessoa()) return mostrar(erro, 'Só uma pessoa responde dúvidas (S-24).');
    if (desfazerAtivo) return;
    const acaoFiscal = acoesFiscais.find((a) => a.rotulo === rotulo) || acoesFiscais[idx] || null;
    const planoSubida = !acaoFiscal ? resolverPlanoOpcaoDuvida(d, rotulo) : null;
    travarOpcoes(true);
    if (el && el.setAttribute) el.setAttribute('data-desfazer-ativo', '1');
    v.n3a.desfazeres ||= new Set();
    desfazerAtivo = criarContagemDesfazer({
      rotulo: planoSubida ? `${rotulo} (executar agora)` : rotulo,
      duracaoMs: v.n3aDesfazerMs ?? DESFAZER_MS,
      cont: slotDesfazer,
      aoConfirmar: async () => {
        if (desfazerAtivo) v.n3a.desfazeres.delete(desfazerAtivo);
        desfazerAtivo = null;
        if (el && el.removeAttribute) el.removeAttribute('data-desfazer-ativo');
        if (acaoFiscal) {
          try {
            const res = await executarAcaoFiscalDuvida(d, acaoFiscal);
            marcarDuvidaEncerradaLocal(v, d, 'entregue', rotulo);
            avisar((res && res.resumo) || 'Ação executada.');
            emitir('orq-estado');
            emitir('contador');
            v.render();
          } catch (e) {
            if (e && e.status === 409 && conflitoDuvidaJaEncerrada(e)) {
              marcarDuvidaEncerradaLocal(v, d, 'entregue', rotulo);
              avisar('Dúvida já respondida.');
              emitir('orq-estado');
              emitir('contador');
              v.render();
              return;
            }
            travarOpcoes(false);
            if (!(e instanceof ErroApi && e.status === 401)) {
              const msgErro = mensagemAmigavel(e);
              mostrar(erro, msgErro);
              avisar(msgErro, true);
            }
          }
          return;
        }
        if (planoSubida) {
          const res = await executarPlanoOpcaoDuvida(d, planoSubida, rotulo, { preferirV1: true });
          if (res.ok && res.duvidaRespondida) {
            marcarDuvidaEncerradaLocal(v, d, 'respondida', rotulo);
            avisar(`${res.sucessos.length} ação(ões) executada(s) e dúvida respondida.`);
            v.render();
          } else {
            travarOpcoes(false);
            mostrar(erro, res.falhas[0] || 'Alguma ação falhou; confira os detalhes.');
            v.render();
          }
          return;
        }
        responder({ opcoes: [id] }).finally(() => {
          if (!d.respondida) travarOpcoes(false);
        });
      },
      aoDesfazer: () => {
        if (desfazerAtivo) v.n3a.desfazeres.delete(desfazerAtivo);
        desfazerAtivo = null;
        if (el && el.removeAttribute) el.removeAttribute('data-desfazer-ativo');
        travarOpcoes(false);
        avisar('Envio cancelado.');
      },
    });
    v.n3a.desfazeres.add(desfazerAtivo);
  };
  opsEl = souPessoa() && ops.length ? h('div.perm-opcoes', ops.map((o, idx) => {
    const id = typeof o === 'string' ? o : o.id;
    const rotulo = typeof o === 'string' ? o : txt(o.rotulo, o.id);
    const acaoFiscal = acoesFiscais.find((a) => a.rotulo === rotulo) || acoesFiscais[idx] || null;
    const planoSubida = !acaoFiscal ? resolverPlanoOpcaoDuvida(d, rotulo) : null;
    const b = botao('', {
      classe: planoSubida ? 'primario pequeno' : 'pequeno',
      'data-opcao': id,
      'data-executa-acao': planoSubida ? '1' : undefined,
      title: planoSubida ? `Executa agora (${planoSubida.itens.length} item(ns)) e responde a dúvida` : undefined,
    }, () => escolherOpcao(id, rotulo, idx));
    revelarEm(b, rotulo);
    if (planoSubida) b.append(' ', h('span.n3a-op-exec-tag', '· executa agora'));
    return b;
  })) : null;
  const enviarLivre = () => {
    if (desfazerAtivo || campo.disabled) return;
    const t = campo.value.trim();
    if (t) responder({ texto: t });
  };
  campo.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.shiftKey && !e.isComposing && !desfazerAtivo && !campo.disabled) {
      e.preventDefault();
      enviarLivre();
    }
  });
  const titTxt = cortarPontas(txt(d.titulo));
  const pergTxt = cortarPontas(txt(d.pergunta));
  const textoPerg = titTxt && pergTxt && titTxt !== pergTxt
    ? `${titTxt}\n\n${pergTxt}`
    : (titTxt || pergTxt || 'Dúvida sem descrição');
  const areaDuv = txt(d.area_trabalho || d.area).trim() || estado.areaAtiva;
  const pergEl = h('div.duv-pergunta');
  renderizarTextoDuvida(pergEl, textoPerg, { areaAtiva: areaDuv });
  let ctxEl = null;
  const ctxBruto = txt(d.contexto);
  if (ctxBruto.trim()) {
    ctxEl = h('div.duv-contexto.n3a-contexto');
    renderizarTextoDuvida(ctxEl, ctxBruto.slice(0, 4000), { areaAtiva: areaDuv });
  }
  const elAudio = h('div.n3a-ditado', { hidden: true, role: 'status', 'aria-live': 'polite' });
  const audioCtl = souPessoa() && !antigaOuRespondida ? ligarAudioNoCampo({ campo, painel: elAudio, compacto: true, recuperar: false, aoInserir: () => rascunhosDuvida.set(rascunhoChave, campo.value) }) : null;
  const btCofre = souPessoa() && !antigaOuRespondida
    ? botao('Chave', {
      classe: 'fantasma pequeno',
      'data-acao': 'duvida-salvar-chave',
      title: 'Guardar token/credencial no cofre e citar nesta dúvida sem expor o valor',
    }, async () => {
      const m = await import('./n3a-compositor.js');
      await m.dialogoSegredo({
        campo,
        aoInserir: () => rascunhosDuvida.set(rascunhoChave, campo.value),
      });
    })
    : null;
  const btDescartar = souPessoa()
    ? botao(antigaOuRespondida ? 'Apagar' : 'Descartar', {
      classe: 'fantasma pequeno',
      'data-acao': 'duvida-descartar',
    }, () => descartarDuvidaOtimista(d, {
      preferirV1: true,
      aoMudar: () => {
        v.n3a.cartoes.delete(chave);
        v.render();
      },
    }))
    : null;
  const acoesRodape = [];
  if (antigaOuRespondida && btDescartar) acoesRodape.push(btDescartar);
  const rotina = chatRotina(() => el);
  const el = h('article.cartao.permissao.duvida.n3a-duvida', { 'data-duvida-n3a': txt(d.id) },
    h('div.perm-cab',
      criarAvatar(txt(d.agente, 'agente'), 'esperando_permissao', 'm', undefined, { animar: false }),
      h('div.perm-id',
        h('div.perm-titulo', d.agente ? `@${txt(d.agente)}` : 'Dúvida'),
        h('div.perm-sessao',
          d.agente ? h('span.selo.vez', 'Dúvida') : null,
          d.origem ? h('span.selo', txt(d.origem)) : null,
          d.criado_em ? h('span.apoio', formatarHoraAviso(d.criado_em)) : null)),
      h('div.perm-cab-acoes',
        sessaoId ? criarBotaoAbrirChat(sessaoId) : (rotina ? criarBotaoAbrirChatRotina(v, d, rotina.card) : null),
        botao('Ouvir', { classe: 'fantasma pequeno', icone: 'altoFalante', 'data-acao': 'ouvir-duvida', title: 'Ouvir dúvida em voz alta' }, () => ouvirTexto(textoPerg)))),
    pergEl,
    ctxEl,
    antigaOuRespondida ? null : opsEl,
    slotDesfazer,
    souPessoa() && !antigaOuRespondida ? elAudio : null,
    souPessoa()
      ? (antigaOuRespondida
        ? null
        : h('div.acoes.duv-acoes', campo, audioCtl.btMic, audioCtl.inputArquivo, btCofre, btResponder, btDescartar))
      : h('div.perm-nota', 'Só uma pessoa responde dúvidas.'),
    erro,
    acoesRodape.length ? h('div.acoes', acoesRodape) : null,
  );
  v.n3a.cartoes.set(chave, { el, campo, assin: assinatura });
  return el;
}

const st0 = (v) => v.n3a;
const resumoDivergente = (e) => !!(e && typeof e.codigo === 'string' && e.codigo.endsWith('.resumo_divergente'));
const assin = (x) => JSON.stringify([x.id, x.titulo, x.pergunta, x.contexto, x.opcoes, x.situacao, x.lido, x.respondida]);
// Envio: qualquer mudança no que sai (destino, assunto, canal, prévia, resumo) refaz o cartão e
// volta ao passo 1; "Sim, enviar agora" nunca confirma um conteúdo que a pessoa não viu.
const assinEnvio = (x) => JSON.stringify([x.id, x.situacao, x.canal, x.destinatario, x.destino, x.assunto, x.previa, x.conteudo, x.resumo, x.agente, x.app]);
const mostrar = (el, m) => {
  el.hidden = !m;
  el.textContent = m || '';
};


function abrirFiltroRevisao(pedido, aoSalvarEAprovar, aoErro) {
  // marcador estável para filtros-revisao: data-acao 'envio-sempre-liberar'
  import('./n4t-filtros-revisao.js')
    .then((m) => m.abrirModalCriarFiltroDePedido(pedido, { aoSalvarEAprovar }))
    .catch((err) => aoErro && aoErro(err));
}

configurarAvisosDeps({ aoCarregar: carregar });
configurarAcoesDeps({ cartaoDuvida, aoCarregar: carregar, abrirFiltroRevisao });
