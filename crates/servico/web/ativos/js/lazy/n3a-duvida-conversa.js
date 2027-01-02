// Leo: a dúvida aberta da conversa aparece na própria conversa, logo acima do campo de
// mensagem, com as opções para responder ali. Antes a sessão ficava "Esperando ok" sem nada
// para responder nela (a dúvida só aparecia em Por ti › Dúvidas).
// Carregado sob demanda por n3a-topo-conversa.js (0 B na Faixa 1).
// CSP C-8 / Trusted Types: só h(), textContent e revelarEm; zero estilo inline.

import { h, botao, limpar } from '../dom.js';
import { revelarEm } from '../revelar.js';
import { estado, duvidaAberta, podeEscrever, respostaDuvida, emitir } from '../estado.js';
import { opcoesDaDuvida } from '../vistas.js';
import { api, chamar, enc, novaChave, mensagemAmigavel } from '../api.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import { ligarAudioNoCampo } from './n3a-ditado.js';
import { ouvirTexto } from './n3a-narrador.js';
import { garantirCss, dialogoSegredo, ligarAlertaSegredo } from './n3a-compositor.js';
import { sincronizarPermissoesNaDuvida } from './n3a-duvida-permissoes.js';
import {
  resolverPlanoOpcaoDuvida,
  executarPlanoOpcaoDuvida,
  sincronizarAcoesNaDuvida,
} from './n3a-duvida-acoes.js';
import { sincronizarChavesNaDuvida } from './n3a-duvida-chaves.js';
import { vincularArquivosNaDuvida } from './n3a-conversa.js';

/** : o "Resposta enviada: …" do cartão enquanto a resposta dada aqui vai ao servidor. */
export function ecoRespostaDuvida(d) {
  const r = respostaDuvida.get(String(d.id));
  return r && !r.ok ? h('p.perm-nota', { role: 'status', 'data-enviando': '1' }, `Resposta enviada: ${r.resp}`) : null;
}

/** Extrai ações 1-clique registradas em dúvidas `modo === 'fiscal-acao'`. */
export function acoesFiscaisDaDuvida(d) {
  if (!d || d.modo !== 'fiscal-acao') return [];
  let bruto = d.acoes;
  if (!Array.isArray(bruto)) {
    let dados = d.dados;
    if (typeof dados === 'string' && dados.trim()) {
      try { dados = JSON.parse(dados); } catch { dados = null; }
    }
    bruto = dados && Array.isArray(dados.acoes) ? dados.acoes : [];
  }
  return bruto.filter((a) => a && typeof a.acao === 'string' && Array.isArray(a.entregas) && a.entregas.length);
}

/** Executa ação 1-clique do Fiscal de Subidas (`POST /api/orq/subidas/fiscal/executar`). */
export async function executarAcaoFiscalDuvida(d, acaoFiscal) {
  const corpo = {
    acao: acaoFiscal.acao,
    entregas: acaoFiscal.entregas,
    duvida_id: Number(d.id),
  };
  if (typeof acaoFiscal.pararConversa === 'boolean') corpo.parar_conversa = acaoFiscal.pararConversa;
  else if (typeof acaoFiscal.parar_conversa === 'boolean') corpo.parar_conversa = acaoFiscal.parar_conversa;
  return chamar('/api/orq/subidas/fiscal/executar', {
    metodo: 'POST',
    corpo,
    chave: novaChave(),
  });
}

export function conflitoDuvidaJaEncerrada(e) {
  if (!e || e.status !== 409) return false;
  const cod = typeof e.codigo === 'string' ? e.codigo : '';
  if (cod === 'duvida.ja_respondida' || cod === 'duvida.ja_resolvida' || cod === 'duvida.encerrada') {
    return true;
  }
  if (cod.endsWith('.resumo_divergente')) return false;
  const msg = String(e.message || '');
  if (!msg) return true;
  if (/botão próprio|em andamento|não corresponde|só entregas|migration|conversa dona|não pode entrar|não está mais ao alcance|usuário local|resposta pronta mudou|só executa as respostas prontas|mudou agora há pouco|não é mais a que a tela mostrou/i.test(msg)) {
    return false;
  }
  return /j[aá] (?:foi )?(?:respondida|resolvida|encerrada)|n[aã]o est[aá] aberta para execu[çc][aã]o/i.test(msg);
}

function sincronizarDuvidaNasListas(id, { respondida, estadoAlvo }) {
  const listas = [
    Array.isArray(estado.orqDuvidas) ? estado.orqDuvidas : [],
    estado.n3aPorTi && Array.isArray(estado.n3aPorTi.duvidas) ? estado.n3aPorTi.duvidas : [],
  ];
  for (const lista of listas) {
    for (const x of lista) {
      if (x && String(x.id) === id) {
        if (respondida !== undefined) x.respondida = respondida;
        if (estadoAlvo) x.estado = estadoAlvo;
      }
    }
  }
}

/**
 * : responde a dúvida com eco na hora (aqui e em Por ti, que carrega este módulo no clique).
 * Enquanto a API não volta, o cartão mostra "Resposta enviada" sem botões; com o ok ele some, e com
 * erro volta como estava. `refazer` redesenha o cartão. Fora da Faixa 1.
 */
export async function responderDuvidaNaTela(d, resp, refazer, opts = {}) {
  const id = String(d.id);
  const r = respostaDuvida.get(id);
  if (!resp || (r && !r.ok)) return;
  respostaDuvida.set(id, { resp, ok: false, em: Date.now() });
  refazer();
  const executarAcao = !opts || opts.executarAcao !== false;
  const acoesFiscais = executarAcao ? acoesFiscaisDaDuvida(d) : [];
  const acaoFiscal = acoesFiscais.find((a) => a.rotulo === resp) || null;
  const planoSubida = executarAcao && !acaoFiscal ? resolverPlanoOpcaoDuvida(d, resp) : null;
  try {
    if (acaoFiscal) {
      const res = await executarAcaoFiscalDuvida(d, acaoFiscal);
      respostaDuvida.set(id, { resp, ok: true, em: Date.now() });
      d.respondida = true;
      d.estado = 'entregue';
      sincronizarDuvidaNasListas(id, { respondida: true, estadoAlvo: 'entregue' });
      avisar((res && res.resumo) || 'Ação executada.');
    } else if (planoSubida) {
      const res = await executarPlanoOpcaoDuvida(d, planoSubida, resp, { preferirV1: false });
      if (res.ok && res.duvidaRespondida) {
        respostaDuvida.set(id, { resp, ok: true, em: Date.now() });
        d.respondida = true;
        d.estado = 'respondida';
        sincronizarDuvidaNasListas(id, { respondida: true, estadoAlvo: 'respondida' });
        avisar(`${res.sucessos.length} ação(ões) executada(s) e dúvida respondida.`);
      } else {
        respostaDuvida.delete(id);
        avisar(res.falhas[0] || 'Alguma ação falhou; confira os detalhes.', 'erro');
      }
    } else {
      const corpo = d.modo === 'fiscal-acao' ? { resposta: resp, jeito: 'pedido' } : { resposta: resp };
      await api.orqResponderDuvida(d.id, corpo);
      respostaDuvida.set(id, { resp, ok: true, em: Date.now() });
      d.respondida = true;
      d.estado = 'respondida';
      sincronizarDuvidaNasListas(id, { respondida: true, estadoAlvo: 'respondida' });
      avisar('Dúvida respondida.');
    }
    emitir('orq-estado');
    emitir('contador');
  } catch (e) {
    if (conflitoDuvidaJaEncerrada(e)) {
      respostaDuvida.set(id, { resp, ok: true, em: Date.now() });
      const estadoAlvo = d.modo === 'fiscal-acao' ? 'entregue' : 'respondida';
      d.respondida = true;
      d.estado = estadoAlvo;
      sincronizarDuvidaNasListas(id, { respondida: true, estadoAlvo });
      avisar('Dúvida já respondida.');
      emitir('orq-estado');
      emitir('contador');
    } else {
      respostaDuvida.delete(id);
      avisar(mensagemAmigavel(e), 'erro');
    }
  }
  refazer();
}

export async function descartarDuvidaNaTela(d, { aoMudar, preferirV1 = false } = {}, descartadas = null, rascunhos = null) {
  if (!d || d.id === undefined || d.id === null) return;
  const idStr = String(d.id);
  if (descartadas) descartadas.add(idStr);
  if (rascunhos) rascunhos.delete(idStr);
  const viaOrq = () => api.orqDescartarDuvida(d.id);
  const corpoV1 = d.resumo ? { resumo: d.resumo, ...(d.visto_ate_evento_id ? { visto_ate_evento_id: d.visto_ate_evento_id } : {}), origem_entrada: 'app' } : {};
  const viaV1 = () => chamar(`/api/v1/por-ti/duvidas/${enc(d.id)}/descartar`, { metodo: 'POST', corpo: corpoV1, chave: novaChave() });
  try {
    try {
      await (preferirV1 ? viaV1() : viaOrq());
    } catch (e) {
      if (e && e.status === 404) await (preferirV1 ? viaOrq() : viaV1());
      else throw e;
    }
    d.estado = 'descartada';
    sincronizarDuvidaNasListas(idStr, { estadoAlvo: 'descartada' });
    avisar('Dúvida descartada.');
    emitir('orq-estado');
    emitir('contador');
  } catch (e) {
    if (e && (e.status === 404 || (e.status === 409 && conflitoDuvidaJaEncerrada(e)))) {
      const estadoAlvo = e.status === 409 ? 'respondida' : 'descartada';
      d.estado = estadoAlvo;
      if (e.status === 409) d.respondida = true;
      sincronizarDuvidaNasListas(idStr, { respondida: e.status === 409 ? true : undefined, estadoAlvo });
      avisar(e.status === 409 ? 'Dúvida já respondida.' : 'Dúvida descartada.');
      emitir('orq-estado');
      emitir('contador');
      return;
    }
    if (descartadas) descartadas.delete(idStr);
    if (typeof aoMudar === 'function') aoMudar();
    emitir('contador');
    avisar(mensagemAmigavel(e), 'erro');
  }
}

export async function acionarAudioDuvida({ ctlRef, campo, botao: bt, painel, inArq, arquivo, chave, rascunhos }) {
  if (!ctlRef.ctl) {
    const m = await import('./n3a-ditado.js');
    ctlRef.ctl = m.criarDitado({
      campo,
      botao: bt,
      painel,
      recuperar: false,
      aoArquivo: () => inArq.click(),
      aoInserir: () => { if (rascunhos) rascunhos.set(chave, campo.value); },
    });
  }
  if (arquivo) return ctlRef.ctl.enviarArquivo(arquivo);
  return ctlRef.ctl.alternar();
}

const duvidasRecolhidas = new Set();

/** Dúvidas abertas da conversa `conversaId`, da mais antiga para a mais nova. */
export function duvidasAbertasDaConversa(conversaId, lista = estado.orqDuvidas) {
  const cid = conversaId === undefined || conversaId === null ? '' : String(conversaId);
  if (!cid || cid === '0' || !Array.isArray(lista)) return [];
  return lista
    .filter((d) => d && duvidaAberta(d) && String(d.conversa_id) === cid)
    .sort((a, b) => Number(a.id) - Number(b.id));
}

function cartaoDuvidaConversa(d, aoMudar) {
  const id = d.id;
  const textoPerg = txt(d.pergunta || d.texto || d.titulo, 'Dúvida sem descrição');
  const pergunta = h('div.duv-pergunta');
  revelarEm(pergunta, textoPerg);
  vincularArquivosNaDuvida(pergunta, { areaAtiva: txt(d.area_trabalho || d.area).trim() || estado.areaAtiva });
  // : no clique o cartão vira "Resposta enviada" sem botões; some quando a API confirma.
  const eco = ecoRespostaDuvida(d);
  const chaveRec = String(id);
  if (eco) duvidasRecolhidas.delete(chaveRec);
  const recolhida = duvidasRecolhidas.has(chaveRec) && !eco;
  const escreve = podeEscrever() && !eco;
  const campo = h('input.campo', {
    type: 'text',
    placeholder: 'Responder diretamente…',
    'aria-label': `Resposta para a dúvida #${id}`,
  });
  const elAudio = h('div.n3a-ditado', { hidden: true, role: 'status', 'aria-live': 'polite' });
  const audioCtl = escreve ? ligarAudioNoCampo({ campo, painel: elAudio, compacto: true, recuperar: false }) : null;
  const enviar = (valor, acao = false) => responderDuvidaNaTela(d, String(valor ?? campo.value).trim(), aoMudar, { executarAcao: acao });
  campo.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' && !e.isComposing && !e.shiftKey && !e.ctrlKey && !e.altKey && !e.metaKey) {
      e.preventDefault();
      enviar();
    }
  });
  const ops = opcoesDaDuvida(d.opcoes);
  const btOuvir = botao('Ouvir', { classe: 'fantasma pequeno', icone: 'altoFalante', 'data-acao': 'ouvir-duvida', title: 'Ouvir dúvida em voz alta' }, () => ouvirTexto(textoPerg));
  let cartao = null;
  const btRecolher = !eco
    ? botao(recolhida ? 'Ver dúvida' : 'Recolher', {
        classe: 'fantasma pequeno',
        'data-acao': 'recolher-duvida',
        'aria-expanded': recolhida ? 'false' : 'true',
        title: recolhida ? 'Expandir dúvida para responder' : 'Recolher dúvida para ler a conversa',
      }, () => {
        const agora = !duvidasRecolhidas.has(chaveRec);
        if (agora) duvidasRecolhidas.add(chaveRec);
        else duvidasRecolhidas.delete(chaveRec);
        if (cartao) {
          cartao.classList.toggle('recolhida', agora);
          cartao.setAttribute('data-recolhida', agora ? '1' : '0');
        }
        btRecolher.textContent = agora ? 'Ver dúvida' : 'Recolher';
        btRecolher.setAttribute('aria-expanded', agora ? 'false' : 'true');
        btRecolher.setAttribute('title', agora ? 'Expandir dúvida para responder' : 'Recolher dúvida para ler a conversa');
      })
    : null;
  const btCofre = escreve
    ? botao('Chave', {
      classe: 'fantasma pequeno',
      'data-acao': 'duvida-salvar-chave',
      title: 'Guardar token/credencial no cofre e citar nesta dúvida sem expor o valor',
    }, () => dialogoSegredo({ campo }))
    : null;
  cartao = h(`article.cartao.permissao.duvida${recolhida ? '.recolhida' : ''}`, {
    'data-duvida': String(id),
    'data-recolhida': recolhida ? '1' : '0',
    'aria-busy': eco ? 'true' : 'false',
  },
    h('div.perm-cab',
      h('div.perm-titulo', `Dúvida #${id} esperando tua resposta`),
      h('div.duv-cab-acoes', btOuvir, btRecolher)),
    pergunta,
    eco,
    escreve && ops.length
      ? h('div.perm-opcoes', ops.map((op) => {
        const plano = resolverPlanoOpcaoDuvida(d, op);
        const bt = botao(op, {
          classe: plano ? 'primario pequeno' : 'pequeno',
          'data-executa-acao': plano ? '1' : undefined,
          title: plano ? `Executa agora (${plano.itens.length} item(ns)) e responde a dúvida` : undefined,
        }, () => enviar(op, true));
        if (plano) bt.append(' ', h('span.n3a-op-exec-tag', '· executa agora'));
        return bt;
      }))
      : null,
    escreve ? elAudio : null,
    escreve
      ? h('div.acoes.duv-acoes', campo, audioCtl.btMic, audioCtl.inputArquivo, btCofre, botao('Responder', { classe: 'primario pequeno' }, () => enviar()))
      : eco ? null : h('div.perm-nota', { 'data-somente-leitura': '1' }, 'Somente leitura nesta área: quem responde é quem opera a área.'),
  );
  if (!eco) {
    garantirCss();
    sincronizarPermissoesNaDuvida(cartao, d, {
      sessaoId: txt(d.sessao || ''),
      preferirV1: false,
      lerTextoLivre: () => campo.value,
      aoDuvidaRespondida: aoMudar,
      aoMudar,
    });
    sincronizarAcoesNaDuvida(cartao, d, {
      preferirV1: false,
      aoDuvidaRespondida: aoMudar,
      aoMudar,
    });
    sincronizarChavesNaDuvida(cartao, d, {
      sessaoId: txt(d.sessao || ''),
      aoChaveGuardada: (nome) => {
        if (!campo.value.trim()) campo.value = `Chave <${nome}> guardada no cofre.`;
      },
      aoMudar,
    });
    if (escreve) ligarAlertaSegredo(campo, cartao, { antesDe: cartao.querySelector('.duv-acoes') });
  }
  return cartao;
}

/**
 * Mostra no `alvo` as dúvidas abertas da conversa `conversaId` (ou o esconde, sem nenhuma).
 * Só refaz o conteúdo quando a lista muda. Devolve quantas dúvidas mostra.
 */
export function atualizarDuvidaConversa(alvo, conversaId) {
  if (!alvo) return 0;
  const lista = duvidasAbertasDaConversa(conversaId);
  const permsAssin = lista
    .map((d) => (Array.isArray(d.permissoes_vinculadas)
      ? d.permissoes_vinculadas.map((p) => `${p.id}:${p.estado}:${p.expirado ? 1 : 0}`).join(';')
      : ''))
    .join('|');
  const assin = `${conversaId ?? ''}|${lista.map((d) => d.id).join(',')}|${permsAssin}`;
  if (alvo.__assinDuvida === assin) return lista.length;
  alvo.__assinDuvida = assin;
  alvo.hidden = lista.length === 0;
  const refazer = () => {
    alvo.__assinDuvida = '';
    atualizarDuvidaConversa(alvo, conversaId);
  };
  const abertasSet = new Set(lista.map((d) => String(d.id)));
  if (lista.length === 0) duvidasRecolhidas.clear();
  else {
    for (const rid of [...duvidasRecolhidas]) {
      if (!abertasSet.has(rid)) duvidasRecolhidas.delete(rid);
    }
  }
  const rotPilula = lista.length === 1
    ? '1 dúvida esperando resposta — Abrir'
    : `${lista.length} dúvidas esperando resposta — Abrir`;
  const pilula = lista.length
    ? h('button.n3a-duvida-pilula', {
      type: 'button',
      'data-acao': 'abrir-duvida-pilula',
      'aria-expanded': 'false',
    }, h('span', rotPilula))
    : null;
  if (pilula) {
    pilula.addEventListener('click', () => {
      alvo.removeAttribute('data-pilula');
      alvo.setAttribute('data-expandida-manual', '1');
      pilula.setAttribute('aria-expanded', 'true');
    });
  }
  limpar(alvo, pilula, ...lista.map((d) => cartaoDuvidaConversa(d, refazer)));
  if (lista.length && alvo.getAttribute('data-expandida-manual') !== '1') {
    const alto = typeof alvo.getBoundingClientRect === 'function' ? alvo.getBoundingClientRect().height : 0;
    if (lista.length > 1 || alto > 180) {
      alvo.setAttribute('data-pilula', '1');
      if (pilula) pilula.setAttribute('aria-expanded', 'false');
    } else {
      alvo.removeAttribute('data-pilula');
    }
  } else if (!lista.length) {
    alvo.removeAttribute('data-pilula');
    alvo.removeAttribute('data-expandida-manual');
  }
  return lista.length;
}
