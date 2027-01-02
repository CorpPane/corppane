// N3-A · conversa avançada (CADERNO-TELA-N3b W-76..W-81 + EMENDAS EM-N3b/EM-T5), carregada sob demanda
// pela Conversa (conversa.js → n3aFaz). Estende, não reescreve: o fluxo, a hidratação e a fila base
// continuam em conversa.js; aqui ficam o seletor "Entrar já / Pôr na fila", o cartão de pergunta
// estruturada (pergunta.pedida / pergunta.respondida), a troca de conta da conversa (GET/PUT
// /api/v1/sessoes/{s}/conta), o cartão de login vencido, a barra de contexto/cache/limite/2º plano,
// a paleta / e @, anexos por referência, Agendar, Ditar e a interceptação de segredo (CONV-24).
// CSP C-8 / Trusted Types: só h() e textContent; nenhum estilo inline.

import { h, botao, limpar, icone } from '../dom.js';
import { api, chamar, novaChave, Intencao, ErroApi, mensagemAmigavel, enc } from '../api.js';
import { abrirDialogo, avisar } from '../dialogos.js';
import { revelarEm, contarOcultos } from '../revelar.js';
import { estado, emitir, ouvir, vistaVisivel, ehSoApps, normalizarAreas, souAdmin } from '../estado.js';
import { criarAvatar } from '../avatar.js';
import { txt, dataHora, horaCurta, milhar, tokensCurto } from '../util.js';
import { Paleta, Anexos, ligarSoltar, protegerSegredos, dialogoAgendar, dialogoSegredo, ligarAlertaSegredo, garantirCss, inserirAntes, RE_MIDIA } from './n3a-compositor.js';
import { mascararSegredosNaConversa, mascararSegredosNaFila } from './n3a-mascara-segredo.js';
import { marcarLeitura, numCursor } from './n3a-leituras.js';
import { realcarBlocosNaConversa } from './realce-codigo.js';
import { tabelasNaProsa, copiaDoFragmento } from './n3a-tabela-chat.js';
import { ligarMarkdownChat } from './n3a-markdown-chat.js';
import { ligarSimbolos } from './simbolos-agentes.js';
import { ligarTopoConversa, atualizarTopoConversa } from './n3a-topo-conversa.js';
import { limparEsperaLocalAoEnviar } from './n3a-subir-ok.js';
import { resolverIdentidadeConversa, copiarTextoSeguro } from './n3a-identidade-conversa.js';
import { ligarNarrador } from './n3a-narrador.js';
import { atualizarBadgeEquipeEsperando } from './n3a-conversa-folha.js';
import { ligarSubAbasSessao, atualizarSubAbasSessao, selecionarFilhaSessao } from './n3a-sessao-filhas.js';
import { iniciarTextoChat } from './n3a-texto-chat.js';
import { ligarCasca } from './n3a-lembrete.js';
import { ehFerramentaNavegador, renderCartaoBrowser } from './browser-cartao.js';
import { ligarTrocaAgente, atualizarTrocaAgente, renderItemTroca } from './n3a-troca-agente.js';
import { renderPerfilTrocado, renderDivisorTurnoEspecial } from './n3a-eventos-turno.js';

export const ESTRATEGIAS = ['entrar_ja', 'enfileirar'];
export const MAX_FILA = 20;
const PRESSAO_LONGA_MS = 500;
const ROT_ESTRATEGIA = { entrar_ja: 'Entrar já', enfileirar: 'Pôr na fila' };

const ocupada = (c) => c.info.estado === 'rodando' || c.info.estado === 'esperando_permissao';
const euPessoa = () => (estado.eu && estado.eu.pessoa) || '';
const souPessoa = () => !estado.eu || !estado.eu.tipo_ator || estado.eu.tipo_ator === 'pessoa';

/** Convidado (não é o dono da sessão) sempre enfileira (W-76). */
export function ehConvidado(c) {
  return !!(c.info.dono && euPessoa() && c.info.dono !== euPessoa());
}

/** O motor anuncia intervenção no meio do turno? (anúncio do agente, rev 5). */
export function motorAceitaEntrarJa(info) {
  const an = (info && info.anuncio) || {};
  const caps = an.capacidades || {};
  const lista = (v) => Array.isArray(v) && v.includes('entrar_ja');
  // contrato: capacidades é o agentCapabilities do ACP (objeto); a prioridade entra em prioridades_envio
  return an.entrar_ja === true || lista(an.prioridades_envio) || lista(an.prioridades) || lista(caps) || caps.entrar_ja === true || lista(caps.prioridades_envio);
}

/** Estratégia padrão: entrar_ja só para quem é o único participante e o motor aceita. */
export function estrategiaPadrao(c) {
  if (ehConvidado(c) || !motorAceitaEntrarJa(c.info)) return 'enfileirar';
  const eq = c.info.equipe;
  const compartilhada = !!(eq && Array.isArray(eq.participantes) && eq.participantes.length > 1);
  return compartilhada ? 'enfileirar' : 'entrar_ja';
}

// ---------------------------------------------------------------------------
// Anexos do histórico: o selo do anexo no balão do pedido abre o visualizador.
// O balão é montado pela Conversa (conversa.js, pacote inicial, não muda): aqui o selo de anexo
// que tem `midia_id` só ganha papel de botão, foco e a marca `data-acao="anexo-hist"`.
// ---------------------------------------------------------------------------
const temMidia = (a) => !!a && typeof a.midia_id === 'string' && RE_MIDIA.test(a.midia_id);

const MOTIVOS_NAO_ENTREGUE = {
  no_sem_suporte: 'o computador onde o agente roda ainda não recebe anexos',
  pasta_indisponivel: 'a pasta de trabalho não aceita a gravação do anexo',
  sem_espaco: 'não há espaço na pasta de trabalho',
  grande_demais: 'o arquivo passa do tamanho que pode ser entregue',
};

/** Frase do porquê de um anexo não ter chegado ao agente (`entregue: false` no item do pedido). */
export function motivoNaoEntregue(a) {
  if (!a || a.entregue !== false) return '';
  return MOTIVOS_NAO_ENTREGUE[a.motivo] || 'a transferência falhou';
}

/** Marca como abríveis os selos de anexo de um balão de pedido (na ordem em que a Conversa os cria). */
export function marcarAnexosDoPedido(it) {
  if (!it || it.tipo !== 'pedido' || !it.el || !Array.isArray(it.anexos)) return 0;
  const selos = Array.from(it.el.querySelectorAll('span.selo')).filter((s) => !s.classList.contains('vez'));
  let n = 0;
  it.anexos.forEach((a, k) => {
    const s = selos[k];
    if (!s || !temMidia(a)) return;
    s.setAttribute('role', 'button');
    s.setAttribute('tabindex', '0');
    s.setAttribute('data-acao', 'anexo-hist');
    s.setAttribute('data-anexo', String(k));
    // o agente não recebeu o conteúdo: o selo diz isso, com o motivo (a pessoa ainda abre o anexo)
    const falta = motivoNaoEntregue(a);
    s.setAttribute('aria-label', `Abrir anexo ${txt(a.nome, 'sem nome')}${falta ? `. Não entregue ao agente: ${falta}` : ''}`);
    s.classList.add('n3a-selo-abre');
    if (falta && s.getAttribute('data-nao-entregue') !== '1') {
      s.setAttribute('data-nao-entregue', '1');
      s.setAttribute('title', `Não entregue ao agente: ${falta}.`);
      s.classList.add('n3a-selo-falta');
      s.append(h('span.n3a-selo-falta-txt', ' · não entregue ao agente'));
    }
    n += 1;
  });
  return n;
}

/** Itens do visualizador para os anexos com mídia de um pedido. O servidor autoriza cada pedido de mídia. */
export function itensDeAnexos(anexos) {
  return (Array.isArray(anexos) ? anexos : []).filter(temMidia).map((a) => {
    const base = `/api/v1/midias/${a.midia_id}`;
    const nome = txt(a.nome, 'anexo');
    return {
      nome,
      mime: txt(a.mime),
      tamanho: Number(a.tamanho) || 0,
      url: base,
      miniatura: `${base}/miniatura?lado=1024`,
      lerTexto: (inicio, etag) => chamar(`${base}/texto?inicio=${enc(inicio)}${etag ? `&etag=${enc(etag)}` : ''}`).then((r) => r.dados),
      baixar: () => {
        const el = h('a', { href: base, download: nome, rel: 'noopener' });
        document.body.append(el);
        if (typeof el.click === 'function') el.click();
        el.remove();
      },
    };
  });
}

/** Clique (ou Enter/espaço) num selo de anexo do histórico: abre o visualizador naquele anexo. */
export async function ativarAnexoDoHistorico(c, alvo) {
  const selo = alvo && typeof alvo.closest === 'function' ? alvo.closest('span[data-acao="anexo-hist"]') : null;
  if (!selo) return null;
  const it = (c.itens || []).find((x) => x && x.tipo === 'pedido' && x.el && x.el.contains(selo));
  const a = it && Array.isArray(it.anexos) ? it.anexos[Number(selo.getAttribute('data-anexo'))] : null;
  if (!temMidia(a)) return null;
  const { abrirVisualizador, tipoDeMidia } = await import('./visualizador.js');
  const comMidia = it.anexos.filter(temMidia);
  const itens = itensDeAnexos(comMidia).map((x) => {
    const tipo = tipoDeMidia(x.nome, x.mime) || 'outro';
    return { ...x, tipo, urlMini: tipo === 'imagem' ? x.miniatura : null, lerTexto: tipo === 'markdown' || tipo === 'texto' ? x.lerTexto : null };
  });
  return abrirVisualizador(itens, comMidia.indexOf(a));
}

function ligarCartaoBrowser(c) {
  if (c.n3aBrowserLigado) return;
  c.n3aBrowserLigado = true;
  const ctx = () => ({ sessao: c.sessao, area: c.info && c.info.area });
  const transformar = (it) => {
    if (!it || it.tipo !== 'ferramenta' || !ehFerramentaNavegador(it.dados)) return false;
    const novo = renderCartaoBrowser(it.el, it, ctx());
    if (it.el && it.el !== novo && typeof it.el.replaceWith === 'function') it.el.replaceWith(novo);
    it.el = novo;
    return true;
  };
  if (typeof c.montarItem === 'function') {
    const montarBase = c.montarItem.bind(c);
    c.montarItem = (it) => {
      if (it && it.tipo === 'ferramenta' && ehFerramentaNavegador(it.dados)) {
        it.el = renderCartaoBrowser(null, it, ctx());
        return it.el;
      }
      return montarBase(it);
    };
  }
  if (typeof c.atualizarItem === 'function') {
    const atualizarBase = c.atualizarItem.bind(c);
    c.atualizarItem = (it) => {
      if (transformar(it)) return it.el;
      return atualizarBase(it);
    };
  }
  for (const it of c.itens || []) transformar(it);
}

function ligarAnexosDoHistorico(c) {
  if (c.n3aSelos || typeof c.atualizarItem !== 'function') return;
  c.n3aSelos = true;
  const base = c.atualizarItem.bind(c);
  c.atualizarItem = (it) => {
    const r = base(it);
    marcarAnexosDoPedido(it);
    return r;
  };
  for (const it of c.itens || []) marcarAnexosDoPedido(it);
  if (!c.raiz || typeof c.raiz.addEventListener !== 'function') return;
  c.raiz.addEventListener('click', (e) => { ativarAnexoDoHistorico(c, e.target); });
  c.raiz.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    const alvo = e.target;
    if (!alvo || typeof alvo.getAttribute !== 'function' || alvo.getAttribute('data-acao') !== 'anexo-hist') return;
    e.preventDefault();
    ativarAnexoDoHistorico(c, alvo);
  });
}

// ---------------------------------------------------------------------------
// Ligação com a Conversa (uma vez por instância)
// ---------------------------------------------------------------------------
export const LEITURA_MIN_MS = 60000;
/**
 * M1-WIRE-2a (CM-25.3): a sessão aberta vira leitura até o último cursor do fluxo (id "g1:<n>" do SSE).
 * Cada leitura vira push silencioso {cat:"leitura"} nos outros aparelhos (e o userVisibleOnly cobra caro),
 * então ela sai só: ao abrir (primeiro cabeçalho com cursor), ao esconder a aba, ao fechar a conversa e,
 * fora disso, no máximo uma vez a cada 60 s e só quando o cursor andou. Só pessoa.
 * `motivo`: 'tempo' (cabeçalho) | 'esconder' | 'sair'.
 */
export function marcarSessaoVista(c, { motivo = 'tempo', agora = Date.now() } = {}) {
  if (!c || !c.sessao) return false;
  if (estado.eu && estado.eu.tipo_ator && estado.eu.tipo_ator !== 'pessoa') return false;
  if (motivo !== 'sair') {
    if (!c.raiz || c.raiz.isConnected === false || !vistaVisivel(c.raiz)) return false;
    if (motivo === 'tempo') {
      if (typeof document !== 'undefined' && document.visibilityState === 'hidden') return false;
      if (c.n3aLidoEm && agora - c.n3aLidoEm < LEITURA_MIN_MS) return false;
    }
  }
  const cur = c.ultimoCursor;
  if (numCursor(cur) < 0 || cur === c.n3aLidoAte) return false;
  c.n3aLidoAte = cur;
  c.n3aLidoEm = agora;
  marcarLeitura('sessao', String(c.sessao), cur, { cru: motivo !== 'tempo' }).catch(() => {});
  return true;
}

export function ligar(c) {
  if (c.n3a) return;
  ligarSimbolos(estado.sessoes);
  // leitura da sessão ao esconder a aba e ao fechar a conversa (nada de relógio)
  if (typeof document !== 'undefined' && typeof document.addEventListener === 'function') {
    c.n3aAoEsconder = () => {
      if (document.visibilityState === 'hidden') marcarSessaoVista(c, { motivo: 'esconder' });
    };
    document.addEventListener('visibilitychange', c.n3aAoEsconder);
  }
  if (typeof c.fechar === 'function') {
    const fecharBase = c.fechar.bind(c);
    c.fechar = (...a) => {
      marcarSessaoVista(c, { motivo: 'sair' });
      if (c.n3aAoEsconder) document.removeEventListener('visibilitychange', c.n3aAoEsconder);
      c.n3aAoEsconder = null;
      return fecharBase(...a);
    };
  }
  // Enviar com a voz a caminho (#105084): o enviar() da Faixa 1 desiste com o campo vazio antes do
  // preparar. Aqui o áudio vira texto primeiro e o envio segue no mesmo clique, como "ditado"; o
  // enviar() já vê o texto no campo e o limpa depois de mandar. Sem crescer a Faixa 1.
  if (typeof c.enviar === 'function') {
    const enviarBase = c.enviar.bind(c);
    c.enviar = async (...a) => {
      if (c.n3aDitado && c.n3aDitado.pendente()) {
        if ((await c.n3aDitado.pararEInserir()) === null) return; // sem fala, falhou ou outro clique já leva o áudio
        c.n3aEnvioDitado = true;
      }
      try {
        return await enviarBase(...a);
      } finally {
        c.n3aEnvioDitado = false;
      }
    };
  }
  garantirCss();
  c.n3a = { tecla, aoDigitar, enviado, preparar, cabecalho };
  c.paleta = new Paleta(c.texto, c.menuCmd, { comandos: () => c.comandos, prefixoId: `cmd-${c.sessao}` });
  c.texto.setAttribute('aria-label', 'Mensagem (/ comandos, @ arquivos e colegas)');

  // anexos por referência: a lista da Conversa é a mesma (enviar() já limpa os mandados)
  c.n3aAnexos = new Anexos(c.elAnexos, c.anexos, { sessao: c.sessao });
  c.renderAnexos = () => {
    c.n3aAnexos.lista = c.anexos;
    c.n3aAnexos.render();
  };
  ligarSoltar(c.compositor, c.texto, (fs) => anexar(c, fs));
  ligarAnexosDoHistorico(c);
  ligarCartaoBrowser(c);

  // botões novos do compositor
  c.btDitar = botao('', { classe: 'fantasma icone n3a-ditar', icone: 'microfone', rotuloAria: 'Falar (Ctrl+Shift+M)', title: 'Falar (Ctrl+Shift+M)', 'aria-pressed': 'false', 'data-acao': 'ditar' }, () => ditar(c));
  c.inputAudioComp = h('input', { type: 'file', accept: 'audio/*,.mp3,.wav,.m4a,.ogg,.webm,.flac', hidden: true, 'aria-hidden': 'true', tabindex: '-1' });
  c.inputAudioComp.addEventListener('change', async () => {
    const f = c.inputAudioComp.files && c.inputAudioComp.files[0];
    c.inputAudioComp.value = '';
    if (f) (await garantirDitado(c)).enviarArquivo(f);
  });
  c.btAgendar = botao('', { classe: 'fantasma icone', icone: 'relogio', rotuloAria: 'Agendar este pedido', 'data-acao': 'agendar' }, () => agendar(c));
  c.btSegredo = botao('', { classe: 'fantasma icone', icone: 'cadeado', rotuloAria: 'Guardar ou citar segredo do cofre (Ctrl+Shift+K)', title: 'Guardar ou citar segredo do cofre (Ctrl+Shift+K)', 'data-acao': 'inserir-segredo' }, () => dialogoSegredo({ campo: c.texto }));
  c.estrategia = estrategiaPadrao(c);
  c.estrategiaEscolhida = false;
  c.btEstrategia = botao('', { classe: 'fantasma pequeno n3a-estrategia', hidden: true, 'data-acao': 'estrategia', 'aria-haspopup': 'false' }, () => alternarEstrategia(c));
  c.elDitado = h('div.n3a-ditado', { hidden: true, role: 'status', 'aria-live': 'polite' });
  // linha própria de ferramentas: a grade anexar | campo | [parar] | enviar fica intacta
  const linha = c.compositor.querySelector('.comp-linha');
  c.n3aFerr = h('div.n3a-comp-ferr', c.btDitar, c.btAgendar, c.btSegredo, c.btEstrategia, c.inputAudioComp);
  if (linha) linha.after(c.n3aFerr);
  else c.compositor.append(c.n3aFerr);
  inserirAntes(c.compositor, c.elDitado, c.compositor.firstChild);
  c.n3aAlertaSegredo = ligarAlertaSegredo(c.texto, c.compositor, { antesDe: c.elDitado });
  ligarPressaoLonga(c);
  c.texto.addEventListener('keydown', (e) => {
    if (e.key && e.key.toLowerCase() === 'm' && e.ctrlKey && e.shiftKey) {
      e.preventDefault();
      ditar(c);
    } else if (e.key && e.key.toLowerCase() === 'k' && e.ctrlKey && e.shiftKey) {
      e.preventDefault();
      dialogoSegredo({ campo: c.texto });
    }
  });
  // CONV-24 na edição de item da fila: impede salvar segredo cru pulando a proteção do compositor.
  if (typeof c.acaoFila === 'function' && !c.__n3aAcaoFilaEnvolvida) {
    c.__n3aAcaoFilaEnvolvida = true;
    const acaoBase = c.acaoFila.bind(c);
    c.acaoFila = async (acao, it, texto, ...resto) => {
      if (acao === 'editar' && typeof texto === 'string' && texto.trim()) {
        const protegido = await protegerSegredos(texto);
        if (protegido === null) return;
        return acaoBase(acao, it, protegido, ...resto);
      }
      return acaoBase(acao, it, texto, ...resto);
    };
  }

  // menu "⋯": copiar ID / UUID, trocar conta (W-78)
  inserirAntes(c.menu, botao('Copiar ID da conversa', { classe: 'fantasma', role: 'menuitem', icone: 'copiar', 'data-acao': 'copiar-id-menu' }, async () => {
    c.fecharMenu();
    const ident = resolverIdentidadeConversa(c.info, { sessaoId: c.sessao });
    const ok = await copiarTextoSeguro(ident.idCopia || c.sessao);
    avisar(ok ? `ID ${ident.idCopia || c.sessao} copiado.` : 'Não deu para copiar o ID.', !ok);
  }), c.btMenuParar);
  const btMenuUuid = botao('Copiar UUID da sessão', { classe: 'fantasma', role: 'menuitem', icone: 'copiar', hidden: true, 'data-acao': 'copiar-uuid-menu' }, async () => {
    c.fecharMenu();
    const ok = await copiarTextoSeguro(c.sessao);
    avisar(ok ? 'UUID da sessão copiado.' : 'Não deu para copiar o UUID.', !ok);
  });
  inserirAntes(c.menu, btMenuUuid, c.btMenuParar);
  c.btMenuConta = botao('Trocar conta da conversa', { classe: 'fantasma', role: 'menuitem', 'data-acao': 'trocar-conta' }, () => {
    c.fecharMenu();
    dialogoConta(c);
  });
  inserirAntes(c.menu, c.btMenuConta, c.btMenuParar);
  inserirAntes(c.menu, botao('Enviar arquivo de áudio…', { classe: 'fantasma', role: 'menuitem', icone: 'microfone', 'data-acao': 'enviar-audio-menu' }, () => {
    c.fecharMenu();
    c.inputAudioComp.click();
  }), c.btMenuParar);
  inserirAntes(c.menu, botao('Espaços de trabalho…', { classe: 'fantasma', role: 'menuitem', 'data-acao': 'espacos' }, () => {
    c.fecharMenu();
    emitir('espacos');
  }), c.btMenuParar);

  // barra técnica (W-81): contexto, cache, limite e processos em 2º plano
  c.n3aBarra = h('div.n3a-barra', { hidden: true, 'aria-label': 'Contexto, cache e processos' });
  c.faixas.after(c.n3aBarra);
  // markdown completo na prosa (#105544) antes dos pós-processadores, que trabalham sobre ele
  ligarMarkdownChat(c);
  ligarCaminhosCurtos(c);
  iniciarTextoChat();
  ligarCasca();
  ligarTopoConversa(c);
  ligarNarrador(c);
  ligarSubAbasSessao(c);
  ligarTrocaAgente(c);
  if (typeof c.atualizarEquipe === 'function' && !c.__n3aEqBadgeEnvolvido) {
    c.__n3aEqBadgeEnvolvido = true;
    const eqOrig = c.atualizarEquipe.bind(c);
    c.atualizarEquipe = (...a) => {
      const r = eqOrig(...a);
      atualizarBadgeEquipeEsperando(c);
      atualizarTopoConversa(c);
      atualizarSubAbasSessao(c);
      return r;
    };
  }
  atualizarBadgeEquipeEsperando(c);
  if (c.modoEquipe !== 'recolhida' && c.info && c.info.equipe) enriquecerEquipe(c, c.info.equipe);
  cabecalho(c);
  retomarDitado(c);
  // o fluxo global abriu (1ª conexão, queda de rede, servidor reiniciado, aba acordando): o aviso
  // de verificação pode ter passado antes. Confere mesmo com outra conferência em voo, que pode
  // ter sido respondida antes do aviso perdido: a mais nova torna a anterior velha
  c.desligar.push(ouvir('fluxo-aberto', () => {
    conferirVerificacao(c);
  }));
  c.desligar.push(() => {
    if (c.n3aDitado) c.n3aDitado.descartar(true);
    if (c.n3aCamObs) { c.n3aCamObs.disconnect(); c.n3aCamObs = null; }
    if (c.n3aFilaObs) { c.n3aFilaObs.disconnect(); c.n3aFilaObs = null; }
    if (c.n3aAlertaSegredo) { c.n3aAlertaSegredo.desligar(); c.n3aAlertaSegredo = null; }
  });
}

// ---------------------------------------------------------------------------
// P1 · Folha/modal de conversa filha e cartões ricos de delegados
// ---------------------------------------------------------------------------
export function abrirDelegado(c, sessao, origem, evento) {
  if (!sessao) return Promise.resolve(null);
  if (evento && (evento.metaKey || evento.ctrlKey)) {
    emitir('abrir-sessao', { sessao, origem, emAba: true });
    return Promise.resolve(null);
  }
  if (c && !(c.o && c.o.ehSubAba)) {
    selecionarFilhaSessao(c, sessao);
    return Promise.resolve(c.__subAbas || null);
  }
  return import('./n3a-conversa-folha.js').then((m) => m.abrirFolhaFilha({ sessao, mae: c, origem, evento }));
}

export function enriquecerEquipe(c, equipeBruta) {
  if (!c || c.destruida || c.modoEquipe === 'recolhida') return Promise.resolve(false);
  return import('./n3a-conversa-folha.js').then((m) => (!c.destruida ? m.enriquecerFaixaEquipe(c, equipeBruta) : false));
}

// ---------------------------------------------------------------------------
// Compositor
// ---------------------------------------------------------------------------
function tecla(c, e) {
  if (c.paleta.tecla(e)) return true;
  // Ctrl+Shift+Enter: envia já com "entrar_ja" (atalho dedicado, W-76)
  if (e.key === 'Enter' && e.ctrlKey && e.shiftKey && ocupada(c) && !ehConvidado(c)) {
    e.preventDefault();
    c.estrategiaUmaVez = 'entrar_ja';
    // vale só para este envio: cancelado (CONV-24, anexo pendente), recusado ou com erro, volta ao normal
    Promise.resolve(c.enviar()).finally(() => {
      c.estrategiaUmaVez = null;
    });
    return true;
  }
  return false;
}

function aoDigitar(c) {
  c.paleta.atualizar();
}

function enviado(c) {
  c.paleta.fechar();
  if (c.n3aTrocado !== undefined) {
    // CONV-24: o valor do segredo saiu do rascunho; a referência enviada também sai
    if (c.texto.value === c.n3aTrocado) c.texto.value = '';
    c.n3aTrocado = undefined;
  }
  c.ditadoAux = false;
  c.estrategiaUmaVez = null;
  if (c.n3aAnexos) c.renderAnexos();
  if (c.n3aAlertaSegredo) c.n3aAlertaSegredo.atualizar();
  limparEsperaLocalAoEnviar(c);
}

/** Monta o corpo final do envio (W-76, W-79, W-80, EM-T5). null = não envia. */
async function preparar(c, corpo) {
  const cancelar = () => {
    c.estrategiaUmaVez = null;
    return null;
  };
  // enviar com o ditado ainda gravando ou transcrevendo: encerra, espera o texto e manda como "ditado" (nunca vale A4).
  // Pelo botão e pelo Enter quem encerra é o c.enviar do ligar(); aqui fica a marca e quem chama o preparar direto.
  let semRevisao = Boolean(c.n3aEnvioDitado);
  c.n3aEnvioDitado = false;
  if (c.n3aDitado && c.n3aDitado.pendente()) {
    const t = await c.n3aDitado.pararEInserir();
    if (t === null) return cancelar();
    corpo.texto = c.texto.value;
    semRevisao = true;
  }
  if (c.n3aAnexos && c.n3aAnexos.pendentes()) {
    c.mostrarErroComp('Espere os anexos terminarem de subir (ou remova o que falhou).');
    return cancelar();
  }
  const original = corpo.texto;
  const protegido = await protegerSegredos(original);
  if (protegido === null) return cancelar();
  if (protegido !== original) {
    c.texto.value = protegido;
    c.n3aTrocado = protegido;
    corpo.texto = protegido;
  }
  if (Array.isArray(corpo.anexos)) {
    corpo.anexos = corpo.anexos.filter(Boolean);
    if (!corpo.anexos.length) delete corpo.anexos;
  }
  const ids = c.n3aAnexos ? c.n3aAnexos.ids() : [];
  if (ids.length) corpo.anexos_ids = ids;
  const umaVez = c.estrategiaUmaVez;
  c.estrategiaUmaVez = null;
  if (ocupada(c)) corpo.estrategia_envio = ehConvidado(c) ? 'enfileirar' : (umaVez || c.estrategia);
  if (corpo.origem_entrada !== 'compartilhar') corpo.origem_entrada = semRevisao ? 'ditado' : 'app';
  if (c.ditadoAux && !semRevisao) corpo.auxiliado_por_ditado = true;
  const visto = c.ultimoCursor || (c.ultimoId > 0 ? `g1:${c.ultimoId}` : '');
  if (visto) corpo.visto_ate_evento_id = visto;
  return corpo;
}

export function anexar(c, arquivos) {
  if (!c.n3aAnexos) return;
  c.limparErroComp();
  return c.n3aAnexos.adicionar(arquivos, (msg) => c.mostrarErroComp(msg));
}

async function ditar(c) {
  (await garantirDitado(c)).alternar();
}

async function garantirDitado(c) {
  if (!c.n3aDitado) {
    const m = await import('./n3a-ditado.js');
    if (c.n3aDitado) return c.n3aDitado;
    c.n3aDitado = m.criarDitado({
      campo: c.texto,
      botao: c.btDitar,
      painel: c.elDitado,
      aoArquivo: () => c.inputAudioComp.click(),
      aoInserir: () => {
        c.ditadoAux = true;
      },
      dicaEnvio: 'Enviar já manda a mensagem.',
    });
  }
  return c.n3aDitado;
}

/** Gravação que sobrou de um recarregamento (W-84): reabre o painel do ditado. */
async function retomarDitado(c) {
  if (typeof indexedDB === 'undefined') return;
  try {
    const m = await import('./n3a-ditado.js');
    if ((await m.idb.todos()).length && !c.destruida) garantirDitado(c);
  } catch {
    // sem IndexedDB: nada a retomar
  }
}

function agendar(c) {
  const texto = c.texto.value;
  dialogoAgendar({ texto, sessao: c.sessao, no: c.info.no, agente: c.info.agente, pasta: c.info.pasta }).then((criado) => {
    if (criado && c.texto.value === texto) c.texto.value = '';
  });
}

function alternarEstrategia(c) {
  if (ehConvidado(c)) return;
  c.estrategia = c.estrategia === 'entrar_ja' ? 'enfileirar' : 'entrar_ja';
  c.estrategiaEscolhida = true;
  cabecalho(c);
  avisar(c.estrategia === 'entrar_ja' ? 'Próximo envio entra já no turno em andamento.' : 'Próximo envio aguarda a vez na fila.');
}

/** Toque longo no Enviar (telas de toque) alterna a estratégia sem enviar. */
function ligarPressaoLonga(c) {
  let t = null;
  let longa = false;
  c.btEnviar.addEventListener('pointerdown', (e) => {
    if (e.pointerType === 'mouse' || !ocupada(c)) return;
    longa = false;
    t = setTimeout(() => {
      longa = true;
      alternarEstrategia(c);
    }, PRESSAO_LONGA_MS);
  });
  const cancelar = () => {
    clearTimeout(t);
    t = null;
  };
  c.btEnviar.addEventListener('pointerup', cancelar);
  c.btEnviar.addEventListener('pointerleave', cancelar);
  c.btEnviar.addEventListener('pointercancel', cancelar);
  c.btEnviar.addEventListener('contextmenu', (e) => {
    if (ocupada(c)) e.preventDefault();
  });
  c.btEnviar.addEventListener('click', (e) => {
    if (longa) {
      longa = false;
      e.stopImmediatePropagation();
      e.preventDefault();
    }
  }, true);
}

// ---------------------------------------------------------------------------
// Cabeçalho, botão principal e barra técnica (W-76, W-81)
// ---------------------------------------------------------------------------
function cabecalho(c) {
  if (!c.n3a || !c.btEstrategia) return;
  marcarSessaoVista(c);
  // "Enviar já" na fila só quando o motor anuncia entrar_ja
  const ja = motorAceitaEntrarJa(c.info);
  if (ja !== !!c.n3aJa) {
    c.n3aJa = ja;
    if (typeof c.renderFila === 'function') c.renderFila(true);
  }
  const oc = ocupada(c);
  const conv = ehConvidado(c);
  if (!c.estrategiaEscolhida) c.estrategia = estrategiaPadrao(c);
  const est = conv ? 'enfileirar' : c.estrategia;
  c.btEstrategia.hidden = !oc || conv;
  c.btEstrategia.textContent = est === 'entrar_ja' ? 'Modo: entrar já' : 'Modo: na fila';
  c.btEstrategia.setAttribute('aria-pressed', est === 'entrar_ja' ? 'true' : 'false');
  c.btEstrategia.setAttribute('aria-label', `Estratégia de envio: ${est === 'entrar_ja' ? 'entrar já no turno' : 'pôr na fila'}. Trocar`);
  c.btEstrategia.setAttribute('title', 'Trocar entre entrar já e pôr na fila (toque longo no Enviar faz o mesmo)');
  if (oc) {
    const rot = ROT_ESTRATEGIA[est];
    c.btEnviar.setAttribute('aria-label', rot);
    c.btEnviar.lastChild.textContent = rot;
    c.btEnviar.setAttribute('data-estrategia', est);
  } else c.btEnviar.removeAttribute('data-estrategia');
  if (c.btMenuConta) {
    c.btMenuConta.hidden = !podeTrocarConta(c);
  }
  if (c.compositor.hidden && c.n3aDitado) c.n3aDitado.descartar(true);
  barra(c);
  atualizarBadgeEquipeEsperando(c);
  atualizarTopoConversa(c);
  atualizarSubAbasSessao(c);
  atualizarTrocaAgente(c);
  // verificação de conta: com o retrato da conversa em mãos e sempre que o perfil dela muda, vale o
  // estado durável da conta (o aviso ao vivo é efêmero e o retrato da sessão não o guarda)
  const perfil = podeConferirConta(c) ? perfilDe(c.info.perfil) : null;
  if (perfil !== c.n3aVerifPerfil) {
    c.n3aVerifPerfil = perfil;
    if (perfil !== null) conferirVerificacao(c);
  }
  reporVerificacoes(c);
}

function podeTrocarConta(c) {
  return !ehConvidado(c) && souPessoa() && c.info.estado !== 'fechada';
}

/**
 * A tela lê sozinha a conta da conversa (estado durável da verificação) só para quem recebe o aviso
 * e age no cartão, com o retrato já em mãos. Conta "só apps" fica de fora: o servidor recusa a
 * leitura e cada recusa vira linha de auditoria.
 */
function podeConferirConta(c) {
  return !!c.info.estado && podeTrocarConta(c) && !ehSoApps();
}

function barra(c) {
  const partes = [];
  const u = c.uso || (c.info.contexto && { contexto_usado: c.info.contexto.usado, janela: c.info.contexto.janela });
  if (u && Number.isFinite(u.contexto_usado) && Number.isFinite(u.janela) && u.janela > 0) {
    const pct = Math.min(100, Math.round((u.contexto_usado / u.janela) * 100));
    partes.push(h(`div.n3a-ctx${pct >= 80 ? '.alerta' : ''}`,
      h('span.rot', 'Contexto'),
      h('progress', { max: '100', value: String(pct), 'aria-label': `Contexto usado ${pct}%` }),
      h('span.num.mono', `${tokensCurto(u.contexto_usado)} de ${tokensCurto(u.janela)} · ${pct}%`)));
  }
  const ct = ultimoCache(c);
  if (ct) {
    partes.push(h('span.n3a-cache.selo', { title: 'Cache de tokens do último turno' },
      `cache lido ${milhar(ct.cache_lida || 0)} · gravado ${milhar(ct.cache_gravada || 0)}`));
  }
  const lim = c.limiteAtual;
  if (lim && c.info.estado !== 'rodando' && c.info.estado !== 'fechada' && (c.info.estado === 'parada_no_limite' || (lim.volta_em && Date.parse(lim.volta_em) > Date.now()))) {
    partes.push(h('div.faixa.vez.n3a-limite', { role: 'status' },
      h('span.faixa-tit', 'Limite da conta atingido'),
      h('span', lim.volta_em ? `Volta por volta de ${dataHora(lim.volta_em)}` : `Tipo ${txt(lim.tipo)}`),
      h('div.acoes',
        podeTrocarConta(c) ? botao('Trocar conta', { classe: 'primario pequeno', 'data-acao': 'limite-trocar' }, () => dialogoConta(c)) : null,
        botao('Aguardar retomada', { classe: 'pequeno', 'data-acao': 'limite-aguardar' }, () => {
          c.limiteAtual = null;
          avisar(lim.volta_em ? `A conversa retoma por volta de ${horaCurta(lim.volta_em)}.` : 'A conversa retoma quando a conta voltar.');
          barra(c);
        }))));
  }
  const sp = c.segundoPlano;
  if (sp && sp.ativo) partes.push(painelSegundoPlano(c, sp));
  c.n3aBarra.hidden = !partes.length;
  limpar(c.n3aBarra, partes);
}

function ultimoCache(c) {
  // tokens de cache vêm em turno.fim (tokens.cache_lida / cache_gravada) ou no gasto por turno
  const mapa = c.info.gasto && c.info.gasto.por_turno;
  for (let i = c.itens.length - 1; i >= 0; i--) {
    const it = c.itens[i];
    if (it && it.tipo === 'divisor') {
      const g = it.turno && mapa && Object.hasOwn(mapa, it.turno) ? mapa[it.turno] : null;
      const lida = (it.cache && it.cache.cache_lida) || (g && g.tokens_cache_lida);
      const grav = (it.cache && it.cache.cache_gravada) || (g && g.tokens_cache_gravada);
      if (lida || grav) return { cache_lida: Number(lida) || 0, cache_gravada: Number(grav) || 0 };
      return null;
    }
  }
  return null;
}

function painelSegundoPlano(c, sp) {
  const procs = Array.isArray(sp.processos) ? sp.processos : [];
  const resumo = `2º plano ativo${sp.motivo ? `: ${txt(sp.motivo)}` : ''}${sp.expira_em ? ` · até ${horaCurta(sp.expira_em)}` : ''}`;
  const det = h('details.n3a-2plano', h('summary', resumo, procs.length ? ` · ${procs.length} processo${procs.length > 1 ? 's' : ''}` : ''));
  const dono = !ehConvidado(c) && souPessoa();
  if (procs.length) {
    det.append(h('ul.n3a-procs', procs.map((p) => {
      const nome = h('span.mono');
      revelarEm(nome, txt(p.comando || p.nome || p.id).slice(0, 200));
      return h('li', { 'data-proc': txt(p.id) },
        nome,
        h('span.selo', txt(p.estado, 'rodando')),
        p.iniciado_em ? h('span.apoio', `desde ${horaCurta(p.iniciado_em)}`) : null,
        p.saida_de ? botao('Ver saída', { classe: 'fantasma pequeno' }, () => verSaida(c, p)) : null,
        dono && p.id ? botao('Encerrar processo', { classe: 'perigo pequeno', 'data-acao': 'encerrar-processo' }, () => encerrarProcesso(c, p)) : null,
      );
    })));
  } else det.append(h('p.apoio', `Teto de ${milhar(Number(sp.teto_s) || 0)} s. Nenhum processo listado pelo agente.`));
  return det;
}

async function verSaida(c, p) {
  try {
    const { dados } = await chamar(`/api/v1/sessoes/${enc(c.sessao)}/eventos?desde_evento=0&limite=1&saida_de=${enc(p.saida_de)}`);
    const pre = h('pre.mono.n3a-saida');
    revelarEm(pre, txt(dados.saida && dados.saida.texto));
    abrirDialogo({ titulo: `Saída: ${txt(p.comando || p.id).slice(0, 60)}`, corpo: [pre] });
  } catch (e) {
    avisar(mensagemAmigavel(e), true);
  }
}

async function encerrarProcesso(c, p) {
  try {
    await chamar(`/api/v1/sessoes/${enc(c.sessao)}/processos/${enc(p.id)}/encerrar`, { metodo: 'POST', corpo: {}, chave: novaChave() });
    avisar('Pedido de encerramento enviado.');
  } catch (e) {
    if (!(e instanceof ErroApi && e.status === 401)) avisar(`${mensagemAmigavel(e)} (${e.codigo || 'erro'})`, true);
  }
}

// ---------------------------------------------------------------------------
// Itens da linha do tempo (rev 5..7)
// ---------------------------------------------------------------------------
export function item(c, it) {
  const d = it.d || {};
  switch (it.nome) {
    case 'pergunta.pedida':
      return cartaoPergunta(c, it);
    case 'sessao.perfil_trocado':
      return renderPerfilTrocado(c, it);
    case 'perfil.login': {
      const rot = { aguardando_pessoa: 'esperando tua ação', verificando: 'verificando', conferindo: 'conferindo', terminou_ok: 'concluído', terminou_erro: 'falhou' }[d.estado] || txt(d.estado);
      limpar(it.el, h('div.nota-inline', { role: 'note' }, `Login do perfil ${txt(d.perfil)}: ${rot}${d.motivo ? ` · ${txt(d.motivo)}` : ''}`));
      return;
    }
    case 'conta.estado':
      return d.verificacao_pendente === true ? cartaoVerificacaoConta(c, it) : cartaoLoginVencido(c, it);
    case 'thread.troca_aplicada':
      return renderItemTroca(c, it);
    default:
      limpar(it.el);
  }
}

export function divisorTurno(c, it) {
  return renderDivisorTurnoEspecial(c, it);
}

// ---------------------------------------------------------------------------
// P1 · Verificação de conta na conversa (TC10-24 / EP12-04: nunca lê url_verificacao do SSE)
// ---------------------------------------------------------------------------
/** Valida endereço retornado por POST /verificacao (https:, sem credenciais, host == allowlist). */
export function urlVerificacaoSegura(endereco, hostEsperado) {
  if (typeof endereco !== 'string' || !endereco.trim()) return null;
  try {
    const u = new URL(endereco.trim());
    if (u.protocol !== 'https:' || u.username || u.password) return null;
    if (!u.hostname || u.hostname.endsWith('.') || /^(localhost|\d+\.\d+\.\d+\.\d+)$/i.test(u.hostname)) return null;
    if (hostEsperado && u.hostname.toLowerCase() !== String(hostEsperado).trim().toLowerCase()) return null;
    return u.href;
  } catch {
    return null;
  }
}

/** Abre URL verificada via ponte nativa mobile (`abrir_externo`) ou aba segura web/desktop. */
export async function abrirUrlVerificacao(urlSegura, g = globalThis) {
  if (!urlSegura) return false;
  const ponte = g && g.orquestradorNativo;
  if (ponte && ponte.capacidades && ponte.capacidades.abrir_externo && ponte.navegacao && typeof ponte.navegacao.abrirExterno === 'function') {
    await ponte.navegacao.abrirExterno(urlSegura);
    return true;
  }
  if (g && typeof g.open === 'function') {
    g.open(urlSegura, '_blank', 'noopener,noreferrer');
    return true;
  }
  return false;
}

async function resolverContaId(c, d) {
  if (d && typeof d.conta_id === 'string' && d.conta_id.trim()) return d.conta_id.trim();
  const { dados } = await chamar(`/api/v1/sessoes/${enc(c.sessao)}/conta`);
  return dados && dados.conta && typeof dados.conta.conta_id === 'string' ? dados.conta.conta_id : '';
}

export function cartaoVerificacaoConta(c, it) {
  if (it.el.firstChild) return;
  // o cartão é um só por conta e se atualiza no lugar: os botões leem `it.d` na hora do clique
  const dados = () => it.d || {};
  const pode = podeTrocarConta(c);
  const erro = h('div.alerta', { role: 'alert', hidden: true });
  const mostrarErro = (m) => {
    erro.hidden = !m;
    erro.textContent = m || '';
  };

  it.elDesc = h('p.n3a-verif-txt');
  // 409 `login.estado_invalido`: a conta já não aguardava verificação e o aviso `false` não chegou
  // aqui; o estado durável confirma e tira o cartão (que avisa), em vez de deixar um erro nele
  const cartaoVelho = async (e) => {
    if (!(e instanceof ErroApi) || e.codigo !== 'login.estado_invalido') return false;
    await conferirVerificacao(c);
    return !!it.fora;
  };

  let acoes = null;
  if (pode) {
    const btVerificar = botao('Verificar a conta ↗', {
      classe: 'primario pequeno',
      'data-acao': 'verificar-conta',
    }, async () => {
      mostrarErro('');
      btVerificar.disabled = true;
      try {
        const contaId = await resolverContaId(c, dados());
        if (!contaId) {
          mostrarErro('Conta indisponível para verificação; escolha outra conta.');
          return;
        }
        const rota = `/api/v1/config/agentes/contas/${enc(contaId)}/verificacao`;
        let resp;
        try {
          resp = await chamar(rota, { metodo: 'POST', corpo: {} });
        } catch (err) {
          if (err instanceof ErroApi && (err.codigo === 'autenticacao.nivel3_exigido' || err.codigo === 'desafio.exigido')) {
            const { obterDesafio } = await import('./n4t-desafio.js');
            const desafio = await obterDesafio({
              tipo: 'admin_nivel3',
              acao: 'agente_conta.verificacao',
              alvo: { conta_id: contaId },
            });
            if (!desafio) return;
            resp = await chamar(rota, { metodo: 'POST', corpo: { desafio_id: desafio } });
          } else {
            throw err;
          }
        }
        // a conta saiu da verificação enquanto o pedido ia: nada a abrir
        if (it.fora) return;
        const r = (resp && resp.dados) || {};
        const host = txt(r.host_verificacao).trim() || campoConta(dados(), 'host_verificacao');
        if (typeof r.url_verificacao !== 'string' || !r.url_verificacao.trim()) {
          // o servidor responde `url_verificacao: null` quando o provedor só informa onde verificar
          mostrarErro(host
            ? `O provedor não informou o endereço de verificação. Conclua direto em ${host} e toque em Já verifiquei.`
            : 'O provedor não informou o endereço de verificação. Conclua direto no provedor e toque em Já verifiquei.');
          return;
        }
        const urlSeg = urlVerificacaoSegura(r.url_verificacao, host);
        if (!urlSeg) {
          mostrarErro('O endereço de verificação não passou na conferência de segurança e não foi aberto.');
          return;
        }
        await abrirUrlVerificacao(urlSeg);
        avisar(host ? `Verificação aberta em ${host}.` : 'Página de verificação aberta.');
      } catch (e) {
        if (!(e instanceof ErroApi && e.status === 401) && !(await cartaoVelho(e))) {
          mostrarErro(`${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`);
        }
      } finally {
        btVerificar.disabled = false;
      }
    });

    const btVerifiquei = botao('Já verifiquei', {
      classe: 'pequeno',
      'data-acao': 'verificacao-concluida',
    }, async () => {
      mostrarErro('');
      btVerifiquei.disabled = true;
      try {
        const contaId = await resolverContaId(c, dados());
        if (!contaId) {
          mostrarErro('Conta indisponível; escolha outra conta.');
          return;
        }
        await chamar(`/api/v1/config/agentes/contas/${enc(contaId)}/verificacao-concluida`, {
          metodo: 'POST',
          corpo: {},
          chave: novaChave(),
        });
        // o servidor conferiu a conta no nó: quem diz se a pendência caiu é o estado durável
        // (o aviso `false` pode nem sair, e o retrato da sessão não guarda nada disto)
        const pendente = await conferirVerificacao(c);
        // a pendência caiu: o cartão já saiu e avisou
        if (it.fora) return;
        if (pendente) mostrarErro('A conta ainda consta como pendente de verificação. Conclua no provedor e tente de novo.');
        else avisar('Conferindo a conta.');
      } catch (e) {
        if (!(e instanceof ErroApi && e.status === 401) && !(await cartaoVelho(e))) {
          mostrarErro(`${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`);
        }
      } finally {
        btVerifiquei.disabled = false;
      }
    });

    const btOutra = botao('Continuar com outra', {
      classe: 'fantasma pequeno',
      'data-acao': 'continuar-outra',
    }, () => dialogoConta(c));

    acoes = h('div.n3a-verif-acoes', btVerificar, btVerifiquei, btOutra);
  } else {
    acoes = h('p.apoio', 'Aguardando verificação da conta pelo titular ou administrador.');
  }

  it.elCartao = h('article.n3a-verif', {
    role: 'region',
    'aria-label': 'Verificação de conta pendente',
    'data-verificacao-pendente': '1',
  },
    h('div.n3a-verif-tit', 'Verificação de conta pendente'),
    it.elDesc,
    acoes,
    erro);
  pintarVerificacao(it);
  limpar(it.el, it.elCartao);
}

/** Texto e conta do cartão de verificação, a partir de `it.d` (só mexe no DOM quando mudou). */
function pintarVerificacao(it) {
  const host = campoConta(it.d, 'host_verificacao');
  const id = campoConta(it.d, 'conta_id');
  const assin = `${id}|${host}`;
  if (it.assin === assin) return;
  it.assin = assin;
  limpar(it.elDesc);
  revelarEm(it.elDesc, host
    ? `A conta precisa de verificação em ${host}. Conclua no provedor e toque em Já verifiquei.`
    : 'A conta precisa de verificação no provedor. Conclua a verificação e toque em Já verifiquei.');
  it.elCartao.setAttribute('data-conta-id', id);
}

// ---------------------------------------------------------------------------
// P1 · conta.estado de verificação: UM cartão por conta, posto, atualizado e retirado no lugar.
// O aviso é efêmero e vem pelo fluxo global, um por conversa aberta ligada à conta (a conversa em
// `dados.sessao_id` e `dados.sessao`); `verificacao_pendente: false` é o sinal de sumir com o cartão.
// O retrato da sessão não guarda nada disto: o estado durável é o da conta da conversa
// (`GET /api/v1/sessoes/{s}/conta`, em `conferirVerificacao`). O contrato antigo mandava o aviso
// como evento da sessão. O cartão é um nó do lazy na linha do tempo, fora de `c.itens`: some sem
// deixar buraco no histórico.
// ---------------------------------------------------------------------------
const campoConta = (o, k) => txt(o && o[k]).trim();
const perfilDe = (p) => (p && typeof p === 'object' ? txt(p.nome) : txt(p));

/** Mesma conta: `conta_id` igual; sem ele nos dois lados, nenhum de perfil e provedor difere. */
function mesmaConta(a, b) {
  const ia = campoConta(a, 'conta_id');
  const ib = campoConta(b, 'conta_id');
  if (ia && ib) return ia === ib;
  return ['perfil', 'provedor'].every((k) => !campoConta(a, k) || !campoConta(b, k) || campoConta(a, k) === campoConta(b, k));
}

/**
 * Os ajustes do compositor estão recolhidos (conversa estreita, texto vazio, sem foco nele)? Aí o
 * foco no texto abre a faixa e empurra a linha do tempo.
 */
function ajustesRecolhidos(c) {
  const aj = c.compositor.querySelector('.comp-ajustes');
  return !!aj && typeof getComputedStyle === 'function' && getComputedStyle(aj).display === 'none';
}

function retirarVerificacao(c, it) {
  const i = c.n3aVerif.indexOf(it);
  if (i >= 0) c.n3aVerif.splice(i, 1);
  it.fora = true;
  const comFoco = typeof document !== 'undefined' && it.el.contains(document.activeElement);
  it.el.remove();
  // O foco não fica perdido no <body> quando o cartão some debaixo dele: vai para o texto do
  // compositor. Com os ajustes recolhidos ele fica na linha do tempo: o foco no texto abriria a
  // faixa, a linha do tempo subiria e o toque seguinte num cartão dela cairia fora do alvo (a faixa
  // some no apertar, o conteúdo desce antes do soltar), e no celular o teclado subiria sem pedido
  if (comFoco) {
    if (c.compositor.hidden || ajustesRecolhidos(c)) c.lt.focus();
    else c.focarCompositor();
  }
}

/** Põe na linha do tempo o cartão novo e o que a hidratação tirou (renderInicial troca os filhos). */
function reporVerificacoes(c) {
  if (!c.n3aVerif || !c.n3aVerif.length || c.lt.hasAttribute('aria-busy')) return;
  let pos = false;
  for (const it of c.n3aVerif) {
    if (it.el.parentNode !== c.lt) {
      c.lt.append(it.el);
      pos = true;
    }
  }
  if (!pos) return;
  // mesma regra de rolagem de quem chega pela linha do tempo (Conversa.descarregar)
  if (c.noFim) c.rolarAoFim(false);
  else c.btNovas.hidden = false;
}

/**
 * `conta.estado` com `verificacao_pendente` booleano: `true` põe o cartão da conta ou o atualiza no
 * lugar (nunca empilha); `false` o retira. `modo`: 0 evento da sessão (contrato antigo), 1 aviso do
 * fluxo global, 2 estado durável da conta da conversa (`conferirVerificacao`).
 */
export function contaEstado(c, d, modo = 0) {
  if (!c || c.destruida || !c.lt || !d || typeof d.verificacao_pendente !== 'boolean') return;
  const lista = (c.n3aVerif ||= []);
  const id = campoConta(d, 'conta_id');
  // aviso de outra conversa (ou sem conversa): só alcança o cartão que já existe, da mesma conta
  const alheio = modo === 1 && (txt(d.sessao_id) || txt(d.sessao)) !== String(c.sessao);
  const duravel = modo === 2;
  const achados = lista.filter((it) => {
    const ic = campoConta(it.d, 'conta_id');
    if (alheio) return !!id && ic === id;
    // estado durável: a conta da conversa pelo `conta_id` (cartão antigo sem ele conta como dela)
    if (duravel) return !!id && (!ic || ic === id);
    return mesmaConta(it.d, d);
  });
  if (alheio && !achados.length) return;
  // notícia ao vivo vale mais que a conferência durável que saiu antes dela e ainda não voltou
  if (!duravel) c.n3aVerifVez = (c.n3aVerifVez | 0) + 1;
  // a conversa tem uma conta só: no estado durável, cartão de outra conta ficou para trás
  if (duravel) for (const it of lista.filter((x) => !achados.includes(x))) retirarVerificacao(c, it);
  if (!d.verificacao_pendente) {
    for (const it of achados) retirarVerificacao(c, it);
    if (achados.length) avisar('A conta não precisa mais de verificação.');
    return;
  }
  let it = achados[0];
  if (it) {
    for (const k of ['conta_id', 'perfil', 'provedor']) if (campoConta(d, k)) it.d[k] = d[k];
    // o host só vem no aviso ao vivo; o estado durável não o traz e não apaga o que já se sabe
    if (!duravel) it.d.host_verificacao = d.host_verificacao;
    pintarVerificacao(it);
  } else {
    it = {
      tipo: 'n3a',
      nome: 'conta.estado',
      d: { verificacao_pendente: true, conta_id: d.conta_id, perfil: d.perfil, provedor: d.provedor, host_verificacao: d.host_verificacao },
      el: h('div.n3a-item'),
    };
    lista.push(it);
    cartaoVerificacaoConta(c, it);
  }
  reporVerificacoes(c);
}

/**
 * Estado durável da verificação. O aviso `conta.estado` é efêmero (sai sem `id:`, não volta na
 * retomada do fluxo) e o retrato da sessão não o guarda: quem diz se a conta da conversa segue
 * pendente é `GET /api/v1/sessoes/{s}/conta` (`conta.conta_id` com `conta.estado_no`, o estado do
 * perfil no nó da conversa, ou, sem ele, `conta.estado_conta == "verificacao_pendente"`). Roda com
 * o retrato da conversa em mãos, quando o perfil dela muda, quando o fluxo global abre, depois de
 * "Já verifiquei" e quando o servidor diz que a conta do cartão não aguardava verificação; só para
 * quem recebe o aviso e age no cartão (o dono, em conversa não fechada). Devolve `true` (pendente),
 * `false` (não pendente) ou `null` (não conferiu, o servidor não afirma nada deste nó, ou chegou
 * notícia mais nova no caminho, que inclui outra conferência).
 */
export async function conferirVerificacao(c) {
  if (!c || c.destruida || c.n3aVerifNegada || !podeConferirConta(c)) return null;
  const vez = (c.n3aVerifVez = (c.n3aVerifVez | 0) + 1);
  let info;
  try {
    ({ dados: info } = await chamar(`/api/v1/sessoes/${enc(c.sessao)}/conta`));
  } catch (e) {
    // 403: recusa que não muda sozinha e vira linha de auditoria no servidor a cada tentativa
    if (e instanceof ErroApi && e.status === 403) c.n3aVerifNegada = true;
    return null; // sem resposta não se afirma nada: o cartão que houver fica como está
  }
  // resposta velha (aviso ao vivo, troca de conta ou outra conferência chegaram no caminho), ou a
  // conversa fechou ou deixou de ser de quem age no cartão enquanto o pedido ia
  if (c.destruida || vez !== c.n3aVerifVez || !podeConferirConta(c) || !info || typeof info !== 'object') return null;
  const conta = info.conta && typeof info.conta === 'object' ? info.conta : null;
  const contaId = campoConta(conta, 'conta_id');
  // conversa sem conta ligada, ou resposta fora do contrato: não há estado durável a afirmar
  if (!contaId) return null;
  let pendente;
  if (Object.hasOwn(conta, 'estado_no')) {
    // o estado do perfil da conta no nó da conversa: é dele que o aviso ao vivo fala
    pendente = conta.estado_no === 'verificacao_pendente';
  } else {
    // sem ele só há o estado da conta inteira, que não afirma nada deste nó em dois casos: `pausada`
    // esconde o estado técnico, e `ativa` pode vir de um perfil pronto em outro nó (a própria conta
    // nas opções, que o servidor calcula com o perfil do nó da conversa, diz se ela serve aqui)
    const ec = conta.estado_conta;
    const propria = (Array.isArray(info.opcoes) ? info.opcoes : []).find((o) => o && o.conta_id === contaId);
    if (typeof ec !== 'string' || ec === 'pausada' || (ec === 'ativa' && propria && propria.selecionavel === false)) return null;
    pendente = ec === 'verificacao_pendente';
  }
  contaEstado(c, { verificacao_pendente: pendente, conta_id: contaId, provedor: info.provedor }, 2);
  return pendente;
}

/** A conversa trocou de conta: o cartão da conta que saiu some e a conferência em voo, que é dela, não vale mais. */
function contaTrocada(c, nova) {
  c.n3aVerifVez = (c.n3aVerifVez | 0) + 1;
  for (const it of [...(c.n3aVerif || [])]) if (campoConta(it.d, 'conta_id') !== nova) retirarVerificacao(c, it);
}

/** C10-16.2: conta da conversa sem login: Reconectar ou Continuar com outra. */
function cartaoLoginVencido(c, it) {
  if (it.el.firstChild) return;
  const d = it.d || {};
  const dono = podeTrocarConta(c);
  // a faixa com o texto é do pacote inicial (conversa.js); aqui só as ações
  if (!dono) return;
  limpar(it.el, h('div.n3a-login', { role: 'group', 'aria-label': `Conta do perfil ${txt(d.rotulo || d.perfil)}` },
    h('div.acoes',
      botao('Reconectar', { classe: 'primario pequeno', 'data-acao': 'reconectar-conta' }, () => reconectar(c)),
      botao('Continuar com outra', { classe: 'pequeno', 'data-acao': 'continuar-outra' }, () => dialogoConta(c)))));
}

async function reconectar(c) {
  try {
    const { dados } = await chamar(`/api/v1/sessoes/${enc(c.sessao)}/conta`);
    const id = dados.conta && dados.conta.conta_id;
    if (!id) return avisar('A conversa está sem conta para reconectar; escolha outra.', true);
    const r = await chamar(`/api/v1/config/agentes/contas/${enc(id)}/reautenticar`, { metodo: 'POST', corpo: {}, chave: novaChave() });
    const login = r.dados && (r.dados.login_id || (r.dados.login && r.dados.login.login_id));
    avisar(login ? 'Login aberto: siga o passo a passo em Configurações › Agentes.' : 'Pedido de reconexão enviado.');
    emitir('navegar', { vista: 'config', subvista: 'agentes' });
  } catch (e) {
    if (!(e instanceof ErroApi && e.status === 401)) avisar(`${mensagemAmigavel(e)} (${e.codigo || 'erro'})`, true);
  }
}

// ---------------------------------------------------------------------------
// P2 · "Desfazer" de 3 s para perguntas/dúvidas de clique único (NUNCA em permissao.js)
// ---------------------------------------------------------------------------
export const DESFAZER_MS = 3000;

/**
 * Inicia contagem local de 3 s com botão "Desfazer" (>= 40 px) antes de disparar o POST.
 * Devolve `{ cancelar, confirmar }`: `cancelar` no logout ou na troca de área; `confirmar` dispara
 * já, sem esperar o relógio (desmonte da tela: a resposta escolhida não se perde calada).
 */
export function criarContagemDesfazer({ rotulo = 'resposta', duracaoMs = DESFAZER_MS, cont, aoConfirmar, aoDesfazer } = {}) {
  const totalMs = Math.max(0, Number(duracaoMs) || 0);
  let restante = Math.max(1, Math.ceil(totalMs / 1000));
  let encerrado = false;
  let tm = null;
  let iv = null;

  const txtEl = h('span.n3a-desfazer-txt');
  const atualizarTxt = () => {
    limpar(txtEl);
    const bruto = txt(rotulo);
    const rotCurto = bruto.length > 60 ? `${bruto.slice(0, 59)}…` : bruto;
    revelarEm(txtEl, `Enviando "${rotCurto}" em ${restante} s…`);
  };
  atualizarTxt();

  const limparTimers = () => {
    if (tm) clearTimeout(tm);
    if (iv) clearTimeout(iv);
    tm = null;
    iv = null;
  };

  const encerrar = () => {
    if (encerrado) return false;
    encerrado = true;
    limparTimers();
    if (cont) {
      cont.hidden = true;
      limpar(cont);
    }
    return true;
  };
  const cancelar = (notificar = true) => {
    if (encerrar() && notificar && typeof aoDesfazer === 'function') aoDesfazer();
  };
  const confirmar = () => {
    if (encerrar() && typeof aoConfirmar === 'function') aoConfirmar();
  };

  const btEnviarAgora = botao('Enviar agora', {
    classe: 'primario pequeno n3a-desfazer-enviar',
    'data-acao': 'confirmar-resposta-agora',
  }, () => confirmar());

  const btDesfazer = botao('Desfazer', {
    classe: 'pequeno n3a-desfazer-bt',
    'data-acao': 'desfazer-resposta',
  }, () => cancelar(true));

  if (cont) {
    cont.hidden = false;
    limpar(cont, h('div.n3a-desfazer', { role: 'status', 'aria-live': 'polite', 'data-desfazer': 'ativo' }, txtEl, btEnviarAgora, btDesfazer));
  }

  const agendarTique = () => {
    if (encerrado || restante <= 1) return;
    iv = setTimeout(() => {
      if (encerrado) return;
      restante = Math.max(1, restante - 1);
      atualizarTxt();
      agendarTique();
    }, 1000);
  };
  if (totalMs > 1000) agendarTique();
  tm = setTimeout(confirmar, totalMs);

  return { cancelar, confirmar };
}

// ---------------------------------------------------------------------------
// W-77 / CONV-50: pergunta estruturada (contrato rev 5) + lote, número e sim/não (caderno)
// ---------------------------------------------------------------------------
export function etapasDaPergunta(d) {
  const base = Array.isArray(d.etapas) && d.etapas.length ? d.etapas : [d];
  return base.slice(0, 20).map((e, i) => ({
    i,
    titulo: txt(e.titulo, `Pergunta ${i + 1}`),
    descricao: txt(e.descricao),
    tipo: ['escolha_unica', 'escolha_multipla', 'texto_livre', 'numero', 'sim_nao'].includes(e.tipo) ? e.tipo : 'texto_livre',
    opcoes: Array.isArray(e.opcoes) ? e.opcoes.filter((o) => o && typeof o.id === 'string').slice(0, 64) : [],
    obrigatoria: e.obrigatoria !== false,
    outra: e.permite_outra === true || e.outra_resposta === true,
    min: Number.isFinite(e.min) ? e.min : undefined,
    max: Number.isFinite(e.max) ? e.max : undefined,
    passo: Number.isFinite(e.passo) ? e.passo : Number.isFinite(e.step) ? e.step : undefined,
  }));
}

/** Resposta de uma etapa, validada. { ok, valor } | { ok: false, erro }. */
export function lerEtapa(et, campos) {
  if (et.tipo === 'escolha_unica' || et.tipo === 'sim_nao') {
    const marcado = campos.opcoes.find((x) => x.checked);
    const outra = campos.outra ? campos.outra.value.trim() : '';
    if (!marcado && !outra) return et.obrigatoria ? { ok: false, erro: 'Escolha uma opção.' } : { ok: true, valor: { pulada: true } };
    const v = {};
    if (marcado) v.opcoes = [marcado.value];
    if (outra) v.texto = outra;
    return { ok: true, valor: v };
  }
  if (et.tipo === 'escolha_multipla') {
    const ids = campos.opcoes.filter((x) => x.checked).map((x) => x.value);
    const outra = campos.outra ? campos.outra.value.trim() : '';
    if (!ids.length && !outra && et.obrigatoria) return { ok: false, erro: 'Marque ao menos uma opção.' };
    const v = { opcoes: ids };
    if (outra) v.texto = outra;
    return { ok: true, valor: v };
  }
  if (et.tipo === 'numero') {
    const bruto = campos.texto.value.trim();
    if (!bruto) return et.obrigatoria ? { ok: false, erro: 'Informe um número.' } : { ok: true, valor: { pulada: true } };
    const n = Number(bruto.replace(',', '.'));
    if (!Number.isFinite(n)) return { ok: false, erro: 'Número inválido.' };
    if (et.min !== undefined && n < et.min) return { ok: false, erro: `O mínimo é ${et.min}.` };
    if (et.max !== undefined && n > et.max) return { ok: false, erro: `O máximo é ${et.max}.` };
    if (et.passo && et.passo > 0 && Math.abs(((n - (et.min || 0)) / et.passo) - Math.round((n - (et.min || 0)) / et.passo)) > 1e-9) return { ok: false, erro: `Use passos de ${et.passo}.` };
    return { ok: true, valor: { texto: String(n) } };
  }
  const t = campos.texto.value.trim();
  if (!t && et.obrigatoria) return { ok: false, erro: 'Escreva a resposta.' };
  return { ok: true, valor: t ? { texto: t } : { pulada: true } };
}

function textoRevelado(tag, texto) {
  const el = h(tag);
  revelarEm(el, texto);
  return el;
}

function montarEtapa(et, idBase) {
  const campos = { opcoes: [], texto: null, outra: null };
  const filhos = [];
  const nomeGrupo = `${idBase}-e${et.i}`;
  if (et.tipo === 'escolha_unica' || et.tipo === 'escolha_multipla' || et.tipo === 'sim_nao') {
    const ops = et.tipo === 'sim_nao' && !et.opcoes.length ? [{ id: 'sim', rotulo: 'Sim' }, { id: 'nao', rotulo: 'Não' }] : et.opcoes;
    const multi = et.tipo === 'escolha_multipla';
    const grupo = h('div.n3a-perg-ops', { role: multi ? 'group' : 'radiogroup', 'aria-labelledby': `${nomeGrupo}-tit` });
    for (const o of ops) {
      const inp = h('input', { type: multi ? 'checkbox' : 'radio', name: nomeGrupo, value: o.id });
      campos.opcoes.push(inp);
      grupo.append(h('label.n3a-perg-op', inp, textoRevelado('span', txt(o.rotulo, o.id)), o.descricao ? textoRevelado('span.apoio', txt(o.descricao)) : null));
    }
    filhos.push(grupo);
    if (et.outra) {
      campos.outra = h('input.campo', { type: 'text', maxlength: '4000', 'aria-label': 'Outra resposta', placeholder: 'Outra resposta' });
      filhos.push(campos.outra);
    }
  } else if (et.tipo === 'numero') {
    campos.texto = h('input.campo', { type: 'number', inputmode: 'decimal', 'aria-labelledby': `${nomeGrupo}-tit`, min: et.min, max: et.max, step: et.passo || 'any' });
    filhos.push(campos.texto);
  } else {
    campos.texto = h('textarea.campo', { rows: '3', maxlength: '20000', 'aria-labelledby': `${nomeGrupo}-tit` });
    filhos.push(campos.texto);
  }
  const el = h('fieldset.n3a-perg-etapa', { 'data-etapa': String(et.i) },
    h('legend', { id: `${nomeGrupo}-tit` }, textoRevelado('span', et.titulo)),
    et.descricao ? textoRevelado('p.apoio', et.descricao) : null,
    ...filhos);
  return { el, campos };
}

/**
 * Cartão interativo da pergunta. Anti-clobbering: o formulário é montado UMA vez;
 * atualizações (SSE, reidratação) só mudam o estado (respondida/vencida), nunca o
 * que a pessoa já marcou ou digitou.
 */
export function cartaoPergunta(c, it) {
  const d = it.d || {};
  if (!it.montado) {
    it.montado = true;
    const etapas = etapasDaPergunta(d);
    const idBase = `perg-${String(d.pergunta || 'x').replace(/[^A-Za-z0-9_-]/g, '').slice(0, 40)}`;
    const montadas = etapas.map((et) => montarEtapa(et, idBase));
    let atual = 0;
    const passo = h('span.apoio.n3a-passo', { 'aria-live': 'polite' });
    const erro = h('div.alerta', { role: 'alert', hidden: true });
    const btVoltar = botao('Voltar', { classe: 'pequeno', 'data-acao': 'perg-voltar' }, () => ir(atual - 1));
    const btPular = botao('Pular', { classe: 'fantasma pequeno', 'data-acao': 'perg-pular' }, () => {
      respostas[atual] = { pulada: true };
      if (atual < montadas.length - 1) ir(atual + 1);
      else responder();
    });
    const btAvancar = botao('Avançar', { classe: 'pequeno', 'data-acao': 'perg-avancar' }, () => {
      const r = lerEtapa(etapas[atual], montadas[atual].campos);
      if (!r.ok) return mostrarErro(r.erro);
      respostas[atual] = r.valor;
      ir(atual + 1);
    });
    const btResponder = botao('Responder', { classe: 'primario pequeno', 'data-acao': 'perg-responder' }, () => responder());
    const respostas = [];
    const intencao = new Intencao();
    const slotDesfazer = h('div.n3a-desfazer-slot', { hidden: true });
    let desfazerAtivo = null;
    const ehCliqueUnico = montadas.length === 1 && (etapas[0].tipo === 'escolha_unica' || etapas[0].tipo === 'sim_nao');
    const mostrarErro = (m) => {
      erro.hidden = !m;
      erro.textContent = m || '';
    };
    const ir = (k) => {
      atual = Math.max(0, Math.min(montadas.length - 1, k));
      montadas.forEach((m, i) => {
        m.el.hidden = i !== atual;
      });
      passo.textContent = montadas.length > 1 ? `Passo ${atual + 1} de ${montadas.length}` : '';
      btVoltar.hidden = atual === 0;
      btAvancar.hidden = atual >= montadas.length - 1;
      btResponder.hidden = atual < montadas.length - 1;
      btPular.hidden = etapas[atual].obrigatoria;
      mostrarErro('');
    };
    const travarControles = (tr) => {
      for (const el of form.querySelectorAll('input, textarea, button')) {
        if (!el.closest('.n3a-desfazer-slot')) el.disabled = tr;
      }
    };
    // `rotulo`: a opção escolhida no clique único (com Desfazer). Com a conversa já fechada, o
    // resultado do envio vai num aviso: o cartão não está mais na tela para mostrar.
    const dispararEnvio = async (corpo, rotulo) => {
      btResponder.disabled = true;
      const qual = rotulo ? ` "${txt(rotulo).slice(0, 60)}"` : '';
      try {
        const r = await intencao.executar(`/api/v1/sessoes/${enc(c.sessao)}/perguntas/${enc(d.pergunta)}/responder`, { metodo: 'POST', corpo });
        if (r) {
          it.enviada = true;
          it.fim = it.fim || { motivo: 'respondida', quem: { pessoa: euPessoa() } };
          atualizarEstadoPergunta(it);
          emitir('n3a-porti', { nome: 'pergunta.respondida', dados: { pergunta: d.pergunta } });
          if (c.destruida && rotulo) avisar(`Resposta${qual} enviada.`);
        }
      } catch (e) {
        if (e instanceof ErroApi && e.status === 401) return;
        travarControles(false);
        const m = `${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`;
        mostrarErro(m);
        if (c.destruida) avisar(`A resposta${qual} não foi enviada. ${m} Confira na conversa.`, true);
      } finally {
        btResponder.disabled = false;
      }
    };
    const responder = async () => {
      if (!souPessoa()) return mostrarErro('Só uma pessoa responde perguntas do agente.');
      if (desfazerAtivo) return;
      if (!respostas[atual] || atual === montadas.length - 1) {
        const r = lerEtapa(etapas[atual], montadas[atual].campos);
        if (!r.ok && !respostas[atual]) return mostrarErro(r.erro);
        if (r.ok) respostas[atual] = r.valor;
      }
      const corpo = montadas.length > 1
        ? { respostas: etapas.map((_, i) => respostas[i] || { pulada: true }) }
        : { ...(respostas[0] || {}) };
      if (corpo.pulada) corpo.opcoes = [];
      delete corpo.pulada;
      const visto = c.ultimoCursor || (c.ultimoId > 0 ? `g1:${c.ultimoId}` : '');
      if (visto) corpo.visto_ate_evento_id = visto;
      corpo.origem_entrada = 'app';
      const soOpcao = ehCliqueUnico && Array.isArray(corpo.opcoes) && corpo.opcoes.length === 1 && !corpo.texto;
      if (soOpcao) {
        const opObj = etapas[0].opcoes.find((o) => o.id === corpo.opcoes[0]);
        const rotOp = opObj ? txt(opObj.rotulo, opObj.id) : corpo.opcoes[0];
        travarControles(true);
        desfazerAtivo = criarContagemDesfazer({
          rotulo: rotOp,
          duracaoMs: c.n3aDesfazerMs ?? DESFAZER_MS,
          cont: slotDesfazer,
          aoConfirmar: () => {
            desfazerAtivo = null;
            dispararEnvio(corpo, rotOp);
          },
          aoDesfazer: () => {
            desfazerAtivo = null;
            respostas[0] = undefined;
            travarControles(false);
            avisar('Envio cancelado.');
          },
        });
        return;
      }
      await dispararEnvio(corpo);
    };
    if (c && Array.isArray(c.desligar)) {
      // A conversa (ou a folha filha) fechou com a contagem aberta: a resposta escolhida segue já,
      // em vez de sumir calada. Só não segue no sair e no 401, que fecham a conversa e limpam
      // `estado.eu` no mesmo passo: por isso a decisão espera o fim desse passo (microtarefa).
      c.desligar.push(() => {
        const pend = desfazerAtivo;
        if (pend) Promise.resolve().then(() => (estado.eu ? pend.confirmar() : pend.cancelar(false)));
      });
    }
    const form = h('form.n3a-perg-form', { 'aria-label': 'Responder ao agente' }, ...montadas.map((m) => m.el), erro, slotDesfazer,
      h('div.acoes', passo, btVoltar, btPular, btAvancar, btResponder));
    form.addEventListener('submit', (e) => {
      e.preventDefault();
      if (!btResponder.hidden) responder();
      else btAvancar.click();
    });
    it.elForm = form;
    it.elSituacao = h('div.n3a-perg-sit', { role: 'status', hidden: true });
    limpar(it.el, h('article.cartao.n3a-perg', { 'data-pergunta': txt(d.pergunta), 'aria-label': 'Pergunta do agente' },
      h('div.perm-cab',
        criarAvatar(txt(c.info.agente) || c.sessao, 'esperando_permissao', 'm'),
        h('div.perm-id', h('div.perm-titulo', 'O agente perguntou'),
          h('div.perm-sessao', d.vence_em ? h('span.apoio', `responde até ${horaCurta(d.vence_em)}`) : null))),
      form, it.elSituacao));
    ir(0);
  }
  atualizarEstadoPergunta(it);
}

function atualizarEstadoPergunta(it) {
  const f = it.fim;
  const vencida = !f && it.d && it.d.vence_em && Date.parse(it.d.vence_em) < Date.now();
  if (!f && !vencida) return;
  const rot = {
    respondida: 'Respondida',
    vencida: 'Venceu sem resposta',
    turno_cancelado: 'Turno cancelado',
    sessao_fechada: 'Conversa encerrada',
    sessao_reiniciou: 'O agente reiniciou',
  }[f ? f.motivo : 'vencida'] || 'Encerrada';
  const quem = f && f.quem ? (typeof f.quem === 'string' ? f.quem : txt(f.quem.pessoa)) : '';
  for (const el of it.elForm.querySelectorAll('input, textarea, button')) el.disabled = true;
  it.elForm.setAttribute('aria-disabled', 'true');
  it.elSituacao.hidden = false;
  it.elSituacao.textContent = `${rot}${quem ? ` por ${quem}` : ''}`;
  it.el.firstChild && it.el.firstChild.setAttribute('data-situacao', f ? txt(f.motivo) : 'vencida');
}

// ---------------------------------------------------------------------------
// W-78: troca da conta da conversa (GET/PUT /api/v1/sessoes/{s}/conta, EP10-16)
// ---------------------------------------------------------------------------
// Códigos do servidor que a pessoa lê em palavras: por que uma opção não dá (`opcoes[].motivo`) e
// por que a conversa não troca agora (`motivo_nao_troca`)
const MOTIVO_CONTA_FORA = new Map([['conta.pausada', 'pausada'], ['conta.login_vencido', 'login vencido'], ['conta.sem_perfil_no_no', 'sem login nesta máquina'], ['conta.indisponivel', 'indisponível']]);
const TROCA_EM_TURNO = 'Espere o turno terminar para trocar a conta (a troca no meio do turno é recusada).';
const MOTIVO_SEM_TROCA = new Map([['em_turno', TROCA_EM_TURNO], ['sessao_fechada', 'A conversa está fechada: a conta dela não muda mais.']]);

export async function dialogoConta(c) {
  const corpo = h('div.n3a-conta', { 'aria-busy': 'true' }, h('div.esqueleto', h('div.esqueleto-item'), h('div.esqueleto-item')));
  const erro = h('div.alerta', { role: 'alert', hidden: true });
  const btTrocar = botao('Trocar', { classe: 'primario', disabled: true, 'data-acao': 'conta-trocar' });
  const dlg = abrirDialogo({ titulo: 'Conta desta conversa', classe: 'n3a-dlg-conta', corpo: [corpo, erro], rodape: [botao('Fechar', {}, () => dlg.close()), btTrocar] });
  let info;
  try {
    ({ dados: info } = await chamar(`/api/v1/sessoes/${enc(c.sessao)}/conta`));
  } catch (e) {
    corpo.removeAttribute('aria-busy');
    limpar(corpo, h('p', `${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`));
    return dlg;
  }
  corpo.removeAttribute('aria-busy');
  const atual = info.conta || null;
  const ops = (Array.isArray(info.opcoes) ? info.opcoes : []).filter((o) => o && typeof o.conta_id === 'string');
  // O servidor diz em cada opção se dá para continuar com ela (`selecionavel`) e, se não, o `motivo`.
  // A lista traz a conta atual: continuar com ela não é troca, e ela pode ser justamente a que não
  // dá (em verificação). Só conta como saída a que dá e é outra; o seletor começa nela
  const ehAtual = (o) => !!atual && o.conta_id === atual.conta_id;
  const outras = ops.filter((o) => o.selecionavel !== false && !ehAtual(o));
  const sufixo = (o) => (o.selecionavel === false ? ` (${MOTIVO_CONTA_FORA.get(o.motivo) || 'indisponível'})` : ehAtual(o) ? ' (atual)' : '');
  const emTurno = ocupada(c);
  const sel = h('select.campo', { 'aria-label': 'Conta para continuar a conversa', disabled: emTurno || !info.pode_trocar || !outras.length },
    ops.map((o) => h('option', { value: o.conta_id, disabled: o.selecionavel === false || ehAtual(o) }, `${txt(o.apelido, 'conta')}${sufixo(o)}`)));
  if (outras.length) sel.value = outras[0].conta_id;
  const motivo = emTurno ? TROCA_EM_TURNO
    : !info.pode_trocar ? MOTIVO_SEM_TROCA.get(info.motivo_nao_troca) || 'A troca não está disponível para esta conversa.'
      : !outras.length ? `Nenhuma outra conta ${txt(info.provedor)} disponível nesta máquina.` : '';
  limpar(corpo,
    h('p', 'Conta atual: ', h('strong', atual ? txt(atual.apelido, 'sem apelido') : 'nenhuma'), info.provedor ? h('span.selo', txt(info.provedor)) : null),
    h('label.n3a-campo', h('span', 'Continuar com'), sel),
    motivo ? h('p.apoio', { 'data-motivo': '1' }, motivo) : h('p.apoio', 'O histórico fica; só a conta que executa os próximos turnos muda. Contas de outro provedor não aparecem.'),
  );
  btTrocar.disabled = !!motivo;
  const intencao = new Intencao();
  btTrocar.addEventListener('click', async () => {
    if (!sel.value) return;
    erro.hidden = true;
    btTrocar.disabled = true;
    try {
      const r = await intencao.executar(`/api/v1/sessoes/${enc(c.sessao)}/conta`, { metodo: 'PUT', corpo: { conta_id: sel.value, etag_base: info.etag } });
      if (r) {
        const nova = r.dados && r.dados.conta;
        avisar(`Conta trocada${nova && nova.apelido ? ` para ${txt(nova.apelido)}` : ''}. O histórico continua.`);
        dlg.close();
        contaTrocada(c, sel.value);
        c.recarregarRetrato();
      }
    } catch (e) {
      erro.hidden = false;
      const m = e && e.codigo === 'conta.troca_em_turno' ? 'Há um turno em andamento: espere terminar e tente de novo.'
        : e && e.codigo === 'conta.provedor_diferente' ? 'Essa conta é de outro provedor; a conversa só troca dentro do mesmo provedor.'
          : e && e.status === 409 ? 'A conta mudou enquanto a tela estava aberta. Feche e abra de novo.'
            : mensagemAmigavel(e);
      erro.textContent = `${m}${e && e.codigo ? ` (${e.codigo})` : ''}`;
      btTrocar.disabled = false;
    }
  });
  return dlg;
}

// ---------------------------------------------------------------------------
// P2 · Caminho de arquivo curto na prosa do chat (pós-processador DOM — 0 B Faixa 1)
// TRAVA M-73 / W-15: NUNCA encurta dentro de .permissao, .bloco-fer, .trilha, .dif, .cru, pre
// ---------------------------------------------------------------------------
const CLASSES_PROIBIDAS_CAMINHO = ['permissao', 'bloco-fer', 'trilha', 'dif', 'cru'];
const RE_CAMINHO_UNIX = /^(?:\/|\.\.?\/|[A-Za-z0-9_@.-]+\/)[^\s]+$/;
const RE_CAMINHO_WIN = /^[A-Za-z]:\\[^\s]+$/;
const RE_SUFIXO_LINHA = /((?::\d+(?::\d+)?|#L\d+(?:-L\d+)?))$/;
// Só encurta o que parece arquivo de verdade: rota de API, URL, marcador de rota e curinga ficam inteiros.
const RE_NAO_ARQUIVO = /^\/api\/|^\/\/|[{}<>*?|"]/;
// extensão no fim (`equipe.rs`) ou arquivo de ponto inteiro (`.gitignore`, `.dockerignore`)
const RE_EXTENSAO = /\.[a-zA-Z0-9]{1,8}$|^\.[A-Za-z0-9][\w.-]*$/;
const NOMES_DE_ARQUIVO = new Set(['Makefile', 'GNUmakefile', 'Dockerfile', 'Containerfile', 'Procfile', 'Justfile', 'Rakefile', 'Gemfile', 'Vagrantfile', 'Jenkinsfile', 'Caddyfile', 'Brewfile', 'LICENSE', 'README', 'CHANGELOG', 'NOTICE', 'AUTHORS', 'CODEOWNERS', 'COPYING', 'VERSION']);

function emAreaProibidaCaminho(el) {
  for (let p = el; p; p = p.parentNode) {
    if (p.tagName === 'PRE') return true;
    if (p.classList) {
      for (const cls of CLASSES_PROIBIDAS_CAMINHO) {
        if (p.classList.contains(cls)) return true;
      }
    }
  }
  return false;
}

function dividirCaminho(bruto) {
  const m = RE_SUFIXO_LINHA.exec(bruto);
  const sufixo = m ? m[1] : '';
  const base = sufixo ? bruto.slice(0, -sufixo.length) : bruto;
  const sep = base.includes('\\') && !base.includes('/') ? '\\' : '/';
  const segs = base.split(/[\\/]+/).filter(Boolean);
  return { base, sufixo, sep, segs };
}

/** Detecta se um trecho em `<code>` é um caminho longo elegível para encurtamento seguro. */
export function ehCaminhoLongo(texto) {
  if (typeof texto !== 'string') return false;
  if (texto.length < 22 || texto !== texto.trim() || /\s/.test(texto)) return false;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(texto)) return false;
  if (contarOcultos(texto) > 0) return false;
  if (!RE_CAMINHO_UNIX.test(texto) && !RE_CAMINHO_WIN.test(texto)) return false;
  if (RE_NAO_ARQUIVO.test(texto)) return false;
  const { segs } = dividirCaminho(texto);
  if (segs.length < 3) return false;
  // `:param` de rota (o `C:` do Windows e o `:linha` do fim não começam segmento)
  if (segs.some((s) => /^:[A-Za-z_]/.test(s))) return false;
  const ultimo = segs[segs.length - 1];
  if (!ultimo || ultimo === '.' || ultimo === '..') return false;
  return RE_EXTENSAO.test(ultimo) || NOMES_DE_ARQUIVO.has(ultimo);
}

/**
 * Calcula rótulo curto (nome do arquivo ou `pasta/arquivo` quando ambíguo) para cada caminho longo.
 * Devolve Map<caminhoCompleto, rotuloCurto>.
 */
export function mapaRotulosCurtos(caminhos) {
  const unicos = [...new Set((Array.isArray(caminhos) ? caminhos : []).filter(ehCaminhoLongo))];
  const porBase = new Map();
  for (const full of unicos) {
    const info = dividirCaminho(full);
    if (!porBase.has(info.base)) porBase.set(info.base, info);
  }
  const bases = [...porBase.keys()];
  const profundidade = new Map(bases.map((b) => [b, 1]));
  for (let rodada = 0; rodada < 8; rodada++) {
    const grupos = new Map();
    for (const b of bases) {
      const info = porBase.get(b);
      const n = Math.min(profundidade.get(b), info.segs.length);
      const rot = info.segs.slice(-n).join('/');
      if (!grupos.has(rot)) grupos.set(rot, []);
      grupos.get(rot).push(b);
    }
    let colisao = false;
    for (const lista of grupos.values()) {
      if (lista.length > 1) {
        for (const b of lista) {
          const info = porBase.get(b);
          if (profundidade.get(b) < info.segs.length) {
            profundidade.set(b, profundidade.get(b) + 1);
            colisao = true;
          }
        }
      }
    }
    if (!colisao) break;
  }
  const res = new Map();
  for (const full of unicos) {
    const info = dividirCaminho(full);
    const n = Math.min(profundidade.get(info.base) || 1, info.segs.length);
    const curto = `${info.segs.slice(-n).join('/')}${info.sufixo}`;
    res.set(full, curto.length < full.length ? curto : full);
  }
  return res;
}

// `![alt](caminho)` (imagem/vídeo) e `[](caminho)` (rótulo vazio) também: o agente entrega mídia assim (#105544)
const RE_MD_LINK_ARQ = /(!?)\[([^\]\n]{0,500})\]\(([^()\s]{1,2048})\)/g;
const RE_ARQ_IMAGEM = /\.(png|jpe?g|webp|gif|avif|bmp|ico|svg)$/i;
const RE_ARQ_VIDEO = /\.(mp4|m4v|webm|mov|ogv)$/i;
const RE_ARQ_MD = /\.(md|markdown|mdx)$/i;
const RE_CAMINHO_WIN_ABS = /^[A-Za-z]:\\/;
const RE_CAMINHO_SOLTO_DUV = /(^|[\s([{"'«:;,])((?:[A-Za-z]:\\[A-Za-z0-9._-]+(?:\\[A-Za-z0-9._-]+)+|\/[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)+|[A-Za-z0-9._-]+(?:\/[A-Za-z0-9._-]+)+)\.(?:md|markdown|mdx|txt|json|jsonl|toml|ya?ml|mjs|cjs|jsx?|tsx?|rs|py|sh|ps1|sql|css|html?|xml|csv|log|patch|diff|pdf|png|jpe?g|webp|gif|avif|svg|mp4|m4v|webm|mov|ogv|mp3|wav|m4a|ogg|env|ini|conf)(?:(?::\d{1,7}(?:-\d{1,7})?)|(?:#L\d{1,7}(?:-L?\d{1,7})?))?)(?=$|[\s)\]}"'».,;:!?])/gi;
const RE_DOMINIO_PRIMEIRO_SEG = /\.(?:com|net|org|io|dev|me|br|app|ai|gov|edu|co|uk|us|xyz|info|biz|tv|gg|pt|es|de|fr)$/i;

function garantirCssLeitorMd() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-lazy-leitor-md')) return;
  if (!/^(?:https?|tauri|app|corppane|capacitor):/.test(import.meta.url)) return;
  const link = document.createElement('link');
  link.id = 'css-lazy-leitor-md';
  link.rel = 'stylesheet';
  link.href = new URL('../../css/lazy/leitor-md.css', import.meta.url).href;
  document.head.append(link);
}

function dispararDownloadArea(url, nome) {
  if (typeof document === 'undefined' || !document.body) return;
  const a = document.createElement('a');
  a.href = url;
  a.download = nome || 'arquivo';
  a.rel = 'noopener noreferrer';
  document.body.append(a);
  if (typeof a.click === 'function') a.click();
  a.remove();
}

function copiarTextoComFeedback(el, textoCopia, msgOk) {
  const ok = () => {
    if (el) {
      el.setAttribute('data-copiado', '1');
      setTimeout(() => { if (el.isConnected) el.removeAttribute('data-copiado'); }, 1400);
    }
    avisar(msgOk || 'Caminho copiado.');
  };
  try {
    const p = typeof navigator !== 'undefined' && navigator.clipboard && typeof navigator.clipboard.writeText === 'function'
      ? navigator.clipboard.writeText(textoCopia)
      : null;
    if (p && typeof p.then === 'function') p.then(ok, () => avisar('Não foi possível copiar o caminho.', true));
    else ok();
  } catch {
    avisar('Não foi possível copiar o caminho.', true);
  }
}

/**
 * Resolve caminho citado (`file:///...`, `/...`, `X:\...` de nó Windows ou relativo) contra `areas`
 * (e `pastaConversa` como fallback). Recusa `..`, `\\` fora de caminho absoluto Windows e controle.
 */
export function resolverCaminhoEmArea(bruto, areas = estado.areas, areaAtivaId = estado.areaAtiva, pastaConversa = '') {
  if (typeof bruto !== 'string') return null;
  let s = bruto.trim();
  if (!s || /[\u0000-\u001f\u007f]/.test(s)) return null;

  const ehWin = RE_CAMINHO_WIN_ABS.test(s);
  if (!ehWin && s.includes('\\')) return null;
  if (ehWin) {
    if (s.includes('/')) return null;
    s = s.replace(/\\/g, '/');
  }
  if (contarOcultos(s) > 0) return null;

  if (!ehWin) {
    if (/^file:\/\//i.test(s)) {
      if (/^file:\/\/\//i.test(s)) s = s.slice(7);
      else if (/^file:\/\/localhost\//i.test(s)) s = s.slice(16);
      else return null;
    } else if (/^[a-z][a-z0-9+.-]*:/i.test(s)) {
      return null;
    }
  }

  let linha = null;
  let cam = s;
  const mHash = /#L(\d{1,7})(?:-L?(\d{1,7}))?$/i.exec(cam);
  if (mHash) {
    linha = mHash[2] ? `${mHash[1]}-${mHash[2]}` : mHash[1];
    cam = cam.slice(0, mHash.index);
  } else {
    const mDoisPontos = /:(\d{1,7})(?:-(\d{1,7})|:(\d{1,7}))?$/.exec(cam);
    if (mDoisPontos) {
      linha = mDoisPontos[2] ? `${mDoisPontos[1]}-${mDoisPontos[2]}` : mDoisPontos[1];
      cam = cam.slice(0, mDoisPontos.index);
    }
  }

  if (!cam) return null;
  if (/%2f/i.test(cam)) return null;
  if (cam.includes('%')) {
    try {
      cam = decodeURIComponent(cam);
    } catch {
      return null;
    }
  }
  if (!cam || /[\u0000-\u001f\u007f\\]/.test(cam) || contarOcultos(cam) > 0) return null;
  const caminhoCompleto = (() => {
    const suf = mHash ? mHash[0] : (/:(\d{1,7})(?:-(\d{1,7})|:(\d{1,7}))?$/.exec(s)?.[0] || '');
    return `${ehWin ? bruto.trim() : cam + suf}`;
  })();

  const segs = cam.split('/').filter((seg, idx) => !(idx === 0 && seg === ''));
  if (!segs.length || segs.some((seg) => seg === '' || seg === '..' || seg === '.')) {
    // Permite `./` apenas no início de caminho relativo
    if (ehWin || !cam.startsWith('./') || cam.slice(2).split('/').some((seg) => !seg || seg === '..' || seg === '.')) return null;
    cam = cam.slice(2);
  }

  const nome = cam.split('/').pop() || cam;
  const listaAreas = Array.isArray(areas) ? areas : [];
  const areasComCaminho = coletarRaizesAreas(listaAreas, areaAtivaId);

  if (ehWin) {
    const camLower = cam.toLowerCase();
    for (const a of areasComCaminho) {
      if (a.win && camLower.startsWith(`${a.baseLower}/`)) {
        const rel = cam.slice(a.base.length + 1);
        if (rel) return { dentro: true, areaId: a.id, caminhoRel: rel, linha, nome, caminhoCompleto };
      }
    }
    // Nó Windows em container Linux (`raiz_no` = `/workspaces/<Repo>` vs `E:\<Repo>\...`):
    // casa o primeiro segmento após `<drive>:/` com o nome da pasta raiz de alguma área.
    const segWin = segs[1] ? segs[1].toLowerCase() : '';
    if (segWin && segs.length >= 3) {
      for (const a of areasComCaminho) {
        const ult = a.base.split('/').pop() || '';
        if (ult && ult.toLowerCase() === segWin) {
          const rel = segs.slice(2).join('/');
          if (rel) return { dentro: true, areaId: a.id, caminhoRel: rel, linha, nome, caminhoCompleto };
        }
      }
    }
    return { dentro: false, areaId: null, caminhoRel: '', linha, nome, caminhoCompleto };
  }

  if (cam.startsWith('/')) {
    for (const a of areasComCaminho) {
      if (!a.win && cam.startsWith(`${a.base}/`)) {
        const rel = cam.slice(a.base.length + 1);
        if (rel) return { dentro: true, areaId: a.id, caminhoRel: rel, linha, nome, caminhoCompleto };
      }
    }
    const basePasta = String(pastaConversa || '').trim().replace(/\/+$/, '');
    if (!areasComCaminho.length && basePasta && areaAtivaId && cam.startsWith(`${basePasta}/`)) {
      const rel = cam.slice(basePasta.length + 1);
      // `porPasta`: sem as raízes das áreas, a pasta da conversa faz as vezes da raiz. Só acerta
      // se a conversa roda na raiz da área; o clique resolve de novo (`comArquivoCitado`).
      if (rel) return { dentro: true, areaId: areaAtivaId, caminhoRel: rel, linha, nome, caminhoCompleto, porPasta: true, pasta: basePasta };
    }
    return { dentro: false, areaId: null, caminhoRel: '', linha, nome, caminhoCompleto };
  }

  const areaValida = (id) => Boolean(
    id && !String(id).includes('/') && (!listaAreas.length || listaAreas.some((a) => a && a.id === id)),
  );
  const alvoArea = (areaValida(areaAtivaId) ? areaAtivaId : '')
    || (areaValida(estado.areaAtiva) ? estado.areaAtiva : '')
    || (listaAreas[0] && listaAreas[0].id)
    || '';
  if (!alvoArea) return { dentro: false, areaId: null, caminhoRel: '', linha, nome, caminhoCompleto };
  return { dentro: true, areaId: alvoArea, caminhoRel: cam, linha, nome, caminhoCompleto };
}

/**
 * Coleta as raízes absolutas de cada área: a raiz do servidor (`caminho`) e as raízes alternativas
 * em nós ligados (`raizes_nos`, vindas de `nos_areas.raiz_no`), da mais longa para a mais curta.
 */
function coletarRaizesAreas(listaAreas, areaAtivaId) {
  const vistas = new Set();
  const out = [];
  const add = (id, bruto) => {
    if (!id || typeof bruto !== 'string') return;
    const cru = bruto.trim();
    const win = /^[A-Za-z]:[\\/]/.test(cru);
    const base = (win ? cru.replace(/\\/g, '/') : cru).replace(/\/+$/, '');
    if (!base || (!win && !base.startsWith('/'))) return;
    const chave = `${id}\0${win ? base.toLowerCase() : base}`;
    if (vistas.has(chave)) return;
    vistas.add(chave);
    out.push({ id, base, baseLower: base.toLowerCase(), win });
  };
  for (const a of listaAreas) {
    if (!a || !a.id) continue;
    add(a.id, a.caminho);
    if (Array.isArray(a.raizes_nos)) {
      for (const r of a.raizes_nos) add(a.id, r);
    }
  }
  out.sort((a, b) => (b.base.length - a.base.length) || (a.id === areaAtivaId ? -1 : b.id === areaAtivaId ? 1 : 0));
  return out;
}

function abrirArquivoCitado(info) {
  if (!info || !info.dentro) return;
  const ev = {
    area: info.areaId,
    caminho: info.caminhoRel,
    linha: info.linha || null,
    modo: RE_ARQ_MD.test(info.caminhoRel) ? 'previa' : null,
  };
  if (info.noId) ev.no = info.noId;
  emitir('arquivo:abrir', ev);
}

function baixarArquivoCitado(info) {
  if (!info || !info.dentro) return;
  dispararDownloadArea(api.urlArquivoConteudo(info.areaId, info.caminhoRel, info.noId), info.nome);
}

/** Alguma área com a raiz (`caminho` ou `raizes_nos`)? Só a conta admin recebe, e só em `GET /api/v1/areas`. */
function temRaizDeArea(areas) {
  return Array.isArray(areas) && areas.some((a) => a && (
    (typeof a.caminho === 'string' && a.caminho.trim())
    || (Array.isArray(a.raizes_nos) && a.raizes_nos.some((r) => typeof r === 'string' && r.trim()))
  ));
}

let buscaRaizesAreas = null;

/**
 * Busca uma vez as raízes das áreas, que a lista da sessão (`/sessao-web/atual`) não traz.
 * `null` quando não há o que esperar: elas já vieram ou a conta não é admin.
 */
function garantirRaizesAreas() {
  if (temRaizDeArea(estado.areas) || !souAdmin()) return null;
  if (!buscaRaizesAreas) {
    buscaRaizesAreas = Promise.resolve()
      .then(() => api.areas(false))
      .then((r) => {
        const dados = r && r.dados;
        const lista = Array.isArray(dados && dados.areas) ? dados.areas : Array.isArray(dados) ? dados : null;
        if (lista && temRaizDeArea(lista)) {
          estado.areas = normalizarAreas(lista, estado.areaAtiva, estado.areas);
          emitir('areas-lista');
        }
      })
      .catch(() => {})
      .finally(() => { buscaRaizesAreas = null; });
  }
  return buscaRaizesAreas;
}

/**
 * Abrir/Baixar arquivo citado. O que foi resolvido pela pasta da conversa (`porPasta`, a tela ainda
 * sem as raízes das áreas) só acerta com a conversa na raiz da área: numa subpasta
 * (`…/trabalho/produtos/x`), `…/produtos/x/src/a.ts` virava `src/a.ts` na raiz e o Baixar dava 404
 * ("O arquivo não estava disponível no site"). Na hora do clique, resolve de novo com as raízes.
 */
function comArquivoCitado(info, acao) {
  if (!info || !info.dentro) return;
  if (!info.porPasta) {
    acao(info);
    return;
  }
  const refazer = () => {
    const novo = resolverCaminhoEmArea(info.caminhoCompleto, estado.areas, info.areaId || estado.areaAtiva, info.pasta);
    if (!novo) acao(info);
    else if (novo.dentro) acao(info.noId ? { ...novo, noId: info.noId } : novo);
    else avisar(`Arquivo fora das áreas: ${info.caminhoCompleto}`, true);
  };
  const espera = garantirRaizesAreas();
  if (espera) espera.then(refazer);
  else refazer();
}

function criarChipArquivo(info, rotulo) {
  garantirCssLeitorMd();
  const sufixoLinha = info.linha && !String(rotulo).includes(`:${info.linha}`) && !String(rotulo).includes(`#L${info.linha}`)
    ? `:${info.linha}`
    : '';
  const rotuloVis = `${rotulo}${sufixoLinha}`;

  if (info.dentro) {
    const btAbrir = h('button.n3a-arq-bt.n3a-arq-bt-abrir', {
      type: 'button',
      title: `Abrir no leitor: ${info.caminhoCompleto}`,
      on: { click: () => comArquivoCitado(info, abrirArquivoCitado) },
    }, rotuloVis);
    const btBaixar = h('button.n3a-arq-bt.n3a-arq-bt-baixar', {
      type: 'button',
      title: `Baixar ${info.nome}`,
      'aria-label': `Baixar ${info.nome}`,
      on: { click: () => comArquivoCitado(info, baixarArquivoCitado) },
    }, icone('baixar'));
    const btCopiar = h('button.n3a-arq-bt.n3a-arq-bt-copiar', {
      type: 'button',
      title: `Copiar caminho: ${info.caminhoCompleto}`,
      'aria-label': `Copiar caminho: ${info.caminhoCompleto}`,
      on: { click: () => copiarTextoComFeedback(btCopiar, info.caminhoCompleto, `Caminho copiado: ${info.nome}`) },
    }, icone('copiar'));
    return h('span.n3a-arq-chip', {
      'data-caminho-completo': info.caminhoCompleto,
      'data-area': info.areaId,
      'data-caminho': info.caminhoRel,
    }, btAbrir, btBaixar, btCopiar);
  }

  const btCopiarFora = h('button.n3a-arq-bt.n3a-arq-bt-copiar', {
    type: 'button',
    title: `Copiar caminho: ${info.caminhoCompleto}`,
    'aria-label': `Copiar caminho: ${info.caminhoCompleto}`,
    on: { click: () => copiarTextoComFeedback(btCopiarFora, info.caminhoCompleto, `Caminho copiado: ${info.nome}`) },
  }, icone('copiar'));
  return h('span.n3a-arq-chip.fora-area', {
    title: info.caminhoCompleto,
    'data-caminho-completo': info.caminhoCompleto,
    'data-rotulo': rotulo,
  }, h('span.n3a-arq-nome-fora', rotuloVis), h('span.n3a-arq-selo', 'Fora da área'), btCopiarFora);
}

/**
 * Prévia de imagem da área citada como `![alt](caminho)` (#105544): a imagem (clique abre no leitor)
 * com o chip do arquivo embaixo. Só arquivo da área, pela mesma rota do leitor (CT-3: nada externo);
 * se não carregar (404, sem permissão, área adivinhada pela pasta), fica só o chip.
 */
function criarImagemArquivo(info, alt) {
  garantirCssLeitorMd();
  const img = h('img.n3a-img-arq', {
    src: api.urlArquivoConteudo(info.areaId, info.caminhoRel, info.noId),
    alt: alt || info.nome,
    loading: 'lazy',
    decoding: 'async',
  });
  const abrir = h('button.n3a-img-abrir', {
    type: 'button',
    title: `Abrir no leitor: ${info.caminhoCompleto}`,
    'aria-label': `Abrir imagem no leitor: ${info.nome}`,
    on: { click: () => comArquivoCitado(info, abrirArquivoCitado) },
  }, img);
  img.addEventListener('error', () => abrir.remove());
  return h('span.n3a-img-chat', { 'data-caminho-completo': info.caminhoCompleto }, abrir, criarChipArquivo(info, alt || info.nome));
}

/**
 * Player de vídeo inline para vídeos da área citados em dúvida ou conversa (#103545):
 * toca direto dentro do CorpPane via `/api/v1/areas/{area}/arquivos/conteudo` (Range 206,
 * `media-src 'self'`), com chip de abrir no leitor/baixar/copiar abaixo. Se o vídeo não existir
 * (404), remove o `<video>` e preserva o chip.
 */
function criarVideoArquivo(info, rotulo) {
  garantirCssLeitorMd();
  const video = h('video.n3a-vid-arq', {
    src: api.urlArquivoConteudo(info.areaId, info.caminhoRel, info.noId),
    controls: true,
    playsinline: true,
    preload: 'metadata',
    'aria-label': rotulo || info.nome,
  });
  const moldura = h('span.n3a-vid-moldura', video);
  video.addEventListener('error', () => moldura.remove());
  return h('span.n3a-vid-chat', { 'data-caminho-completo': info.caminhoCompleto }, moldura, criarChipArquivo(info, rotulo || info.nome));
}

function pareceDestinoArquivo(dest) {
  if (!dest || typeof dest !== 'string') return false;
  if (/^file:\/\//i.test(dest)) return true;
  if (/^[a-z][a-z0-9+.-]*:/i.test(dest)) return false;
  if (dest.startsWith('//')) return false;
  if (dest.startsWith('/')) return !RE_NAO_ARQUIVO.test(dest);
  return /(\/|#L\d+|:\d+$|\.[a-z0-9]{1,10}(?:$|[#:]))/i.test(dest);
}

function emContextoProibidoLink(el) {
  for (let p = el; p; p = p.parentNode) {
    if (p.nodeType !== 1) continue;
    const tag = (p.tagName || '').toLowerCase();
    if (tag === 'pre' || tag === 'code' || tag === 'a' || tag === 'button') return true;
    if (p.classList && (
      p.classList.contains('permissao') || p.classList.contains('bloco-fer') ||
      p.classList.contains('trilha') || p.classList.contains('dif') ||
      p.classList.contains('cru') || p.classList.contains('n3a-arq-chip')
    )) return true;
  }
  return false;
}

function coletarNosTextoProsa(el, out) {
  if (!el || !el.childNodes) return;
  for (const filho of [...el.childNodes]) {
    if (filho.nodeType === 3) {
      const txt = filho.data ?? filho.nodeValue ?? filho.textContent ?? '';
      if (txt.includes('](')) out.push(filho);
    } else if (filho.nodeType === 1 && !emContextoProibidoLink(filho)) {
      coletarNosTextoProsa(filho, out);
    }
  }
}

/**
 * Converte caminhos de arquivo e imagens citados em texto de dúvida (`operacao/.../aviso.md`,
 * `conteudo/.../folha.jpg`, `<code>caminho</code>` ou links internos markdown) em chips clicáveis
 * (e prévia de imagem inline quando for imagem), abrindo diretamente no leitor integrado do CorpPane.
 * Ignora URLs/domínios, `..`, blocos `<pre>` e chips já convertidos.
 */
export function vincularArquivosNaDuvida(raiz, ctx = {}) {
  if (!raiz || typeof raiz.querySelectorAll !== 'function') return 0;
  const areasCtx = ctx.areas ?? estado.areas;
  const areaAtivaCtx = ctx.areaAtiva ?? estado.areaAtiva;
  const pastaCtx = ctx.pastaConversa || '';
  let alterados = 0;

  const caminhoValido = (cand) => {
    if (!cand || typeof cand !== 'string') return false;
    if (cand.includes('..') || /^[a-z][a-z0-9+.-]*:\/\//i.test(cand)) return false;
    if (RE_NAO_ARQUIVO.test(cand)) return false;
    if (!cand.startsWith('/')) {
      const prim = cand.split('/')[0] || '';
      if (RE_DOMINIO_PRIMEIRO_SEG.test(prim)) return false;
    }
    return true;
  };

  const criarNoArquivo = (info, rotulo) => {
    if (info.dentro && RE_ARQ_IMAGEM.test(info.caminhoRel)) return criarImagemArquivo(info, rotulo || info.nome);
    if (info.dentro && RE_ARQ_VIDEO.test(info.caminhoRel)) return criarVideoArquivo(info, rotulo || info.nome);
    return criarChipArquivo(info, rotulo || info.nome);
  };

  const proibidoEmDuvida = (el) => {
    for (let p = el; p && p !== raiz; p = p.parentNode) {
      if (p.nodeType !== 1) continue;
      const tag = (p.tagName || '').toLowerCase();
      if (tag === 'pre' || tag === 'a' || tag === 'button') return true;
      if (p.classList && (
        p.classList.contains('n3a-arq-chip')
        || p.classList.contains('n3a-img-chat')
        || p.classList.contains('n3a-vid-chat')
        || p.classList.contains('bloco-fer')
        || p.classList.contains('dif')
        || p.classList.contains('cru')
      )) return true;
    }
    return false;
  };

  // 1) Links markdown internos (`a.md-link-interno[data-caminho-rel]`)
  for (const a of [...raiz.querySelectorAll('a.md-link-interno')]) {
    const cam = a.getAttribute('data-caminho-rel');
    if (!cam || !caminhoValido(cam)) continue;
    const info = resolverCaminhoEmArea(cam, areasCtx, areaAtivaCtx, pastaCtx);
    if (!info || !info.dentro) continue;
    const rot = (a.textContent || '').trim();
    a.replaceWith(criarNoArquivo(info, rot && rot !== cam ? rot : info.nome));
    alterados++;
  }

  // 2) `<code>` inline contendo um caminho de arquivo (fora de `<pre>`)
  for (const code of [...raiz.querySelectorAll('code')]) {
    if (proibidoEmDuvida(code)) continue;
    const bruto = (code.textContent || '').trim();
    if (!bruto || /\s/.test(bruto) || (!bruto.includes('/') && !RE_CAMINHO_WIN_ABS.test(bruto)) || !caminhoValido(bruto)) continue;
    RE_CAMINHO_SOLTO_DUV.lastIndex = 0;
    const mCode = RE_CAMINHO_SOLTO_DUV.exec(bruto);
    if (!mCode || mCode[2] !== bruto) continue;
    const info = resolverCaminhoEmArea(bruto, areasCtx, areaAtivaCtx, pastaCtx);
    if (!info || !info.dentro) continue;
    code.replaceWith(criarNoArquivo(info, info.nome));
    alterados++;
  }

  // 3) Caminhos soltos em nós de texto (ex.: `operacao/hp-cobasi-aviso-20261227/aviso.md`, `conteudo/.../folha.jpg`, `conteudo/.../video.mp4` ou `E:\Nerd-ofertas-SO\...`)
  const nosTexto = [];
  const coletar = (el) => {
    if (!el || !el.childNodes) return;
    for (const f of [...el.childNodes]) {
      if (f.nodeType === 3) {
        const s = f.data ?? f.nodeValue ?? f.textContent ?? '';
        if ((s.includes('/') || s.includes('\\')) && s.includes('.')) nosTexto.push(f);
      } else if (f.nodeType === 1) {
        const tag = (f.tagName || '').toLowerCase();
        if (tag === 'code' || proibidoEmDuvida(f)) continue;
        coletar(f);
      }
    }
  };
  coletar(raiz);

  for (const no of nosTexto) {
    const txtNo = no.data ?? no.nodeValue ?? no.textContent ?? '';
    RE_CAMINHO_SOLTO_DUV.lastIndex = 0;
    const partes = [];
    let ultimo = 0;
    let m;
    while ((m = RE_CAMINHO_SOLTO_DUV.exec(txtNo))) {
      const pref = m[1] || '';
      const cand = m[2] || '';
      const iniCand = m.index + pref.length;
      // Evita cortar URLs (`://...`) ou endereços de e-mail (`user@dom/x.md`)
      if (iniCand >= 3 && txtNo.slice(iniCand - 3, iniCand) === '://') continue;
      if (iniCand >= 1 && txtNo[iniCand - 1] === '@') continue;
      if (!caminhoValido(cand)) continue;
      const info = resolverCaminhoEmArea(cand, areasCtx, areaAtivaCtx, pastaCtx);
      if (!info || !info.dentro) continue;
      const antes = txtNo.slice(ultimo, iniCand);
      if (antes) partes.push(document.createTextNode(antes));
      partes.push(criarNoArquivo(info, info.nome));
      ultimo = iniCand + cand.length;
      alterados++;
    }
    if (ultimo > 0) {
      if (ultimo < txtNo.length) partes.push(document.createTextNode(txtNo.slice(ultimo)));
      const pai = no.parentNode;
      if (typeof no.replaceWith === 'function') {
        no.replaceWith(...partes);
      } else if (pai && typeof pai.replaceChildren === 'function') {
        const novos = [];
        for (const f of [...pai.childNodes]) {
          if (f === no) novos.push(...partes);
          else novos.push(f);
        }
        pai.replaceChildren(...novos);
      }
    }
  }
  return alterados;
}

/**
 * Converte links markdown `[rotulo](file:///...)` / `[rotulo](caminho/rel.ext#L10)` em chips clicáveis na `.prosa`.
 */
export function processarLinksArquivosNaProsa(raiz, ctx = {}) {
  if (!raiz || typeof raiz.querySelectorAll !== 'function') return 0;
  const prosas = [...raiz.querySelectorAll('.prosa')];
  if (raiz.classList && raiz.classList.contains('prosa')) prosas.unshift(raiz);
  const areasCtx = ctx.areas ?? estado.areas;
  const areaAtivaCtx = ctx.areaAtiva ?? estado.areaAtiva;
  const pastaCtx = ctx.pastaConversa || '';
  const noCtx = typeof ctx.no === 'string' ? ctx.no.trim() : '';
  const comNo = (info) => (info && noCtx ? { ...info, noId: noCtx } : info);
  let alterados = 0;

  for (const prosa of prosas) {
    if (emAreaProibidaCaminho(prosa)) continue;
    // Se a conversa renderizou antes de GET /api/v1/areas trazer `caminho` e `raizes_nos`,
    // reavalia chips marcados como "Fora da área" assim que as raízes chegarem.
    for (const chip of [...prosa.querySelectorAll('.n3a-arq-chip.fora-area[data-caminho-completo]')]) {
      if (emAreaProibidaCaminho(chip)) continue;
      const camComp = chip.getAttribute('data-caminho-completo') || '';
      const info = comNo(resolverCaminhoEmArea(camComp, areasCtx, areaAtivaCtx, pastaCtx));
      if (!info || !info.dentro) continue;
      const rot = chip.getAttribute('data-rotulo') || chip.querySelector('.n3a-arq-nome-fora')?.textContent || info.nome;
      const novo = criarChipArquivo(info, rot);
      if (typeof chip.replaceWith === 'function') chip.replaceWith(novo);
      else if (chip.parentNode && typeof chip.parentNode.replaceChild === 'function') chip.parentNode.replaceChild(novo, chip);
      alterados++;
    }
    const nos = [];
    coletarNosTextoProsa(prosa, nos);
    for (const no of nos) {
      const txtNo = no.data ?? no.nodeValue ?? no.textContent ?? '';
      RE_MD_LINK_ARQ.lastIndex = 0;
      const partes = [];
      let ultimo = 0;
      let m;
      while ((m = RE_MD_LINK_ARQ.exec(txtNo))) {
        const dest = m[3];
        if (!pareceDestinoArquivo(dest)) continue;
        const info = comNo(resolverCaminhoEmArea(dest, areasCtx, areaAtivaCtx, pastaCtx));
        if (!info) continue;
        const imagem = !!m[1] && info.dentro && RE_ARQ_IMAGEM.test(info.caminhoRel);
        const video = info.dentro && RE_ARQ_VIDEO.test(info.caminhoRel);
        // `!` de frase colado num link que não é imagem/vídeo continua no texto
        const antes = txtNo.slice(ultimo, m.index) + (m[1] && !imagem && !video ? '!' : '');
        if (antes) partes.push(document.createTextNode(antes));
        partes.push(
          imagem
            ? criarImagemArquivo(info, m[2])
            : video
              ? criarVideoArquivo(info, m[2] || info.nome)
              : criarChipArquivo(info, m[2] || info.nome),
        );
        ultimo = m.index + m[0].length;
        alterados++;
      }
      if (ultimo > 0) {
        if (ultimo < txtNo.length) partes.push(document.createTextNode(txtNo.slice(ultimo)));
        const pai = no.parentNode;
        if (typeof no.replaceWith === 'function') {
          no.replaceWith(...partes);
        } else if (pai && typeof pai.replaceChildren === 'function') {
          const novos = [];
          for (const f of [...pai.childNodes]) {
            if (f === no) novos.push(...partes);
            else novos.push(f);
          }
          pai.replaceChildren(...novos);
        }
      }
    }
  }
  return alterados;
}

/**
 * Pós-processa `<code>` dentro de `.prosa` em `raiz`, encurtando caminhos longos com desambiguação.
 * NUNCA altera elementos dentro de `.permissao`, `.bloco-fer`, `.trilha`, `.dif`, `.cru` ou `pre`.
 */
export function encurtarCaminhosNaProsa(raiz, ctx = {}) {
  if (!raiz || typeof raiz.querySelectorAll !== 'function') return 0;
  const elegiveis = [];
  const prosas = [...raiz.querySelectorAll('.prosa')];
  if (raiz.classList && raiz.classList.contains('prosa')) prosas.unshift(raiz);
  for (const prosa of prosas) {
    if (emAreaProibidaCaminho(prosa)) continue;
    for (const code of prosa.querySelectorAll('code')) {
      if (emAreaProibidaCaminho(code)) continue;
      const completo = code.getAttribute('data-caminho-completo') || code.textContent || '';
      if (!ehCaminhoLongo(completo)) continue;
      elegiveis.push({ code, completo });
    }
  }
  if (!elegiveis.length) return 0;
  const mapa = mapaRotulosCurtos(elegiveis.map((x) => x.completo));
  let alterados = 0;
  const areasCtx = ctx.areas ?? estado.areas;
  const areaAtivaCtx = ctx.areaAtiva ?? estado.areaAtiva;
  const pastaCtx = ctx.pastaConversa || '';
  const noCtx = typeof ctx.no === 'string' ? ctx.no.trim() : '';

  for (const { code, completo } of elegiveis) {
    const curto = mapa.get(completo);
    if (!curto || curto === completo) continue;
    const jaEncurtado = code.textContent === curto
      && code.classList.contains('n3a-cam-curto')
      && code.getAttribute('data-caminho-completo') === completo;

    if (!jaEncurtado) {
      if (code.textContent !== curto) code.textContent = curto;
      code.setAttribute('data-caminho-completo', completo);
      code.setAttribute('title', completo);
      if (!code.classList.contains('n3a-cam-curto')) code.classList.add('n3a-cam-curto');
      code.setAttribute('role', 'button');
      code.setAttribute('tabindex', '0');
      code.setAttribute('aria-label', `Copiar caminho completo: ${completo}`);
      alterados++;
    }

    // Se resolvível em uma área (ou explicitamente fora quando áreas têm caminho), adiciona ações inline compactas uma única vez
    const prox = code.nextElementSibling || (() => {
      const ch = code.parentNode && code.parentNode.children;
      if (!ch) return null;
      const idx = [...ch].indexOf(code);
      return idx >= 0 ? ch[idx + 1] || null : null;
    })();
    const jaTemAcoes = code.hasAttribute('data-arq-resolvido')
      || (prox && prox.classList && (prox.classList.contains('n3a-arq-acoes') || prox.classList.contains('n3a-arq-selo')));
    if (!jaTemAcoes) {
      const infoBase = resolverCaminhoEmArea(completo, areasCtx, areaAtivaCtx, pastaCtx);
      const info = infoBase && noCtx ? { ...infoBase, noId: noCtx } : infoBase;
      if (info && info.dentro) {
        garantirCssLeitorMd();
        code.setAttribute('data-arq-resolvido', '1');
        code.setAttribute('aria-label', `Abrir no leitor: ${completo}`);
        const btCopiarCode = h('button.n3a-arq-bt.n3a-arq-bt-copiar', {
          type: 'button',
          title: `Copiar caminho: ${completo}`,
          'aria-label': `Copiar caminho: ${completo}`,
          on: { click: () => copiarTextoComFeedback(btCopiarCode, completo, `Caminho copiado: ${curto}`) },
        }, icone('copiar'));
        const acoes = h('span.n3a-arq-acoes',
          h('button.n3a-arq-bt.n3a-arq-bt-baixar', {
            type: 'button',
            title: `Baixar ${info.nome}`,
            'aria-label': `Baixar ${info.nome}`,
            on: { click: () => comArquivoCitado(info, baixarArquivoCitado) },
          }, icone('baixar')),
          btCopiarCode,
        );
        if (typeof code.after === 'function') code.after(acoes);
        else if (code.parentNode) code.parentNode.append(acoes);
        alterados++;
      }
    }
  }
  return alterados;
}

function copiarCaminhoCompleto(code) {
  const full = code && code.getAttribute('data-caminho-completo');
  if (!full) return;
  const curto = code.textContent || full;
  copiarTextoComFeedback(code, full, `Caminho copiado: ${curto}`);
}

const SEL_CAMINHO_CURTO = '.n3a-cam-curto[data-caminho-completo], .n3a-arq-chip[data-caminho-completo]';

/**
 * Cópia de um trecho da conversa que tem caminho encurtado ou tabela (#105381): `{ texto, html }`
 * com o caminho inteiro, as quebras de linha dos blocos e as células separadas por tabulação
 * (antes o `textContent` grudava o trecho numa linha só e a tabela não colava). `null` deixa a
 * cópia nativa do navegador.
 */
export function copiaDaSelecao(raiz, sel) {
  if (!raiz || !sel || sel.isCollapsed || !sel.rangeCount) return null;
  const range = sel.getRangeAt(0);
  const comum = range.commonAncestorContainer;
  const elComum = comum && comum.nodeType === 1 ? comum : comum && comum.parentElement;
  if (!elComum || !raiz.contains(elComum)) return null;
  const unico = typeof elComum.closest === 'function' ? elComum.closest(SEL_CAMINHO_CURTO) : null;
  if (unico) return { texto: unico.getAttribute('data-caminho-completo'), html: null };
  const frag = range.cloneContents();
  if (!frag.querySelector || !frag.querySelector(`${SEL_CAMINHO_CURTO}, table, tr, td, th`)) return null;
  return copiaDoFragmento(frag);
}

/** Texto copiado com os caminhos encurtados por inteiro (só o text/plain de `copiaDaSelecao`). */
export function textoCopiadoComCaminhosCompletos(raiz, sel) {
  const copia = copiaDaSelecao(raiz, sel);
  return copia ? copia.texto : null;
}

function acionarCodeCaminho(code, pastaConversa, areaAtiva = estado.areaAtiva, noId = '') {
  if (!code) return;
  const full = code.getAttribute('data-caminho-completo');
  if (code.getAttribute('data-arq-resolvido') === '1' && full) {
    const infoBase = resolverCaminhoEmArea(full, estado.areas, areaAtiva, pastaConversa);
    const info = infoBase && noId ? { ...infoBase, noId } : infoBase;
    if (info && info.dentro) {
      comArquivoCitado(info, abrirArquivoCitado);
      return;
    }
  }
  copiarCaminhoCompleto(code);
}

function ligarCaminhosCurtos(c) {
  if (!c || !c.lt || c.n3aCamLigado) return;
  c.n3aCamLigado = true;
  let agendado = false;
  const pasta = () => (c.info && c.info.pasta) || '';
  const areaConv = () => (c.info && c.info.area) || estado.areaAtiva;
  const noConv = () => (c.info && typeof c.info.no === 'string' ? c.info.no.trim() : '');
  const rodar = () => {
    agendado = false;
    if (!c.destruida) {
      const ctx = { pastaConversa: pasta(), areaAtiva: areaConv(), no: noConv() };
      // antes dos outros: as células recebem os mesmos nós que eles encurtam e transformam
      tabelasNaProsa(c.lt);
      processarLinksArquivosNaProsa(c.lt, ctx);
      encurtarCaminhosNaProsa(c.lt, ctx);
      realcarBlocosNaConversa(c.lt);
      mascararSegredosNaConversa(c.lt);
      if (c.elFila) mascararSegredosNaFila(c.elFila);
      if (!temRaizDeArea(estado.areas) && c.lt.querySelector('.n3a-arq-chip.fora-area, .n3a-cam-curto:not([data-arq-resolvido])')) {
        garantirRaizesAreas();
      }
      // Defesa geral: descarta os registros que o próprio `rodar` gerou (nada mais roda no
      // meio), para que um passo não idempotente não realimente o observador.
      if (c.n3aCamObs) c.n3aCamObs.takeRecords();
      if (c.n3aFilaObs) c.n3aFilaObs.takeRecords();
    }
  };
  const agendar = () => {
    if (agendado || c.destruida) return;
    agendado = true;
    Promise.resolve().then(rodar);
  };
  c.lt.addEventListener('click', (e) => {
    const code = e.target && typeof e.target.closest === 'function' ? e.target.closest('.n3a-cam-curto[data-caminho-completo]') : null;
    if (!code) return;
    e.preventDefault();
    acionarCodeCaminho(code, pasta(), areaConv(), noConv());
  });
  c.lt.addEventListener('keydown', (e) => {
    if (e.key !== 'Enter' && e.key !== ' ') return;
    const code = e.target && typeof e.target.closest === 'function' ? e.target.closest('.n3a-cam-curto[data-caminho-completo]') : null;
    if (!code) return;
    e.preventDefault();
    acionarCodeCaminho(code, pasta(), areaConv(), noConv());
  });
  c.lt.addEventListener('copy', (e) => {
    if (!e.clipboardData || typeof window === 'undefined' || typeof window.getSelection !== 'function') return;
    const copia = copiaDaSelecao(c.lt, window.getSelection());
    if (copia) {
      e.clipboardData.setData('text/plain', copia.texto);
      if (copia.html) e.clipboardData.setData('text/html', copia.html);
      e.preventDefault();
    }
  });
  if (Array.isArray(c.desligar)) {
    c.desligar.push(ouvir('areas-lista', () => agendar()));
  }
  if (typeof MutationObserver === 'function') {
    c.n3aCamObs = new MutationObserver(agendar);
    c.n3aCamObs.observe(c.lt, { childList: true, subtree: true, attributes: true, attributeFilter: ['class'] });
    if (c.elFila) {
      c.n3aFilaObs = new MutationObserver(agendar);
      c.n3aFilaObs.observe(c.elFila, { childList: true, subtree: true });
    }
  }
  rodar();
}

// ---------------------------------------------------------------------------
// Sub-vistas da conversa (Mudanças, Pasta, Terminal), saídas de conversa.js
// ---------------------------------------------------------------------------
