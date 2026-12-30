// Ação reutilizável "Pedir pra IA" (Leo): leva o contexto de uma capacidade desligada,
// alerta M-73 ou erro de tela direto pro compositor da Caixa, sempre sanitizado (sem caracteres
// ocultos crus) e sem enviar sozinho — a pessoa revisa e clica em Enviar.
// Módulo lazy (0 bytes na Faixa 1, C-33). 100% CSP C-8 / Trusted Types.

import { botao } from '../dom.js';
import { areaAtual, emitir, logado, podeEscrever } from '../estado.js';
import { resolverIdSessao } from './sessao-id.js';
import { segmentar } from '../revelar.js';

const MAX_TRECHO = 240;

/**
 * Converte texto de origem externa/dinâmica em texto plano seguro para pré-preencher o compositor:
 * todo caractere oculto/bidi/controle M-73 vira marcador explícito `[U+XXXX]` (jamais vai cru).
 */
export function textoLimpoParaPedido(valor, maxLen = MAX_TRECHO) {
  if (valor === null || valor === undefined) return '';
  const { segs } = segmentar(String(valor));
  let out = '';
  for (const s of segs) {
    out += s.t !== undefined ? s.t : `[${s.u}]`;
  }
  const limpo = out.replace(/[ \t]+/g, ' ').replace(/\n{3,}/g, '\n\n').trim();
  if (!maxLen || limpo.length <= maxLen) return limpo;
  return `${limpo.slice(0, Math.max(1, maxLen - 1)).trimEnd()}…`;
}

/** Rótulo legível da área ativa para compor pedidos contextualizados. */
function contextoArea() {
  const a = areaAtual();
  if (!a || !a.id) return '';
  const nome = textoLimpoParaPedido(a.nome || a.id, 60);
  const id = textoLimpoParaPedido(a.id, 40);
  return nome && nome !== id ? `área ${nome} (${id})` : `área ${id}`;
}

/**
 * Abre a Caixa e pré-preenche o compositor com `texto` sanitizado.
 * Nada é enviado automaticamente: a pessoa revisa e envia quando quiser.
 */
export function pedirPraIa(texto, { maxLen = 2000 } = {}) {
  if (!logado() || !podeEscrever()) return false;
  const limpo = textoLimpoParaPedido(texto, maxLen);
  if (!limpo) return false;

  emitir('navegar', { vista: 'caixa', pedido: limpo });

  const aplicar = () => {
    if (typeof document === 'undefined') return false;
    const campo = document.querySelector('#vista-caixa textarea.compor-texto')
      || (typeof document.getElementById === 'function' ? document.getElementById('compor-texto') : null);
    if (!campo) return false;
    campo.value = limpo;
    if (typeof Event === 'function' && typeof campo.dispatchEvent === 'function') {
      campo.dispatchEvent(new Event('input', { bubbles: true }));
    } else if (typeof campo.dispatch === 'function') {
      campo.dispatch('input');
    }
    if (typeof campo.focus === 'function') campo.focus();
    if (typeof campo.setSelectionRange === 'function') {
      campo.setSelectionRange(limpo.length, limpo.length);
    }
    return true;
  };

  if (!aplicar() && typeof setTimeout === 'function') {
    setTimeout(aplicar, 60);
  }
  return true;
}

/**
 * Monta um botão padrão "Pedir pra IA". Retorna `null` para perfis somente leitura ou só-apps,
 * onde a Caixa não está disponível.
 */
export function botaoPedirIa(pedido, opcoes = {}) {
  if (!logado() || !podeEscrever()) return null;
  const {
    rotulo = 'Pedir pra IA',
    classe = 'pequeno',
    origem = '',
    rotuloAria,
    icone: ic = 'conversas',
  } = opcoes;
  return botao(
    rotulo,
    {
      classe,
      icone: ic,
      rotuloAria: rotuloAria || rotulo,
      'data-acao': 'pedir-ia',
      'data-pedir-ia': origem || undefined,
    },
    () => {
      const texto = typeof pedido === 'function' ? pedido() : pedido;
      pedirPraIa(texto);
    },
  );
}

/** Pedido pronto para ligar/configurar um recurso desligado neste servidor. */
export function pedidoLigarRecurso({ titulo, detalhe = '', secaoConfig = '' }) {
  const area = contextoArea();
  const rec = textoLimpoParaPedido(titulo, 80) || 'este recurso';
  const sec = textoLimpoParaPedido(secaoConfig, 100);
  const det = textoLimpoParaPedido(detalhe, 220);
  const onde = area ? `No CorpPane (${area})` : 'No CorpPane';
  const cfg = sec ? ` (${sec})` : '';
  const extra = det ? ` Aviso exibido: "${det}".` : '';
  return `${onde}, o recurso "${rec}" está desligado neste servidor${cfg}.${extra} Ligue e configure o que faltar (ou prepare a mudança necessária e suba sugestão para eu aprovar).`;
}

/** Pedido pronto para investigar e corrigir/tratar um Alerta M-73 (caracteres ocultos). */
export function pedidoInvestigarM73({ origem, quantidade = 0, detalhe = '' }) {
  const area = contextoArea();
  const loc = textoLimpoParaPedido(origem, 120) || 'na tela';
  const qtd = Number(quantidade) > 0 ? `${Number(quantidade)} caractere(s) oculto(s)` : 'caracteres ocultos';
  const det = textoLimpoParaPedido(detalhe, 180);
  const onde = area ? `No CorpPane (${area})` : 'No CorpPane';
  const extra = det ? ` Contexto sanitizado: ${det}.` : '';
  return `${onde}, apareceu Alerta M-73 (${qtd} ${loc}).${extra} Investigue se é falso positivo de renderização/controle ou conteúdo suspeito; se for algo a ajustar no CorpPane, corrija e suba sugestão para revisão.`;
}

/** Pedido pronto para investigar e corrigir um erro ou falha de carregamento/serviço. */
export function pedidoCorrigirErro({ onde = '', mensagem = '', codigo = '', status = 0 }) {
  const area = contextoArea();
  const loc = textoLimpoParaPedido(onde, 100);
  const msg = textoLimpoParaPedido(mensagem, 220);
  const cod = textoLimpoParaPedido(codigo, 80);
  const st = Number(status) > 0 ? Number(status) : 0;
  const meta = [cod ? `código ${cod}` : '', st ? `HTTP ${st}` : ''].filter(Boolean).join(', ');
  const pref = area ? `No CorpPane (${area})` : 'No CorpPane';
  const alvo = loc ? ` em ${loc}` : '';
  const det = msg ? `: "${msg}"` : '';
  const suf = meta ? ` (${meta})` : '';
  return `${pref}, ocorreu um erro${alvo}${det}${suf}. Investigue a causa, corrija o que for preciso e suba sugestão para revisão.`;
}

/** Pedido pronto para ação indisponível / fora de onda ou dependente de serviço desligado. */
export function pedidoRecursoIndisponivel({ acao = '', motivo = '' }) {
  const area = contextoArea();
  const nm = textoLimpoParaPedido(acao, 80) || 'esta ação';
  const mot = textoLimpoParaPedido(motivo, 180);
  const pref = area ? `No CorpPane (${area})` : 'No CorpPane';
  const porque = mot ? ` Motivo exibido: "${mot}".` : '';
  return `${pref}, a ação "${nm}" está indisponível neste servidor.${porque} Ligue o serviço/configuração necessária ou implemente o suporte e suba sugestão para eu aprovar.`;
}

/** Pedido contextualizado para auditar/fechar uma porta exposta em Rede › Exposição. */
export function pedidoFecharExposicao({ proto = '', endereco = '', porta = '', classificacao = '' } = {}) {
  const area = contextoArea();
  const pref = area ? `No CorpPane (${area})` : 'No CorpPane';
  const alvo = [textoLimpoParaPedido(proto, 16), `${textoLimpoParaPedido(endereco, 64)}:${textoLimpoParaPedido(porta, 12)}`].filter(Boolean).join(' ');
  const cls = textoLimpoParaPedido(classificacao, 40);
  return `${pref}, a auditoria de Exposição apontou ${alvo || 'uma porta exposta'}${cls ? ` (${cls})` : ''} escutando fora de 127.0.0.1. Identifique qual processo/serviço usa essa porta, confira se o firewall já bloqueia acesso externo e proponha fechar a exposição (binding local, firewall ou regra restrita) sem derrubar meu acesso de manutenção.`;
}

/** Pedido contextualizado para corrigir um item de diagnóstico/plano em Rede › Borda. */
export function pedidoCorrigirBorda({ codigo = '', texto = '', fazer = '', tipo = '', host = '' } = {}) {
  const area = contextoArea();
  const pref = area ? `No CorpPane (${area})` : 'No CorpPane';
  const tp = textoLimpoParaPedido(tipo, 40);
  const hs = textoLimpoParaPedido(host, 120);
  const cod = textoLimpoParaPedido(codigo, 60);
  const txtItem = textoLimpoParaPedido(texto, 220);
  const acao = textoLimpoParaPedido(fazer, 220);
  return `${pref}, em Rede › Borda (${tp || 'borda'}${hs ? ` · ${hs}` : ''}), o diagnóstico marcou${cod ? ` [${cod}]` : ''}: "${txtItem}".${acao ? ` Recomendação exibida: "${acao}".` : ''} Confira servico.toml, cloudflared/proxy e exposição real do servidor e prepare a correção segura para eu aprovar.`;
}

/**
 * Abre diretamente a conversa/sessão que fez a modificação e pré-preenche o compositor dela
 * (sem enviar sozinho — a pessoa revisa e clica em Enviar). Se a sessão estiver encerrada ou
 * em modo leitura, faz fallback automático para a Caixa com o mesmo contexto.
 */
export function pedirNaSessao(sessaoId, texto, { origem = null, fallbackCaixa = true } = {}) {
  if (!logado() || !podeEscrever()) return false;
  const limpo = textoLimpoParaPedido(texto, 2400);
  if (!limpo) return false;
  const sid = resolverIdSessao(String(sessaoId ?? '').trim());
  if (!sid) return fallbackCaixa ? pedirPraIa(limpo) : false;

  emitir('abrir-sessao', { sessao: sid, origem });

  const aplicar = () => {
    if (typeof document === 'undefined') return 'pendente';
    const raiz = (typeof document.getElementById === 'function' ? document.getElementById('conversa') : null)
      || document.querySelector('#conversa');
    if (!raiz || raiz.hidden) return 'pendente';
    const leitura = raiz.querySelector('.leitura');
    if (leitura && !leitura.hidden) return 'leitura';
    const campo = raiz.querySelector('.comp-texto');
    if (!campo || campo.disabled) return 'pendente';
    const atual = String(campo.value || '');
    campo.value = atual.trim() && !atual.includes(limpo) ? `${atual.trimEnd()}\n\n${limpo}` : limpo;
    if (typeof Event === 'function' && typeof campo.dispatchEvent === 'function') {
      campo.dispatchEvent(new Event('input', { bubbles: true }));
    } else if (typeof campo.dispatch === 'function') {
      campo.dispatch('input');
    }
    if (typeof campo.focus === 'function') campo.focus();
    if (typeof campo.setSelectionRange === 'function') {
      campo.setSelectionRange(campo.value.length, campo.value.length);
    }
    return 'ok';
  };

  const res = aplicar();
  if (res === 'ok') return true;
  if (res === 'leitura') return fallbackCaixa ? pedirPraIa(limpo) : false;
  if (typeof setTimeout === 'function') {
    setTimeout(() => {
      const r2 = aplicar();
      if (r2 !== 'ok' && fallbackCaixa) pedirPraIa(limpo);
    }, 80);
  }
  return true;
}

/**
 * Monta um pedido sanitizado (M-73) para mandar a IA (no chat original ou na Caixa) corrigir
 * uma modificação específica de um commit em Arquivos da VPS.
 */
export function pedidoCorrigirCommit({
  caminho = '',
  sha = '',
  shaCurto = '',
  mensagem = '',
  autor = '',
  proveniencia = null,
  diff = '',
} = {}) {
  const cam = textoLimpoParaPedido(caminho, 200);
  const curto = textoLimpoParaPedido(shaCurto || String(sha || '').slice(0, 7), 16);
  const msg = textoLimpoParaPedido(mensagem, 160);
  const aut = textoLimpoParaPedido(autor, 80);
  const p = proveniencia && typeof proveniencia === 'object' ? proveniencia : {};
  const ia = [
    textoLimpoParaPedido(p.agente, 40),
    textoLimpoParaPedido(p.modelo, 60),
  ].filter(Boolean).join(' / ');
  const func = textoLimpoParaPedido(p.funcionario, 40).replace(/^@/, '');
  const convId = textoLimpoParaPedido(p.conversa_id || p.sessao_id, 64);
  const convTit = textoLimpoParaPedido(p.conversa_titulo, 100);
  const ctx = textoLimpoParaPedido(p.contexto || p.resumo, 260);
  const entrega = p.entrega_id ? `#${textoLimpoParaPedido(p.entrega_id, 20)}` : '';
  const trechoDiff = textoLimpoParaPedido(
    String(diff || '').replace(/\r\n?/g, '\n').split('\n').filter((l) => !/^(diff --git |index [0-9a-f])/.test(l)).slice(0, 18).join('\n'),
    520,
  );

  const partes = [];
  partes.push(`Sobre ${cam ? `@${cam}` : 'este arquivo'}${curto ? ` (commit ${curto})` : ''}${msg ? ` — "${msg}"` : ''}.`);
  const autoria = [
    func ? `@${func}` : '',
    ia ? `IA: ${ia}` : '',
    convId ? `chat ${/^\d+$/.test(convId) ? `#${convId}` : convId}${convTit ? ` (${convTit})` : ''}` : '',
    entrega ? `entrega ${entrega}` : '',
    !func && !ia && aut ? `autor: ${aut}` : '',
  ].filter(Boolean).join(' · ');
  if (autoria) partes.push(`Origem: ${autoria}.`);
  if (ctx) partes.push(`Contexto anterior: ${ctx}`);
  if (trechoDiff) partes.push(`Trecho alterado:\n${trechoDiff}`);
  partes.push('Revise essa modificação e corrija o seguinte ponto: ');
  return partes.join('\n');
}

/** Monta um pedido sanitizado (M-73) para mandar a IA corrigir uma versão de arquivo no Drive. */
export function pedidoCorrigirVersaoDrive({
  nome = '',
  caminho = '',
  versao = '',
  autor = '',
  funcionario = '',
  conversaId = '',
  nota = '',
  agente = '',
  modelo = '',
} = {}) {
  const arq = textoLimpoParaPedido(caminho || nome, 180) || 'arquivo do Drive';
  const ver = textoLimpoParaPedido(versao, 16);
  const func = textoLimpoParaPedido(funcionario, 40).replace(/^@/, '');
  const ia = [textoLimpoParaPedido(agente, 40), textoLimpoParaPedido(modelo, 60)].filter(Boolean).join(' / ');
  const conv = textoLimpoParaPedido(conversaId, 48);
  const nt = textoLimpoParaPedido(nota, 200);
  const aut = textoLimpoParaPedido(autor, 80);

  const partes = [`Sobre o arquivo do Drive "${arq}"${ver ? ` (v${ver})` : ''}.`];
  const orig = [
    func ? `@${func}` : '',
    ia ? `IA: ${ia}` : '',
    conv ? `conversa #${conv}` : '',
    !func && !ia && aut ? `autor: ${aut}` : '',
  ].filter(Boolean).join(' · ');
  if (orig) partes.push(`Origem: ${orig}.`);
  if (nt) partes.push(`Nota da versão: ${nt}`);
  partes.push('Revise essa versão e corrija o seguinte ponto: ');
  return partes.join('\n');
}
