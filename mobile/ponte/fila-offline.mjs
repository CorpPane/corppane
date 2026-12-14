// Fila offline restrita e determinística por conversa (CM-31 / F-1..F-8 / W-135).
//
// Invariantes obrigatórias:
// - F-1: somente `mensagem` e `rascunho` entram na fila (nunca Nível 3, nunca `permitir`, nunca envio externo).
// - F-2: `Idempotency-Key` UUID v4 gerado na composição e preservado entre retentativas.
// - F-3 / F-8: validade máxima de 24 h julgada exclusivamente pelo servidor (`409 fila.vencida`);
//   `criado_no_cliente` serve apenas para exibição; `reenviarComNovoToque` exige ação humana e gera nova chave.
// - F-4: `409 contrato.conflito_idempotencia` trava a conversa até ação humana explícita.
// - F-6: ordenação FIFO estrita por `conversa_id` — falha definitiva ou esgotamento de tentativas no item N
//   trava o item N+1 da mesma conversa sem bloquear outras conversas independentes.
// - F-7: todo item drenado envia `visto_ate_evento_id` (`g1:<n>` do renderizador) e `origem_entrada: "fila_offline"`.

import { validarRotaNativa } from './url-guarda.mjs';

const TIPOS_PERMITIDOS = Object.freeze(new Set(['mensagem', 'rascunho']));
const RE_CURSOR_G1 = /^g1:\d+$/;
const MAX_TENTATIVAS_PADRAO = 3;

function criarErro(codigo, mensagem) {
  return Object.assign(new Error(mensagem || codigo), { codigo });
}

function extrairCodigoErroResposta(res) {
  return res?.erro || res?.dados?.codigo || res?.dados?.erro || '';
}

export function criarFilaOffline({
  enviarItem,
  gerarIdempotencyKey = () => globalThis.crypto.randomUUID(),
  agoraMs = () => Date.now(),
  maxTentativas = MAX_TENTATIVAS_PADRAO,
} = {}) {
  if (typeof enviarItem !== 'function') {
    throw criarErro('entrada_invalida', 'enviarItem deve ser função.');
  }

  /** @type {Array<object>} */
  const itens = [];
  /** @type {Map<string, { item_id: string, motivo: string }>} */
  const travasConversa = new Map();

  function validarEntradaItem(entrada) {
    if (!entrada || typeof entrada !== 'object') {
      throw criarErro('entrada_invalida', 'Item inválido.');
    }
    // F-1: nunca enfileira Nível 3, aprovação de permissão ou dúvida com envio externo
    if (
      !TIPOS_PERMITIDOS.has(entrada.tipo) ||
      Number(entrada.nivel) >= 3 ||
      entrada.dispara_envio_externo === true ||
      entrada.acao_permissao === 'permitir'
    ) {
      throw criarErro('fila_escopo_proibido', 'F-1: somente mensagens e rascunhos comuns entram na fila offline.');
    }
    if (typeof entrada.conversa_id !== 'string' || !entrada.conversa_id.trim()) {
      throw criarErro('entrada_invalida', 'conversa_id obrigatório.');
    }
    const rotaCheck = validarRotaNativa(entrada.rota);
    if (!rotaCheck.valida) {
      throw criarErro('rota_proibida', `Rota proibida na fila offline: ${rotaCheck.motivo}`);
    }
    if (typeof entrada.visto_ate_evento_id !== 'string' || !RE_CURSOR_G1.test(entrada.visto_ate_evento_id)) {
      throw criarErro('cursor_invalido', 'F-7: visto_ate_evento_id deve usar cursor versionado g1:<n>.');
    }
    return rotaCheck.rota;
  }

  /** Enfileira item permitido gerando Idempotency-Key uma única vez na composição (F-1, F-2, F-7). */
  function enfileirar(entrada) {
    const rota = validarEntradaItem(entrada);
    const idempotencyKey = gerarIdempotencyKey();
    const item = {
      id: `item_${itens.length + 1}_${idempotencyKey.slice(0, 8)}`,
      tipo: entrada.tipo,
      conversa_id: entrada.conversa_id.trim(),
      metodo: (entrada.metodo || 'POST').toUpperCase(),
      rota,
      corpo: structuredClone(entrada.corpo ?? {}),
      visto_ate_evento_id: entrada.visto_ate_evento_id,
      origem_entrada: 'fila_offline',
      idempotency_key: idempotencyKey,
      criado_no_cliente: agoraMs(),
      tentativas: 0,
      estado: 'pendente',
      ultimo_erro: null,
    };
    itens.push(item);
    return structuredClone(item);
  }

  /**
   * Drena itens pendentes em ordem FIFO estrita por conversa (F-6).
   * Falha definitiva ou esgotamento de tentativas no item N trava a conversa N (bloqueando N+1),
   * sem impedir a drenagem de conversas independentes.
   */
  async function drenar() {
    const relatorio = { entregues: [], travados: [], pendentes: [] };
    const conversasParadasNestaRodada = new Set();

    for (const item of itens) {
      if (item.estado === 'entregue' || item.estado === 'descartado') continue;
      const cid = item.conversa_id;
      if (travasConversa.has(cid) || conversasParadasNestaRodada.has(cid)) {
        relatorio.pendentes.push(item.id);
        continue;
      }

      item.tentativas += 1;
      let res;
      try {
        // F-2 / F-7: preserva mesma Idempotency-Key, impõe origem_entrada = "fila_offline"
        res = await enviarItem({
          id: item.id,
          conversa_id: cid,
          metodo: item.metodo,
          rota: item.rota,
          corpo: structuredClone(item.corpo),
          idempotency_key: item.idempotency_key,
          visto_ate_evento_id: item.visto_ate_evento_id,
          origem_entrada: 'fila_offline',
          criado_no_cliente: item.criado_no_cliente,
        });
      } catch (err) {
        res = { ok: false, status: 0, erro: err instanceof Error ? err.message : 'erro_rede' };
      }

      if (res && res.ok) {
        item.estado = 'entregue';
        item.ultimo_erro = null;
        relatorio.entregues.push(item.id);
        continue;
      }

      const status = Number(res?.status || 0);
      const codErro = extrairCodigoErroResposta(res);

      // F-3: 409 fila.vencida (julgado exclusivamente pelo relógio do servidor)
      if (status === 409 && codErro === 'fila.vencida') {
        item.estado = 'vencido';
        item.ultimo_erro = 'fila.vencida';
        travasConversa.set(cid, { item_id: item.id, motivo: 'fila.vencida' });
        relatorio.travados.push({ item_id: item.id, conversa_id: cid, motivo: 'fila.vencida' });
        continue;
      }

      // F-4: 409 conflito de idempotência ou erro cliente definitivo (4xx fora 408/429)
      const falhaDefinitiva =
        (status === 409 && codErro === 'contrato.conflito_idempotencia') ||
        (status >= 400 && status < 500 && status !== 408 && status !== 429);

      if (falhaDefinitiva || item.tentativas >= maxTentativas) {
        const motivo = codErro || `http_${status || 'rede_esgotada'}`;
        item.estado = 'falha_definitiva';
        item.ultimo_erro = motivo;
        travasConversa.set(cid, { item_id: item.id, motivo });
        relatorio.travados.push({ item_id: item.id, conversa_id: cid, motivo });
      } else {
        // Falha transitória (5xx/rede): mantém ordem FIFO na mesma conversa nesta rodada sem travar outras conversas
        item.ultimo_erro = codErro || `http_${status || 'rede'}`;
        conversasParadasNestaRodada.add(cid);
        relatorio.pendentes.push(item.id);
      }
    }

    return relatorio;
  }

  /** Ação humana explícita "Reenviar" (F-3 / F-6): gera nova Idempotency-Key e destrava a conversa. */
  function reenviarComNovoToque(itemId, { novoVistoAteEventoId } = {}) {
    const item = itens.find((x) => x.id === itemId);
    if (!item || item.estado === 'entregue' || item.estado === 'descartado') {
      throw criarErro('item_inexistente', 'Item não encontrado para reenvio.');
    }
    if (novoVistoAteEventoId != null) {
      if (typeof novoVistoAteEventoId !== 'string' || !RE_CURSOR_G1.test(novoVistoAteEventoId)) {
        throw criarErro('cursor_invalido', 'Cursor inválido no reenvio.');
      }
      item.visto_ate_evento_id = novoVistoAteEventoId;
    }
    item.idempotency_key = gerarIdempotencyKey();
    item.tentativas = 0;
    item.estado = 'pendente';
    item.ultimo_erro = null;
    if (travasConversa.get(item.conversa_id)?.item_id === item.id) {
      travasConversa.delete(item.conversa_id);
    }
    return structuredClone(item);
  }

  /** Ação humana explícita "Descartar" (F-6): descarta o item bloqueador e libera os seguintes da conversa. */
  function descartar(itemId) {
    const item = itens.find((x) => x.id === itemId);
    if (!item) throw criarErro('item_inexistente', 'Item não encontrado para descarte.');
    item.estado = 'descartado';
    if (travasConversa.get(item.conversa_id)?.item_id === item.id) {
      travasConversa.delete(item.conversa_id);
    }
    return true;
  }

  /** Limpa toda a fila (ex.: sair() ou 401 aparelho_revogado, W-134 / W-135). */
  function limparTudo() {
    itens.length = 0;
    travasConversa.clear();
  }

  function estadoConversa(conversaId) {
    return {
      travada: travasConversa.has(conversaId),
      trava: travasConversa.get(conversaId) || null,
      itens: itens.filter((x) => x.conversa_id === conversaId).map((x) => structuredClone(x)),
    };
  }

  return Object.freeze({
    enfileirar,
    drenar,
    reenviarComNovoToque,
    descartar,
    limparTudo,
    estadoConversa,
    listarTodos: () => itens.map((x) => structuredClone(x)),
  });
}
