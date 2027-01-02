// Métodos HTTP sob demanda do cliente `api` (usados exclusivamente por módulos lazy, C-33 / PS-C4).
// Carregado de forma transparente pelo Proxy em ../api.js no primeiro acesso a qualquer método abaixo.

import { chamar, enc, novaChave, qs, arqUrl } from '../api.js';

export const apiLazy = {
  entrar: (pessoa, senha) => chamar('/api/v1/sessao-web/entrar', { metodo: 'POST', corpo: { pessoa, senha } }),
  criarArea: (corpo) => chamar('/api/v1/areas', { metodo: 'POST', corpo, chave: novaChave() }),
  atualizarArea: (id, corpo) => chamar(`/api/v1/areas/${enc(id)}`, { metodo: 'PATCH', corpo, chave: novaChave() }),
  arquivarArea: (id) => chamar(`/api/v1/areas/${enc(id)}/arquivar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  desarquivarArea: (id) => chamar(`/api/v1/areas/${enc(id)}/desarquivar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),

  sondar: (no, agente, forcar) => chamar(`/api/v1/nos/${enc(no)}/sondar${forcar ? '?forcar=1' : ''}`, { metodo: 'POST', corpo: { agente }, chave: novaChave() }),
  autorizados: (no, autorizados) => chamar(`/api/v1/nos/${enc(no)}/autorizados`, { metodo: 'PUT', corpo: { autorizados }, chave: novaChave() }),
  revogar: (no) => chamar(`/api/v1/nos/${enc(no)}/revogar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  gerarPareamento: (sinal) => chamar('/api/v1/nos/pareamento', { metodo: 'POST', corpo: {}, chave: novaChave(), sinal }),
  confirmarPareamento: (id, impressao_digital) => chamar(`/api/v1/nos/pareamentos/${enc(id)}/confirmar`, { metodo: 'POST', corpo: { impressao_digital }, chave: novaChave() }),
  recusarPareamento: (id) => chamar(`/api/v1/nos/pareamentos/${enc(id)}/recusar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),

  saidaDe: (s, chamada, sinal) => chamar(`/api/v1/sessoes/${enc(s)}/eventos?desde_evento=0&limite=1&saida_de=${enc(chamada)}`, { sinal }),
  soltarFila: (s) => chamar(`/api/v1/sessoes/${enc(s)}/fila/soltar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),

  arquivosArvore: (a, caminho = '', o = {}, s) => {
    const ehOpc = o && typeof o === 'object' && !('aborted' in o);
    const q = { caminho, profundidade: (ehOpc && o.profundidade) || 1 };
    if (ehOpc && o.ocultos !== undefined) q.ocultos = o.ocultos ? 1 : 0;
    if (ehOpc && o.cursor) q.cursor = o.cursor;
    if (ehOpc && o.limite) q.limite = o.limite;
    return chamar(arqUrl(a, 'arvore', q), { sinal: ehOpc ? s : o });
  },
  arquivosBuscar: (a, q, limite = 50, sinal) => chamar(arqUrl(a, 'buscar', { q, limite }), { sinal }),
  arquivosTexto: (a, caminho, sinal, no) => chamar(arqUrl(a, 'texto', no ? { caminho, no } : { caminho }), { sinal }),
  arquivosPdfMeta: (a, caminho, sinal) => chamar(arqUrl(a, 'pdf/meta', { caminho }), { sinal }),
  arquivosSalvar: (a, corpo, sinal) => chamar(arqUrl(a, 'conteudo'), { metodo: 'PUT', corpo, chave: novaChave(), sinal }),
  arquivosCriar: (a, corpo, sinal) => chamar(arqUrl(a, 'criar'), { metodo: 'POST', corpo, chave: novaChave(), sinal }),
  arquivosRenomear: (a, corpo, sinal) => chamar(arqUrl(a, 'renomear'), { metodo: 'POST', corpo, chave: novaChave(), sinal }),
  arquivosApagar: (a, caminho, o = {}, sinal) => chamar(arqUrl(a, 'item', { caminho, recursivo: o && o.recursivo ? 1 : 0 }), {
    metodo: 'DELETE',
    corpo: o && (o.recursivo || o.confirmacao || o.confirmacao_execucao)
      ? { caminho, recursivo: !!o.recursivo, confirmacao: o.confirmacao !== false, ...(o.confirmacao_execucao ? { confirmacao_execucao: true } : {}) }
      : undefined,
    chave: novaChave(),
    sinal,
  }),
  arquivosVersoes: (a, caminho, { limite = 20, sha = '' } = {}, sinal) => chamar(arqUrl(a, 'versoes', { caminho, limite, sha }), { sinal }),

  orqCriarItem: (corpo) => chamar('/api/orq/itens', { metodo: 'POST', corpo, chave: novaChave() }),
  orqResponderDuvida: (id, corpo) => chamar(`/api/orq/duvidas/${enc(id)}/responder`, { metodo: 'POST', corpo, chave: novaChave() }),
  orqDescartarDuvida: (id) => chamar(`/api/orq/duvidas/${enc(id)}/descartar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  orqAprovarEntrega: (id, corpo = {}) => chamar(`/api/orq/subidas/entregas/${enc(id)}/aprovar`, { metodo: 'POST', corpo, chave: novaChave() }),
  orqAprovarLote: (corpo) => chamar('/api/orq/subidas/lotes/aprovar', { metodo: 'POST', corpo, chave: novaChave() }),
  orqMandarLote: (id) => chamar(`/api/orq/subidas/lotes/${enc(id)}/mandar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  orqVoltarLote: (id) => chamar(`/api/orq/subidas/lotes/${enc(id)}/voltar`, { metodo: 'POST', corpo: {}, chave: novaChave() }),
  orqFiscal: (sinal) => chamar('/api/orq/subidas/fiscal', { sinal }),
  orqEquipe: (sinal) => chamar('/api/orq/equipe', { sinal }),
  orqMemorias: (consulta = '', sinal) => chamar(`/api/orq/memorias${qs({ consulta })}`, { sinal }),
  orqSalvarMemoria: (corpo) => chamar('/api/orq/memorias', { metodo: 'POST', corpo, chave: novaChave() }),
  orqTarefas: (area, sinal) => chamar(`/api/orq/tarefas${qs({ area })}`, { sinal }),
  orqTarefaGasto: (id, area, sinal) => chamar(`/api/orq/tarefas/${enc(id)}/gasto${qs({ area })}`, { sinal }),
  orqCriarTarefa: (corpo) => chamar('/api/orq/tarefas', { metodo: 'POST', corpo, chave: novaChave() }),
  orqAgendados: (area, sinal) => chamar(`/api/orq/agendados${qs({ area })}`, { sinal }),
  orqCriarAgendado: (corpo) => chamar('/api/orq/agendados', { metodo: 'POST', corpo, chave: novaChave() }),
  orqApagarAgendado: (id) => chamar(`/api/orq/agendados/${enc(id)}`, { metodo: 'DELETE', chave: novaChave() }),
  orqRotinasSo: (area, sinal) => chamar(`/api/orq/rotinas-so${qs({ area })}`, { sinal }),
  orqAprovarRotinaSo: (id, corpo = {}) => chamar(`/api/orq/rotinas-so/${enc(id)}/aprovar`, { metodo: 'POST', corpo, chave: novaChave() }),
  orqRecusarRotinaSo: (id, corpo = {}) => chamar(`/api/orq/rotinas-so/${enc(id)}/recusar`, { metodo: 'POST', corpo, chave: novaChave() }),
  orqWebhookFontes: (sinal) => chamar('/api/orq/webhooks/fontes', { sinal }),
  orqGatilhoRegras: (sinal) => chamar('/api/orq/gatilhos/regras', { sinal }),
  orqDrive: (pasta = '', sinal) => chamar(`/api/orq/drive${qs({ pasta })}`, { sinal }),
  orqDrivePasta: (corpo) => chamar('/api/orq/drive/pasta', { metodo: 'POST', corpo, chave: novaChave() }),
  orqWikiProjetos: (sinal) => chamar('/api/orq/wiki/projetos', { sinal }),
  orqWikiPaginas: (projeto = '', q = '', sinal) => chamar(`/api/orq/wiki/paginas${qs({ projeto, q })}`, { sinal }),
};
