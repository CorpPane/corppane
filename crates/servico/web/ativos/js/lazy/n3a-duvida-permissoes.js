// Aprovação inline de permissões S-24 (Servidores SSH sp24_*, Admin ac_*, Conectores e ACP)
// diretamente no cartão da Dúvida (Por ti e dentro da conversa) e nos cartões de Envios.
// Preserva 100% das travas S-24 (só pessoa, conteudo_cru visível, resumo exato, origem_entrada=app,
// visto_ate_evento_id e desafio Nível 3 quando nivel_acao >= 3). 0 B na Faixa 1.
// CSP C-8 / Trusted Types: só h(), textContent e revelarEm; zero HTML cru ou estilo inline.

import { h, botao, limpar } from '../dom.js';
import { api, chamar, novaChave, ErroApi, mensagemAmigavel, enc } from '../api.js';
import { avisar } from '../dialogos.js';
import { revelarEm } from '../revelar.js';
import { estado, emitir, ouvir, pendente, podeEscrever } from '../estado.js';
import { rascunhosDuvida } from '../vistas.js';
import { txt, tempoRelativo } from '../util.js';

const estadoLocalPerm = new Map();
const nivelLocalPerm = new Map();
let escutasLigadas = false;

function garantirEscutas() {
  if (escutasLigadas) return;
  escutasLigadas = true;
  ouvir('estado-limpo', () => {
    estadoLocalPerm.clear();
    nivelLocalPerm.clear();
  });
  ouvir('area-trocada', () => {
    estadoLocalPerm.clear();
    nivelLocalPerm.clear();
  });
}

const souPessoa = () => !estado.eu || !estado.eu.tipo_ator || estado.eu.tipo_ator === 'pessoa';

function chavePerm(p) {
  return `${txt(p && p.tipo)}:${txt(p && p.id)}`;
}

function idCurto(id) {
  const s = txt(id).trim();
  if (s.length <= 18) return s;
  return `${s.slice(0, 11)}…${s.slice(-4)}`;
}

function horaIsoSeg(v) {
  const n = Number(v);
  if (!Number.isFinite(n) || n <= 0) return '';
  return new Date(n < 1e11 ? n * 1000 : n).toISOString();
}

function formatarResumoResultado(res) {
  if (!res) return '';
  if (typeof res === 'string') return res;
  if (typeof res === 'object') {
    if (typeof res.saida_cercada === 'string' && res.saida_cercada) {
      const rc = Number.isFinite(Number(res.codigo_saida)) ? `(código ${res.codigo_saida})\n` : '';
      return `${rc}${res.saida_cercada}`;
    }
    if (typeof res.mensagem === 'string' && res.mensagem) {
      return res.codigo ? `${res.codigo}: ${res.mensagem}` : res.mensagem;
    }
    try {
      return JSON.stringify(res, null, 2);
    } catch {
      return '';
    }
  }
  return String(res);
}

/** Garante um cursor global `g1:<n>` válido para a prova humana S-24 (`visto_ate_evento_id`). */
export async function garantirCursorGlobal(chamarImpl = chamar, { atualizar = false } = {}) {
  const atual = txt(estado.cursorGlobal).trim();
  const fallback = /^g1:\d+$/.test(atual)
    ? atual
    : (Number(estado.maiorEventoGlobal) > 0 ? `g1:${Number(estado.maiorEventoGlobal)}` : '');
  if (!atualizar && fallback) return fallback;
  try {
    const { dados } = await chamarImpl('/api/v1/sessao-web/atual');
    if (dados && typeof dados.seq_atual === 'string' && /^g1:\d+$/.test(dados.seq_atual)) {
      estado.cursorGlobal = dados.seq_atual;
      return dados.seq_atual;
    }
  } catch { /* fallback para cursor já conhecido */ }
  return fallback;
}

async function obterDesafioS24Padrao(pedidoId) {
  const { criarApiServidores } = await import('./servidores-api.js');
  const srvApi = criarApiServidores();
  return srvApi.obterDesafioNivel3('servidor.s24_aprovar', {
    alvo: pedidoId,
    operacao: 'servidor.s24_aprovar',
  });
}

/**
 * Envia decisão S-24 para `POST /api/v1/permissoes/{id}/responder` (`sp24_*`).
 * Executa a cerimônia Nível 3 quando `nivel_acao >= 3` (ou quando o servidor exigir).
 */
export async function decidirPedidoS24(p, {
  aprovar = true,
  reemitirSeExpirado = false,
  duvidaId = null,
  responderDuvida = false,
  textoDuvida = '',
  chamarImpl = chamar,
  obterDesafioN3 = obterDesafioS24Padrao,
} = {}) {
  const pedidoId = txt(p && p.id).trim();
  if (!pedidoId) throw new Error('Pedido S-24 sem identificador.');
  const precisaN3 = aprovar && Number(p && p.nivel_acao) >= 3;
  const cursor = aprovar ? await garantirCursorGlobal(chamarImpl, { atualizar: true }) : '';
  const montarCorpo = (desafioId) => {
    const corpo = {
      opcao: aprovar ? 'permitir' : 'negar',
      resumo: txt(p && p.resumo),
    };
    if (aprovar) {
      corpo.origem_entrada = 'app';
      if (cursor) corpo.visto_ate_evento_id = cursor;
    }
    if (desafioId) corpo.desafio_nivel3_id = desafioId;
    if (reemitirSeExpirado) corpo.reemitir_se_expirado = true;
    if (duvidaId !== null && duvidaId !== undefined && Number(duvidaId) > 0) {
      corpo.duvida_id = Number(duvidaId);
    }
    if (responderDuvida) corpo.responder_duvida = true;
    const obs = txt(textoDuvida).trim();
    if (obs) corpo.texto_duvida = obs;
    return corpo;
  };

  let desafioId = precisaN3 ? await obterDesafioN3(pedidoId) : '';
  const enviar = (dId) => chamarImpl(`/api/v1/permissoes/${enc(pedidoId)}/responder`, {
    metodo: 'POST',
    corpo: montarCorpo(dId),
    chave: novaChave(),
  });
  try {
    return await enviar(desafioId);
  } catch (e) {
    const cod = e && e.codigo;
    if (aprovar && (cod === 'auth.desafio_expirado' || (cod === 'auth.nivel3_obrigatorio' && !desafioId))) {
      desafioId = await obterDesafioN3(pedidoId);
      return enviar(desafioId);
    }
    throw e;
  }
}

async function responderDuvidaAposEnvio(d, texto, { preferirV1 = false, chamarImpl = chamar } = {}) {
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

/** True se a permissão vinculada ainda espera decisão ou reautorização humana. */
export function permissaoPendente(p) {
  if (!p || typeof p !== 'object') return false;
  const st = txt(p.estado);
  if (st === 'executado' || st === 'negado' || st === 'erro' || st === 'aprovado') return false;
  if (st === 'expirado') return Boolean(p.pode_reexecutar_expirado);
  return st === 'pendente' || Boolean(p.pode_aprovar);
}

/**
 * Reúne permissões vinculadas à dúvida `d`:
 * 1) `d.permissoes_vinculadas` (servidor: `servidor_s24`, `admin_chat`, `conector`),
 * 2) envios pendentes da mesma conversa (fallback imediato em memória),
 * 3) permissões ACP pendentes da sessão da dúvida (`estado.permissoes`).
 */
export function coletarPermissoesDaDuvida(d, {
  sessaoId = '',
  enviosPendentes = [],
  permissoesAcp = [...estado.permissoes.values()],
} = {}) {
  garantirEscutas();
  if (!d || typeof d !== 'object') return [];
  const cid = Number(d.conversa_id ?? d.conversaId ?? 0) || 0;
  const vistos = new Set();
  const out = [];

  const adicionar = (item) => {
    if (!item || !item.id || !item.tipo) return;
    const k = chavePerm(item);
    if (vistos.has(k)) return;
    vistos.add(k);
    const local = estadoLocalPerm.get(k);
    if (local) {
      out.push({
        ...item,
        estado: local.estado,
        expirado: false,
        pode_aprovar: false,
        pode_reexecutar_expirado: false,
        reemitido_para: local.pedido_executado && local.pedido_executado !== item.id
          ? local.pedido_executado
          : item.reemitido_para,
        resultado_resumo: local.resultado_resumo || item.resultado_resumo || null,
        _abrirResultado: Boolean(local.abrirResultado),
      });
    } else {
      out.push(item);
    }
  };

  if (Array.isArray(d.permissoes_vinculadas)) {
    for (const p of d.permissoes_vinculadas) adicionar(p);
  }

  if (cid > 0 && Array.isArray(enviosPendentes)) {
    for (const ev of enviosPendentes) {
      if (!ev || (ev.situacao && ev.situacao !== 'pendente')) continue;
      if (Number(ev.conversa_id || 0) !== cid) continue;
      const tipo = ev.canal === 'servidor_ssh'
        ? 'servidor_s24'
        : ev.canal === 'admin_chat'
          ? 'admin_chat'
          : 'conector';
      adicionar({
        tipo,
        id: String(ev.id),
        titulo: txt(ev.titulo, 'Envio pendente'),
        destino: txt(ev.destino || ev.servidor_slug || ev.servidor_nome),
        servidor_slug: txt(ev.servidor_slug),
        servidor_nome: txt(ev.servidor_nome),
        operacao: txt(ev.operacao || ev.acao),
        conteudo_cru: txt(ev.conteudo_cru || ev.previa || ev.conteudo),
        nivel_acao: Number(ev.nivel_acao) || 2,
        estado: 'pendente',
        expirado: false,
        criado_em: ev.criado_em || 0,
        vence_em: ev.vence_em || 0,
        resumo: txt(ev.resumo),
        pode_aprovar: ev.pode_responder !== false,
        pode_reexecutar_expirado: false,
      });
    }
  }

  const sid = txt(sessaoId).trim();
  if (sid && Array.isArray(permissoesAcp)) {
    for (const r of permissoesAcp) {
      if (!r || !r.p || !pendente(r)) continue;
      if (txt(r.p.sessao).trim() !== sid) continue;
      adicionar({
        tipo: 'acp',
        id: txt(r.p.pedido),
        titulo: txt(r.p.titulo || r.p.ferramenta, 'Permissão de ferramenta'),
        destino: txt(r.p.ferramenta),
        conteudo_cru: txt(r.p.detalhe || r.p.resumo_acao || r.p.titulo),
        nivel_acao: 2,
        estado: 'pendente',
        expirado: false,
        resumo: txt(r.p.resumo),
        opcoes: Array.isArray(r.p.opcoes) ? r.p.opcoes : [],
        pode_aprovar: podeEscrever(),
        pode_reexecutar_expirado: false,
      });
    }
  }

  return out;
}

const NIVEIS_SSH = Object.freeze([
  ['somente_leitura', 'Somente leitura (somente_leitura)'],
  ['operar_com_aprovacao', 'Operar com aprovação (operar_com_aprovacao)'],
  ['operar', 'Operar direto (operar)'],
  ['nenhum', 'Sem acesso (nenhum)'],
]);

const NIVEIS_CONECTOR = Object.freeze([
  ['leitura', 'Somente leitura (leitura)'],
  ['pede_aprovacao', 'Pede aprovação (pede_aprovacao)'],
  ['leitura_escrita', 'Leitura e escrita (leitura_escrita)'],
  ['nao', 'Sem acesso (nao)'],
]);

function rotuloNivelSsh(n) {
  switch (txt(n)) {
    case 'somente_leitura': return 'Somente leitura';
    case 'operar_com_aprovacao': return 'Operar com aprovação';
    case 'operar': return 'Operar direto';
    default: return 'Sem acesso';
  }
}

function rotuloNivelConector(n) {
  switch (txt(n)) {
    case 'leitura': return 'Somente leitura';
    case 'pede_aprovacao': return 'Pede aprovação';
    case 'leitura_escrita': return 'Leitura e escrita';
    default: return 'Sem acesso';
  }
}

function acessoSshExigeNivel3(p, nivel) {
  if (nivel === 'operar') return true;
  const critico = p && (p.ambiente === 'producao' || p.ambiente === 'banco');
  return Boolean(critico && nivel === 'operar_com_aprovacao');
}

/**
 * Salva permissão de acesso de um funcionário em um servidor SSH (`PUT /api/v1/servidores/{id}/permissoes`),
 * executando Nível 3 (`corpo_sha256`) quando exigido e recuperando conflito de `etag` automaticamente.
 */
export async function salvarAcessoServidor(p, {
  nivelPermissao,
  apiServidoresImpl = null,
} = {}) {
  const srvApi = apiServidoresImpl || (await import('./servidores-api.js')).criarApiServidores();
  const servidorId = txt(p && p.servidor_id).trim();
  const fid = Number(p && p.funcionario_id);
  const nivel = txt(nivelPermissao || (p && p.nivel_sugerido) || 'operar_com_aprovacao').trim();
  if (!servidorId || !Number.isFinite(fid) || fid <= 0) {
    throw new Error('Servidor ou funcionário inválido para salvar permissão.');
  }
  const nivel3 = acessoSshExigeNivel3(p, nivel);
  const montarCorpo = (etag) => ({
    permissoes: [{
      funcionario_id: fid,
      nivel_permissao: nivel,
      pastas_permitidas: Array.isArray(p.pastas_permitidas) ? p.pastas_permitidas : [],
      comandos_negados_extra: Array.isArray(p.comandos_negados_extra) ? p.comandos_negados_extra : [],
    }],
    ...(etag ? { etag } : {}),
  });
  let etagAtual = txt(p && p.etag).trim();
  try {
    return await srvApi.salvarPermissoes(servidorId, montarCorpo(etagAtual), { nivel3 });
  } catch (e) {
    if (e && e.status === 409 && txt(e.codigo) === 'servidor.conflito_etag') {
      const { dados } = await srvApi.obterPermissoes(servidorId);
      etagAtual = txt(dados && dados.etag).trim();
      return srvApi.salvarPermissoes(servidorId, montarCorpo(etagAtual), { nivel3 });
    }
    throw e;
  }
}

/** Salva permissão de acesso de um funcionário em um conector (`PUT /api/v1/conexoes/conectores/{id}/permissoes`). */
export async function salvarAcessoConector(p, {
  nivelPermissao,
  chamarImpl = chamar,
} = {}) {
  const conId = txt(p && p.conector_id).trim();
  const slug = txt(p && p.funcionario_slug).trim();
  const nivel = txt(nivelPermissao || (p && p.nivel_sugerido) || 'pede_aprovacao').trim();
  if (!conId || !slug) throw new Error('Conector ou funcionário inválido para salvar permissão.');
  return chamarImpl(`/api/v1/conexoes/conectores/${enc(conId)}/permissoes`, {
    metodo: 'PUT',
    corpo: { permissoes: { [slug]: nivel } },
    chave: novaChave(),
  });
}

function rotuloTipoPerm(p) {
  if (p.tipo === 'servidor_acesso') {
    const alvo = txt(p.servidor_slug || p.servidor_nome || p.destino);
    return alvo ? `Acesso SSH · ${alvo}` : 'Acesso SSH';
  }
  if (p.tipo === 'conector_acesso') {
    const alvo = txt(p.conector_slug || p.conector_nome || p.destino);
    return alvo ? `Acesso Conector · ${alvo}` : 'Acesso Conector';
  }
  if (p.tipo === 'servidor_s24') {
    const alvo = txt(p.servidor_slug || p.servidor_nome || p.destino);
    return alvo ? `Servidor SSH · ${alvo}` : 'Servidor SSH';
  }
  if (p.tipo === 'admin_chat') {
    if (p.destino === 'operar') return 'Operação CorpPane';
    return p.destino ? `Admin · ${txt(p.destino)}` : 'Alteração admin';
  }
  if (p.tipo === 'conector') {
    return p.destino ? `Conector · ${txt(p.destino)}` : 'Envio externo';
  }
  return p.destino ? `Permissão · ${txt(p.destino)}` : 'Permissão';
}

function seloEstadoPerm(p) {
  const st = txt(p.estado);
  if (p.tipo === 'servidor_acesso' && st === 'pendente') {
    return { tom: 'vez', texto: `Atual: ${rotuloNivelSsh(p.nivel_atual)}` };
  }
  if (p.tipo === 'conector_acesso' && st === 'pendente') {
    return { tom: 'vez', texto: `Atual: ${rotuloNivelConector(p.nivel_atual)}` };
  }
  if (st === 'pendente') return { tom: 'vez', texto: 'Pendente' };
  if (st === 'expirado') {
    return {
      tom: 'vez',
      texto: p.pode_reexecutar_expirado ? 'Expirado · reautorizável' : 'Expirado',
    };
  }
  if (st === 'executado') {
    if (p.tipo === 'servidor_acesso' || p.tipo === 'conector_acesso') {
      return { tom: 'ok', texto: 'Permissão salva' };
    }
    return { tom: 'ok', texto: 'Executado' };
  }
  if (st === 'aprovado') return { tom: 'marca', texto: 'Aprovado' };
  if (st === 'negado') return { tom: 'neutro', texto: 'Negado' };
  if (st === 'erro') return { tom: 'erro', texto: 'Erro na execução' };
  return { tom: 'neutro', texto: st || 'Indefinido' };
}

function assinarPermissoes(lista) {
  return JSON.stringify(lista.map((p) => [
    p.tipo, p.id, p.estado, p.expirado, p.pode_aprovar, p.pode_reexecutar_expirado,
    p.nivel_acao, p.nivel_atual, p.nivel_sugerido, p.etag,
    p.reemitido_para, p.resultado_resumo, p._abrirResultado,
  ]));
}

function cartaoPermissaoEmbutida(p, d, ctx) {
  const {
    preferirV1 = false,
    lerTextoLivre = () => '',
    aoDuvidaRespondida = () => {},
    aoMudar = () => {},
    chamarImpl = chamar,
    obterDesafioN3 = obterDesafioS24Padrao,
    apiServidoresImpl = null,
  } = ctx || {};

  const k = chavePerm(p);
  const selo = seloEstadoPerm(p);
  const erroEl = h('div.alerta', { role: 'alert', hidden: true });
  const mostrarErro = (msg) => {
    erroEl.hidden = !msg;
    erroEl.textContent = msg || '';
  };

  const bts = [];
  const travar = (tr) => {
    for (const b of bts) b.disabled = tr;
  };

  const acionarS24 = async (aprovar, responderDuvida) => {
    if (!souPessoa()) return mostrarErro('Só uma pessoa decide permissões (S-24).');
    mostrarErro('');
    travar(true);
    try {
      const obs = txt(lerTextoLivre()).trim();
      const { dados } = await decidirPedidoS24(p, {
        aprovar,
        reemitirSeExpirado: Boolean(p.expirado),
        duvidaId: d && d.id,
        responderDuvida,
        textoDuvida: obs,
        chamarImpl,
        obterDesafioN3,
      });
      if (dados && dados.situacao === 'sem_efeito') {
        const mot = txt(dados.motivo);
        if (mot === 'resumo_diferente') {
          mostrarErro('O pedido mudou no servidor: clique em Atualizar e confira antes de aprovar.');
          return;
        }
        avisar(mot === 'vencida' ? 'Esse pedido venceu e não pode mais ser reemitido.' : 'Esse pedido já foi decidido.');
        emitir('orq-estado');
        emitir('n3a-porti');
        aoMudar();
        return;
      }
      const okExec = aprovar ? !(dados && dados.resultado && dados.resultado.ok === false) : false;
      const novoEstado = aprovar ? (okExec ? 'executado' : 'erro') : 'negado';
      const resumoRes = formatarResumoResultado(dados && dados.resultado);
      estadoLocalPerm.set(k, {
        estado: novoEstado,
        pedido_executado: txt(dados && dados.pedido_executado) || p.id,
        resultado_resumo: resumoRes,
        abrirResultado: !responderDuvida && Boolean(resumoRes),
      });
      if (responderDuvida && dados && dados.duvida_respondida) {
        d.respondida = true;
        d.estado = 'respondida';
        rascunhosDuvida.delete(String(d.id));
        avisar(aprovar
          ? (okExec ? 'Permissão aprovada, executada e dúvida respondida.' : 'Permissão executada com erro e dúvida respondida.')
          : 'Permissão negada e dúvida respondida.');
        emitir('orq-estado');
        emitir('n3a-porti');
        emitir('contador');
        aoDuvidaRespondida();
        return;
      }
      if (responderDuvida && dados && dados.duvida_erro) {
        mostrarErro(`Permissão decidida, mas a dúvida não pôde ser respondida: ${dados.duvida_erro}`);
      } else {
        avisar(aprovar
          ? (okExec ? 'Permissão aprovada e executada.' : 'Permissão aprovada, mas a execução retornou erro.')
          : 'Permissão negada.');
      }
      emitir('orq-estado');
      emitir('n3a-porti');
      emitir('contador');
      aoMudar();
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) {
        mostrarErro(`${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`);
      }
    } finally {
      travar(false);
    }
  };

  const acionarEnvio = async (confirmar, responderDuvida) => {
    if (!souPessoa()) return mostrarErro('Só uma pessoa confirma envios (S-24).');
    mostrarErro('');
    travar(true);
    try {
      const { dados } = await chamarImpl(`/api/v1/por-ti/envios/${enc(p.id)}/responder`, {
        metodo: 'POST',
        corpo: {
          decisao: confirmar ? 'confirmar' : 'cancelar',
          resumo: txt(p.resumo),
          origem_entrada: 'app',
        },
        chave: novaChave(),
      });
      const ehOperar = p.tipo === 'admin_chat' && p.destino === 'operar';
      const resObj = dados && dados.envio && dados.envio.resultado;
      const resumoExec = txt(resObj && resObj.resumo).trim();
      const novoEstado = confirmar ? 'executado' : 'negado';
      const resumoRes = formatarResumoResultado(resObj);
      estadoLocalPerm.set(k, {
        estado: novoEstado,
        resultado_resumo: resumoRes,
        abrirResultado: !responderDuvida && Boolean(resumoRes),
      });
      if (responderDuvida && d) {
        const obs = txt(lerTextoLivre()).trim();
        const rot = ehOperar ? 'operação CorpPane' : (p.tipo === 'admin_chat' ? 'admin' : 'conector');
        const acaoTxt = confirmar
          ? (resumoExec ? `Aprovado e executado na tela (${resumoExec}).` : 'Aprovado e executado na tela.')
          : 'Negado na tela.';
        const base = `[${rot} · pedido ${p.id}] ${acaoTxt}`;
        const textoResp = obs ? `${base}\n\nObservação da pessoa: ${obs}` : base;
        try {
          await responderDuvidaAposEnvio(d, textoResp, { preferirV1, chamarImpl });
          d.respondida = true;
          d.estado = 'respondida';
          rascunhosDuvida.delete(String(d.id));
          avisar(confirmar
            ? (ehOperar ? 'Operação aprovada, executada e dúvida respondida.' : 'Envio confirmado e dúvida respondida.')
            : (ehOperar ? 'Operação negada e dúvida respondida.' : 'Envio negado e dúvida respondida.'));
          emitir('orq-estado');
          emitir('n3a-porti');
          emitir('contador');
          aoDuvidaRespondida();
          return;
        } catch (errDuv) {
          mostrarErro(`Envio decidido, mas a dúvida falhou ao responder: ${mensagemAmigavel(errDuv)}`);
        }
      } else {
        avisar(confirmar
          ? (ehOperar ? 'Operação aprovada e executada.' : 'Envio confirmado.')
          : (ehOperar ? 'Operação negada.' : 'Envio cancelado.'));
      }
      emitir('orq-estado');
      emitir('n3a-porti');
      emitir('contador');
      aoMudar();
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) {
        mostrarErro(`${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`);
      }
    } finally {
      travar(false);
    }
  };

  const acionarAcp = async (op, responderDuvida) => {
    if (!souPessoa()) return mostrarErro('Só uma pessoa responde permissões (S-24).');
    const opId = txt(op && (op.opcao || op.id)).trim();
    const opRot = txt(op && (op.nome || op.rotulo || opId)).trim();
    if (!opId) return mostrarErro('Opção de permissão inválida.');
    mostrarErro('');
    travar(true);
    try {
      await api.responderPermissao(p.id, { opcao: opId, resumo: txt(p.resumo) });
      estadoLocalPerm.set(k, { estado: 'executado', resultado_resumo: `Opção: ${opRot}` });
      if (responderDuvida && d) {
        const obs = txt(lerTextoLivre()).trim();
        const base = `[permissão ${p.id}] Respondida na tela: ${opRot}.`;
        await responderDuvidaAposEnvio(d, obs ? `${base}\n\nObservação da pessoa: ${obs}` : base, { preferirV1, chamarImpl });
        d.respondida = true;
        d.estado = 'respondida';
        rascunhosDuvida.delete(String(d.id));
        avisar('Permissão respondida e dúvida concluída.');
        emitir('orq-estado');
        emitir('n3a-porti');
        emitir('contador');
        aoDuvidaRespondida();
        return;
      }
      avisar('Permissão respondida.');
      emitir('contador');
      aoMudar();
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) {
        mostrarErro(`${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`);
      }
    } finally {
      travar(false);
    }
  };

  const ehAcesso = p.tipo === 'servidor_acesso' || p.tipo === 'conector_acesso';
  const seloN3El = Number(p.nivel_acao) >= 3 ? h('span.selo.erro', 'Nível 3') : (p.tipo === 'servidor_acesso' ? h('span.selo.erro', { hidden: true }, 'Nível 3') : null);
  let selectNivel = null;
  let blocoAcessoEl = null;

  const acionarSalvarAcesso = async (responderDuvida) => {
    if (!souPessoa()) return mostrarErro('Só uma pessoa salva permissões (S-24).');
    mostrarErro('');
    travar(true);
    if (selectNivel) selectNivel.disabled = true;
    try {
      const nivelEscolhido = selectNivel ? selectNivel.value : txt(p.nivel_sugerido);
      if (p.tipo === 'servidor_acesso') {
        await salvarAcessoServidor(p, { nivelPermissao: nivelEscolhido, apiServidoresImpl });
      } else {
        await salvarAcessoConector(p, { nivelPermissao: nivelEscolhido, chamarImpl });
      }
      const rotNivel = p.tipo === 'servidor_acesso'
        ? rotuloNivelSsh(nivelEscolhido)
        : rotuloNivelConector(nivelEscolhido);
      const alvoRot = txt(p.servidor_slug || p.conector_slug || p.destino);
      const funcSlug = txt(p.funcionario_slug);
      estadoLocalPerm.set(k, {
        estado: 'executado',
        resultado_resumo: `Salvo: @${funcSlug} → ${rotNivel} (${nivelEscolhido}) em ${alvoRot}`,
        abrirResultado: false,
      });
      nivelLocalPerm.delete(k);
      if (responderDuvida && d) {
        const obs = txt(lerTextoLivre()).trim();
        const tag = p.tipo === 'servidor_acesso' ? `servidor ${alvoRot}` : `conector ${alvoRot}`;
        const base = `[${tag}] Permissão salva na tela: @${funcSlug} agora tem ${nivelEscolhido}. Pode prosseguir.`;
        try {
          await responderDuvidaAposEnvio(d, obs ? `${base}\n\nObservação da pessoa: ${obs}` : base, { preferirV1, chamarImpl });
          d.respondida = true;
          d.estado = 'respondida';
          rascunhosDuvida.delete(String(d.id));
          avisar(`Permissão salva (${rotNivel}) e dúvida respondida.`);
          emitir('orq-estado');
          emitir('n3a-porti');
          emitir('contador');
          aoDuvidaRespondida();
          return;
        } catch (errDuv) {
          mostrarErro(`Permissão salva, mas a dúvida falhou ao responder: ${mensagemAmigavel(errDuv)}`);
        }
      } else {
        avisar(`Permissão salva: @${funcSlug} → ${rotNivel} em ${alvoRot}.`);
      }
      emitir('orq-estado');
      emitir('n3a-porti');
      emitir('contador');
      aoMudar();
    } catch (e) {
      if (!(e instanceof ErroApi && e.status === 401)) {
        mostrarErro(`${mensagemAmigavel(e)}${e && e.codigo ? ` (${e.codigo})` : ''}`);
      }
    } finally {
      travar(false);
      if (selectNivel) selectNivel.disabled = false;
    }
  };

  const podeAgir = souPessoa() && !d.respondida && (p.pode_aprovar || p.pode_reexecutar_expirado);
  const acoes = [];
  if (ehAcesso) {
    const alvoNome = p.tipo === 'servidor_acesso'
      ? (p.servidor_nome && p.servidor_nome !== p.servidor_slug ? `${p.servidor_nome} (${p.servidor_slug})` : txt(p.servidor_slug))
      : (p.conector_nome && p.conector_nome !== p.conector_slug ? `${p.conector_nome} (${p.conector_slug})` : txt(p.conector_slug));
    const desc = h('p.n3a-duv-perm-desc',
      'Agente ',
      h('strong', `@${txt(p.funcionario_slug)}`),
      p.funcionario_nome ? ` (${txt(p.funcionario_nome)})` : '',
      ' em ',
      h('strong', alvoNome),
    );
    if (podeAgir) {
      const listaNiveis = p.tipo === 'servidor_acesso' ? NIVEIS_SSH : NIVEIS_CONECTOR;
      const sugerido = txt(p.nivel_sugerido || (p.tipo === 'servidor_acesso' ? 'operar_com_aprovacao' : 'pede_aprovacao'));
      const guardado = nivelLocalPerm.get(k);
      const inicial = guardado && listaNiveis.some(([val]) => val === guardado) ? guardado : sugerido;
      selectNivel = h('select.campo.n3a-duv-perm-sel', {
        'aria-label': `Nível de permissão de @${txt(p.funcionario_slug)} em ${txt(p.destino)}`,
        'data-perm-nivel': p.id,
      }, listaNiveis.map(([val, rot]) => h('option', { value: val }, rot)));
      selectNivel.value = inicial;
      const atualizarSeloN3 = () => {
        if (p.tipo === 'servidor_acesso' && seloN3El) {
          seloN3El.hidden = !acessoSshExigeNivel3(p, selectNivel.value);
        }
      };
      atualizarSeloN3();
      selectNivel.addEventListener('change', () => {
        nivelLocalPerm.set(k, selectNivel.value);
        atualizarSeloN3();
      });
      blocoAcessoEl = h('div.n3a-duv-perm-ctrl', desc, selectNivel);
      const btSalvarResp = botao(
        'Salvar permissão e responder',
        { classe: 'primario pequeno', 'data-acao': 'duvida-perm-salvar-responder', 'data-perm-id': p.id },
        () => acionarSalvarAcesso(true),
      );
      const btSoSalvar = botao(
        'Só salvar permissão',
        { classe: 'pequeno', 'data-acao': 'duvida-perm-salvar', 'data-perm-id': p.id },
        () => acionarSalvarAcesso(false),
      );
      bts.push(btSalvarResp, btSoSalvar);
      acoes.push(btSalvarResp, btSoSalvar);
    } else {
      blocoAcessoEl = h('div.n3a-duv-perm-ctrl', desc);
    }
  } else if (podeAgir) {
    if (p.tipo === 'servidor_s24') {
      const exp = Boolean(p.expirado);
      const temMultiplasOpcoes = Array.isArray(d && d.opcoes) && d.opcoes.length >= 2;
      const apenasColateral = p.mencionado_na_duvida === false && temMultiplasOpcoes;
      const btAmbos = botao(
        exp ? 'Reautorizar, executar e responder' : 'Aprovar e responder',
        { classe: apenasColateral ? 'pequeno' : 'primario pequeno', 'data-acao': 'duvida-perm-aprovar-responder', 'data-perm-id': p.id },
        () => acionarS24(true, true),
      );
      const btSo = botao(
        exp ? 'Só reautorizar' : 'Só aprovar',
        { classe: apenasColateral ? 'primario pequeno' : 'pequeno', 'data-acao': 'duvida-perm-aprovar', 'data-perm-id': p.id },
        () => acionarS24(true, false),
      );
      const btNegar = botao(
        'Negar',
        { classe: 'fantasma pequeno', 'data-acao': 'duvida-perm-negar', 'data-perm-id': p.id },
        () => acionarS24(false, false),
      );
      if (apenasColateral) {
        bts.push(btSo, btAmbos, btNegar);
        acoes.push(btSo, btAmbos, btNegar);
      } else {
        bts.push(btAmbos, btSo, btNegar);
        acoes.push(btAmbos, btSo, btNegar);
      }
    } else if (p.tipo === 'admin_chat' || p.tipo === 'conector') {
      const ehOperar = p.tipo === 'admin_chat' && p.destino === 'operar';
      const temMultiplasOpcoes = Array.isArray(d && d.opcoes) && d.opcoes.length >= 2;
      const apenasColateral = ehOperar && p.mencionado_na_duvida === false && temMultiplasOpcoes;
      const btAmbos = botao(
        ehOperar ? 'Aprovar, executar e responder' : 'Aprovar e responder',
        { classe: apenasColateral ? 'pequeno' : 'primario pequeno', 'data-acao': 'duvida-perm-aprovar-responder', 'data-perm-id': p.id },
        () => acionarEnvio(true, true),
      );
      const btSo = botao(
        ehOperar ? 'Só aprovar e executar' : 'Só aprovar',
        { classe: apenasColateral ? 'primario pequeno' : 'pequeno', 'data-acao': 'duvida-perm-aprovar', 'data-perm-id': p.id },
        () => acionarEnvio(true, false),
      );
      const btNegar = botao(
        'Negar',
        { classe: 'fantasma pequeno', 'data-acao': 'duvida-perm-negar', 'data-perm-id': p.id },
        () => acionarEnvio(false, false),
      );
      if (apenasColateral) {
        bts.push(btSo, btAmbos, btNegar);
        acoes.push(btSo, btAmbos, btNegar);
      } else {
        bts.push(btAmbos, btSo, btNegar);
        acoes.push(btAmbos, btSo, btNegar);
      }
    } else if (p.tipo === 'acp' && Array.isArray(p.opcoes) && p.opcoes.length) {
      const opPermitir = p.opcoes.find((o) => o && (
        o.tipo === 'permitir_uma_vez'
        || o.tipo === 'permitir_sempre'
        || o.tipo === 'allow_once'
        || o.tipo === 'allow_always'
        || /permitir|aprovar/i.test(txt(o.nome || o.rotulo || o.opcao || o.id))
      ));
      if (opPermitir) {
        const btAmbos = botao(
          'Permitir e responder',
          { classe: 'primario pequeno', 'data-acao': 'duvida-perm-aprovar-responder', 'data-perm-id': p.id },
          () => acionarAcp(opPermitir, true),
        );
        bts.push(btAmbos);
        acoes.push(btAmbos);
      }
      for (const op of p.opcoes.slice(0, 4)) {
        const opId = txt(op && (op.opcao || op.id)).trim();
        if (!opId) continue;
        const b = botao(txt(op.nome || op.rotulo || opId), { classe: 'pequeno', 'data-acao': 'duvida-perm-acp-op', 'data-perm-id': p.id }, () => acionarAcp(op, false));
        bts.push(b);
        acoes.push(b);
      }
    }
  }

  const codEl = !ehAcesso && p.conteudo_cru
    ? (() => {
      const pre = h('pre.n3a-duv-perm-cod.mono');
      revelarEm(pre, txt(p.conteudo_cru).slice(0, 12000));
      return pre;
    })()
    : null;

  const resEl = p.resultado_resumo
    ? (() => {
      const pre = h('pre.n3a-duv-perm-res-cod.mono');
      revelarEm(pre, txt(p.resultado_resumo).slice(0, 4000));
      return h('details.n3a-duv-perm-res', { open: Boolean(p._abrirResultado) },
        h('summary', p.estado === 'erro' ? 'Detalhe do erro' : (ehAcesso ? 'Permissão aplicada' : 'Saída da execução')),
        pre);
    })()
    : null;

  const hora = !ehAcesso && p.criado_em ? horaIsoSeg(p.criado_em) : '';
  return h('div.n3a-duv-perm', {
    'data-duvida-perm': p.id,
    'data-duvida-perm-tipo': p.tipo,
    'data-duvida-perm-estado': txt(p.estado),
  },
    h('div.n3a-duv-perm-cab',
      h('span.selo.marca', rotuloTipoPerm(p)),
      h(`span.selo.${selo.tom}`, selo.texto),
      seloN3El,
      ehAcesso
        ? h('span.agente-nome', `@${txt(p.funcionario_slug)}`)
        : h('code.n3a-duv-perm-id.mono', { title: p.id }, idCurto(p.id)),
      p.reemitido_para ? h('span.apoio.mono', { title: p.reemitido_para }, `→ ${idCurto(p.reemitido_para)}`) : null,
      hora ? h('span.apoio.n3a-duv-perm-hora', tempoRelativo(hora)) : null),
    blocoAcessoEl,
    codEl,
    resEl,
    acoes.length ? h('div.acoes.n3a-duv-perm-acoes', acoes) : null,
    erroEl);
}

/**
 * Monta ou atualiza (sem perder foco nem recriar sem mudança) o bloco `.n3a-duv-perms`
 * dentro de um cartão de dúvida (`article.duvida`).
 */
export function sincronizarPermissoesNaDuvida(art, d, ctx = {}) {
  if (!art || typeof art.querySelector !== 'function' || !d) return 0;
  const lista = coletarPermissoesDaDuvida(d, {
    sessaoId: ctx.sessaoId || '',
    enviosPendentes: ctx.enviosPendentes || [],
    permissoesAcp: ctx.permissoesAcp || [...estado.permissoes.values()],
  });
  let slot = art.querySelector('.n3a-duv-perms');
  if (!lista.length) {
    if (slot) slot.remove();
    return 0;
  }
  const assin = assinarPermissoes(lista);
  if (slot && slot.getAttribute('data-n3a-perms-assin') === assin) return lista.length;
  if (!slot) {
    slot = h('section.n3a-duv-perms', {
      'aria-label': 'Permissões vinculadas a esta dúvida',
      'data-n3a-duv-perms': '1',
    });
    const ancora = art.querySelector('.duv-contexto') || art.querySelector('.duv-pergunta') || art.querySelector('.perm-cab');
    if (ancora && typeof ancora.after === 'function') ancora.after(slot);
    else art.append(slot);
  }
  slot.setAttribute('data-n3a-perms-assin', assin);
  const tit = lista.length === 1
    ? 'Permissão vinculada a esta dúvida'
    : `Permissões vinculadas (${lista.length})`;
  limpar(slot,
    h('div.n3a-duv-perms-tit', tit),
    ...lista.map((p) => cartaoPermissaoEmbutida(p, d, ctx)));
  return lista.length;
}
