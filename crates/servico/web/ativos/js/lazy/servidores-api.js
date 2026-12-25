// Cliente HTTP/SSE, enums canônicos, store e cartão S-24 de Servidores Conectados
// (CADERNO-TELA-SERVIDORES v1.1 W-140/W-148/W-153 + CADERNO-13 v1.1 + R2-1/R2-4).

import { h, botao, limpar } from '../dom.js';
import { revelarEm, segmentar } from '../revelar.js';
import { criarAvatar } from '../avatar.js';
import { estado, ehSoApps, souAdmin } from '../estado.js';
import { cabecalhosAuth, novaChave, ErroApi, mensagemAmigavel, enc } from '../api.js';
import { txt, prazo, bytes, MOTIVOS_TERMINAIS, MOTIVOS_OPCAO_RECUSADA, MOTIVOS_DIVERGENCIA, ROTULO_SEM_EFEITO } from '../util.js';

/** Motivos da biometria do aparelho que seguem para a Passkey (sem prefixo `nivel3.`/`auth.`). */
const PASSKEY_N3 = new Set(['atestacao_ausente', 'atestacao_indisponivel', 'metodo_aparelho_desligado', 'ttl_acima_120s']);

export const ESTADOS_CONEXAO = Object.freeze(['online', 'degradado', 'offline', 'aguardando_host_key', 'chave_alterada', 'pausado']);
export const TRANSPORTES = Object.freeze(['direto', 'cloudflared_access', 'proxy_jump', 'no_ponte']);
export const AMBIENTES = Object.freeze(['producao', 'homologacao', 'desenvolvimento', 'banco', 'outro']);
export const NIVEIS_PERMISSAO = Object.freeze(['nenhum', 'somente_leitura', 'operar_com_aprovacao', 'operar']);
export const ORIGENS_CHAVE = Object.freeze(['gerada_cofre', 'cofre_existente', 'importada_cofre']);
export const ESTADOS_TAREFA = Object.freeze(['rodando', 'concluida', 'erro', 'parada', 'desconhecida']);
export const ESTADOS_TUNEL = Object.freeze(['ativo', 'reconectando', 'erro', 'encerrado', 'expirado']);
export const TIPOS_BIND_TUNEL = Object.freeze(['uds', 'tcp_loopback']);
export const OPERACOES_S24 = Object.freeze(['executar', 'tarefa_iniciar', 'tarefa_parar', 'sftp_escrever', 'sftp_enviar', 'tunel_abrir', 'tunel_fechar']);
export const EVENTOS_SSE_SERVIDORES = Object.freeze([
  'servidor.estado', 'servidor.chave_alterada', 'servidor.terminal_aberto',
  'servidor.terminal_fechado', 'servidor.tarefa_atualizada', 'servidor.tunel_atualizado',
]);

export const ROTULO_ESTADO_SRV = Object.freeze({
  online: 'Online', degradado: 'Degradado', offline: 'Offline',
  aguardando_host_key: 'Aguardando host key', chave_alterada: 'Chave alterada', pausado: 'Pausado',
});
export const ROTULO_TRANSPORTE = Object.freeze({
  direto: 'SSH direto', cloudflared_access: 'SSH túnel', proxy_jump: 'SSH bastion', no_ponte: 'Via Nó',
});
export const ROTULO_AMBIENTE = Object.freeze({
  producao: 'Produção', homologacao: 'Homologação', desenvolvimento: 'Desenvolvimento', banco: 'Banco', outro: 'Outro',
});
export const SIGLA_AMBIENTE = Object.freeze({
  producao: 'PROD', homologacao: 'HMG', desenvolvimento: 'DEV', banco: 'BD', outro: '',
});
export const ROTULO_PERMISSAO = Object.freeze({
  nenhum: 'Sem acesso', somente_leitura: 'Só leitura', operar_com_aprovacao: 'Operar com aprovação', operar: 'Operar direto',
});
export const ROTULO_ORIGEM_CHAVE = Object.freeze({
  gerada_cofre: 'Gerar chave Ed25519 no cofre', cofre_existente: 'Usar chave do cofre', importada_cofre: 'Importar chave privada',
});
export const ROTULO_TAREFA = Object.freeze({
  rodando: 'Rodando', concluida: 'Concluída', erro: 'Erro', parada: 'Parada', desconhecida: 'Desconhecida',
});
export const ROTULO_TUNEL = Object.freeze({
  ativo: 'Ativo', reconectando: 'Reconectando', erro: 'Erro', encerrado: 'Encerrado', expirado: 'Expirado',
});
export const ROTULO_TIPO_BIND = Object.freeze({
  uds: 'Soquete Unix (0600)', tcp_loopback: 'Loopback 127.0.0.1',
});

export const CABECALHO_DESAFIO_N3 = 'X-Nucleo-Desafio-N3';
export const CAMPOS_PATCH_N3 = Object.freeze([
  // Mesma lista do `atualizar` em servidores_rotas.rs (S2-WIRE).
  'host', 'ambiente', 'usuario_remoto', 'usuario_restrito_ro', 'porta', 'transporte', 'bastion_id',
  'no_ponte_id', 'hostname_access', 'cf_access_token_cofre_id', 'permitir_destino_privado',
  'permitir_loopback', 'acesso_livre_agentes', 'chave_cofre_id', 'chave_publica_openssh', 'tuneis_destinos_permitidos',
]);
export const CAMPOS_RESET_HOST_KEY = Object.freeze([
  'host', 'porta', 'transporte', 'bastion_id', 'no_ponte_id', 'hostname_access',
]);

export function ambienteCritico(amb) {
  return amb === 'producao' || amb === 'banco';
}

export function servidorBloqueado(est) {
  return est === 'aguardando_host_key' || est === 'chave_alterada' || est === 'pausado';
}

export function clampTerminal(cols, rows) {
  const c = Number.isFinite(Number(cols)) ? Math.round(Number(cols)) : 80;
  const r = Number.isFinite(Number(rows)) ? Math.round(Number(rows)) : 24;
  return { cols: Math.min(500, Math.max(20, c)), rows: Math.min(200, Math.max(5, r)) };
}

export function clampTtlTunel(ttl) {
  if (ttl === undefined || ttl === null || ttl === '') return 900;
  const n = Math.round(Number(ttl));
  if (!Number.isFinite(n)) return 900;
  return Math.min(3600, Math.max(60, n));
}

export function validarTipoBind(valor, permiteTcp = false) {
  const v = TIPOS_BIND_TUNEL.includes(valor) ? valor : 'uds';
  return v === 'tcp_loopback' && !permiteTcp ? 'uds' : v;
}

export function exigeNivel3Cadastro(d = {}) {
  return d.origem_chave === 'importada_cofre' || !!d.permitir_destino_privado || !!d.permitir_loopback || !!d.acesso_livre_agentes || ambienteCritico(d.ambiente) || !!d.cf_access_token_cofre_id;
}

export function exigeNivel3Edicao(patch = {}) {
  // `null` explícito (limpar bastion, nó, hostname) também exige: o Rust olha `is_some()` do campo.
  return CAMPOS_PATCH_N3.some((k) => patch[k] !== undefined);
}

export function alteraDestinoHostKey(patch = {}, atual = null) {
  return CAMPOS_RESET_HOST_KEY.some((k) => patch[k] !== undefined && (!atual || patch[k] !== atual[k]));
}

export function exigeNivel3Permissoes(ambiente, { permissoes = [], pessoas = [], ampliouPastas = false } = {}) {
  const todos = [...(permissoes || []), ...(pessoas || [])];
  if (todos.some((x) => x && x.nivel_permissao === 'operar')) return true;
  if (ambienteCritico(ambiente)) {
    if (ampliouPastas) return true;
    if (todos.some((x) => x && (x.nivel_permissao === 'operar_com_aprovacao' || x.nivel_permissao === 'operar'))) return true;
  }
  return false;
}

/** Garante fluxo limpo em 2 passos (Achado #11): nunca envia pin inline em POST /servidores. */
export function sanitizarPayloadCadastro(corpo = {}) {
  const limpo = {};
  for (const [k, v] of Object.entries(corpo || {})) {
    if (k === 'impressao_digital_sha256' || k === 'host_key_algoritmo') continue;
    if (v !== undefined) limpo[k] = v;
  }
  return limpo;
}

export function revelarSpan(classe, valor, fallback = '') {
  const sp = h(`span${classe ? '.' + classe : ''}`);
  revelarEm(sp, txt(valor, fallback));
  return sp;
}

/** Devolve texto com caracteres ocultos M-73 revelados em formato [U+XXXX] (para atributos, <option> e titulo de aba). */
export function revelarTexto(valor, fallback = '') {
  const { segs } = segmentar(txt(valor, fallback));
  return segs.map((s) => (s.t !== undefined ? s.t : `[${s.u}]`)).join('');
}

export function garantirCssServidores() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-lazy-servidores')) return;
  const link = h('link', { id: 'css-lazy-servidores', rel: 'stylesheet', href: new URL('../../css/lazy/servidores.css', import.meta.url).href });
  document.head.append(link);
}

export function ponteNativa() {
  return typeof window !== 'undefined' && window.orquestradorNativo ? window.orquestradorNativo : null;
}

export function definirTelaSegura(ativa) {
  const n = ponteNativa();
  if (n && n.privacidade && typeof n.privacidade.definirTelaSegura === 'function') {
    try { n.privacidade.definirTelaSegura(!!ativa); } catch { /* degradação web */ }
  }
}

export async function copiarTextoSeguro(valor, { sensivel = false, ttlS = 90 } = {}) {
  const s = txt(valor);
  if (!s) return false;
  const n = ponteNativa();
  if (sensivel && n && n.privacidade && typeof n.privacidade.copiarSensivel === 'function') {
    try { await n.privacidade.copiarSensivel(s, ttlS); return true; } catch { /* fallback */ }
  }
  try {
    if (typeof navigator !== 'undefined' && navigator.clipboard && navigator.clipboard.writeText) {
      await navigator.clipboard.writeText(s);
      return true;
    }
  } catch { /* sem permissão clipboard */ }
  return false;
}

export function precedenciaLedPainel(totais = {}, servidores = []) {
  const total = Number(totais.total) || 0;
  const online = Number(totais.online) || 0;
  const degradados = Number(totais.degradados) || 0;
  const chaveAlt = Number(totais.chave_alterada) || 0;
  const aguardando = Array.isArray(servidores) && servidores.some((s) => s && s.estado_conexao === 'aguardando_host_key');
  let classeLed = 'estado-desconectado';
  if (chaveAlt > 0) classeLed = 'estado-erro';
  else if (degradados > 0 || aguardando) classeLed = 'estado-esperando_permissao';
  else if (online > 0) classeLed = 'estado-conectado';
  else if (total > 0) classeLed = 'estado-esperando_permissao';
  const longo = total === 0 && !totais._carregado ? 'Servidores' : `${online} de ${total} servidores`;
  const curto = `${online}/${total}`;
  const aria = `${online} de ${total} servidores conectados${chaveAlt > 0 ? `, ${chaveAlt} com chave alterada` : ''}. Abrir resumo de servidores`;
  return { classeLed, chaveAlterada: chaveAlt, longo, curto, aria };
}

/** JSON canônico do servidor (`json_canonico`): chaves ordenadas, sem espaço. */
export function jsonCanonico(v) {
  if (Array.isArray(v)) return `[${v.map(jsonCanonico).join(',')}]`;
  if (v && typeof v === 'object') {
    return `{${Object.keys(v).filter((k) => v[k] !== undefined).sort().map((k) => `${JSON.stringify(k)}:${jsonCanonico(v[k])}`).join(',')}}`;
  }
  return JSON.stringify(v === undefined ? null : v);
}

/** `corpo_sha256` do alvo de Nível 3 (`corpo_sha256_n3`): sha256 hex do corpo canônico sem `desafio_nivel3_id`. */
export async function corpoSha256N3(corpo) {
  const { desafio_nivel3_id: _fora, ...resto } = corpo || {};
  const d = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(jsonCanonico(resto)));
  return Array.from(new Uint8Array(d), (x) => x.toString(16).padStart(2, '0')).join('');
}

/** Ação de Nível 3 de cada rota, como `servidores_rotas.rs` chama o `exigir_nivel3` (S2-WIRE). */
export const ACOES_N3 = Object.freeze({
  cadastrar: 'servidor.cadastrar',
  editar: 'servidor.editar',
  remover: 'servidor.remover',
  testarChave: 'servidor.testar_chave',
  confirmarChave: 'servidor.confirmar_chave',
  permissoes: 'servidor.permissoes',
  importarConfig: 'servidor.importar_config',
  terminal: 'servidor.terminal',
  arquivosEnviar: 'servidor.arquivos_enviar',
  tarefaParar: 'servidor.tarefa_parar',
  tunelAbrir: 'servidor.tunel_abrir',
  s24Aprovar: 'servidor.s24_aprovar',
});

/**
 * Idempotency-Key da mesma intenção: repetir o mesmo pedido (corpo igual) reusa a chave; mudar o
 * corpo gera chave nova, para o servidor não responder 409 por chave reaproveitada com outro corpo.
 * Guarda só o sha256 do corpo (nunca o texto: o cadastro pode levar chave privada e passphrase).
 * `renovar()` descarta a chave, para leituras que devem voltar frescas depois de um 2xx.
 */
/**
 * Marca da intenção: sha256 com `crypto.subtle`; sem ele (http:// na rede local, modo sozinho),
 * FNV-1a de 2×32 bits sobre o canônico. Só compara intenções: não guarda texto nem protege nada.
 * O `corpo_sha256` do Nível 3 continua exigindo `crypto.subtle` (a Passkey já exige contexto seguro).
 */
export async function marcaIntencao(partes) {
  if (globalThis.crypto && globalThis.crypto.subtle) return corpoSha256N3({ partes });
  const t = jsonCanonico({ partes });
  let a = 0x811c9dc5;
  let b = 0x01000193 ^ t.length;
  for (let i = 0; i < t.length; i++) {
    const c = t.charCodeAt(i);
    a = Math.imul(a ^ c, 0x01000193) >>> 0;
    b = Math.imul(b ^ c ^ (a >>> 7), 0x5bd1e995) >>> 0;
  }
  return `fnv:${a.toString(16).padStart(8, '0')}${b.toString(16).padStart(8, '0')}`;
}

export function chaveDaIntencao() {
  let marca = null;
  let chave = '';
  const obter = async (...partes) => {
    const m = await marcaIntencao(partes);
    if (m !== marca) { marca = m; chave = novaChave(); }
    return chave;
  };
  obter.renovar = () => { marca = null; chave = ''; };
  return obter;
}

/** `resultado` do DELETE de túnel: o fim real; `encerrado` só é true com fim confirmado. */
export const RESULTADOS_FECHAR_TUNEL = Object.freeze(['fechado', 'expirou', 'falhou', 'sem_confirmacao', 'ja_encerrado']);

/** Aviso do fechar túnel conforme o `resultado` do servidor: `{ texto, erro }`. */
export function avisoEncerrarTunel(dados = {}) {
  const r = txt(dados.resultado);
  if (r === 'fechado' && dados.encerrado !== false) return { texto: 'Túnel encerrado.', erro: false };
  if (r === 'expirou') return { texto: 'O túnel já tinha expirado.', erro: false };
  if (r === 'ja_encerrado') return { texto: 'O túnel já estava encerrado.', erro: false };
  return { texto: 'Não deu pra confirmar o encerramento do túnel. Confira a lista e tente de novo se ele ainda aparecer.', erro: true };
}

function qs(obj) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(obj || {})) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v));
  }
  const s = p.toString();
  return s ? `?${s}` : '';
}

/** Passkey do navegador: o diálogo N4 (`n4t-desafio.js`, sob demanda) pede o desafio admin_nivel3 e confirma. */
async function passkeyN4(acao_codigo, alvo) {
  const { obterDesafio } = await import('./n4t-desafio.js');
  return obterDesafio('admin_nivel3', { acao_codigo, alvo });
}

export function criarApiServidores({ fetchImpl, on401, pedirDesafioN3, confirmarPasskey = passkeyN4 } = {}) {
  const getFetch = () => fetchImpl || globalThis.fetch;

  async function chamar(caminho, opcoes = {}) {
    const { metodo = 'GET', corpo, chave, desafioN3, cabecalhos = {}, sinal, bruto = false } = opcoes;
    const metodoNorm = String(metodo || 'GET').toUpperCase();
    const cab = cabecalhosAuth({ Accept: 'application/json', ...cabecalhos });
    if (metodoNorm !== 'GET' && metodoNorm !== 'HEAD') cab['X-Nucleo-Acao'] = '1';
    if (chave) cab['Idempotency-Key'] = chave;
    if (desafioN3) cab[CABECALHO_DESAFIO_N3] = String(desafioN3);
    let body;
    if (bruto) {
      body = corpo;
    } else if (corpo !== undefined) {
      cab['Content-Type'] = 'application/json';
      body = typeof corpo === 'string' ? corpo : JSON.stringify(corpo);
    }
    let resp;
    try {
      resp = await getFetch()(caminho, { method: metodo, headers: cab, body, credentials: 'same-origin', cache: 'no-store', signal: sinal });
    } catch (e) {
      if (e && e.name === 'AbortError') throw e;
      throw new ErroApi(0, null, true);
    }
    let dados = null;
    const tipo = (resp.headers && resp.headers.get && resp.headers.get('content-type')) || '';
    if (tipo.includes('application/json')) {
      try { dados = await resp.json(); } catch { dados = null; }
    }
    if (resp.status === 401) {
      const e = new ErroApi(401, dados && dados.erro);
      if (on401) on401(e);
      throw e;
    }
    if (!resp.ok || (dados && dados.ok === false)) {
      const e = new ErroApi(resp.status, dados && dados.erro);
      const ra = resp.headers && resp.headers.get && resp.headers.get('retry-after');
      if (ra && /^\d+$/.test(ra)) e.esperarS = Number(ra);
      throw e;
    }
    return { status: resp.status, dados: dados || {} };
  }

  /** Desafio Nível 3 de `POST /api/v1/auth/nivel3/desafios` com o `{acao_codigo, alvo}` que a rota confere. */
  async function obterDesafioNivel3(acao_codigo, alvo = {}) {
    if (typeof pedirDesafioN3 === 'function') return pedirDesafioN3(acao_codigo, alvo);
    const cancelado = () => new ErroApi(403, { codigo: 'nivel3_cancelado', mensagem: 'Confirmação Nível 3 cancelada.' });
    const n = ponteNativa();
    // R5-1: só com a capacidade ligada a casca confirma; desligada (ou sem chave atestada no
    // servidor), o pedido segue para a Passkey do navegador em vez de terminar em nivel3_cancelado.
    if (n && n.auth && typeof n.auth.confirmarNivel3 === 'function' && n.capacidades && n.capacidades.biometria_nivel3) {
      const { dados } = await chamar('/api/v1/auth/nivel3/desafios', { metodo: 'POST', corpo: { acao_codigo, alvo }, chave: novaChave() });
      const desafioId = txt(dados.desafio_id || dados.id);
      if (!desafioId) throw new ErroApi(403, { codigo: 'nivel3_indisponivel', mensagem: 'Desafio Nível 3 não emitido.' });
      let r;
      try {
        r = await n.auth.confirmarNivel3({ desafio_id: desafioId });
      } catch (e) {
        // R5-2: canal da casca antiga travado até a resposta órfã chegar; só recarregar destrava.
        if (e && e.message === 'ponte_travada_recarregue') {
          throw new ErroApi(409, { codigo: 'ponte_travada_recarregue', mensagem: 'O app perdeu a conversa com o aparelho. Recarregue o app e tente de novo.' });
        }
        // B-3: o desktop (Tauri) rejeita com o ErroDesktop serializado ({codigo:'nivel3.x'}); o
        // mobile responde {ok:false, motivo:'x'}. Os dois viram o mesmo motivo abaixo.
        r = e && typeof e.codigo === 'string' ? { ok: false, motivo: e.codigo } : null;
      }
      if (r && r.ok) return desafioId;
      // Servidor sem o método aparelho (R1-1: flag desligada, a casca nem abre o prompt) ou sem chave
      // atestada: a biometria do aparelho não serve e cai na Passkey abaixo (o desafio não usado
      // vence sozinho). B-3: desafio com TTL acima de 120 s (`ttl_acima_120s`) também segue para a
      // Passkey, e N2: `atestacao_indisponivel` (lista de revogação do Google fora do ar)
      // também. Cancelado pela pessoa ou prazo: para aqui.
      if (!PASSKEY_N3.has(String(r && r.motivo).replace(/^(nivel3|auth)\./, ''))) throw cancelado();
    }
    // Navegador: o mesmo diálogo de Passkey das telas N4 pede o desafio e confirma.
    const id = await confirmarPasskey(acao_codigo, alvo);
    if (!id) throw cancelado();
    return id;
  }

  /**
   * Envia a intenção com o desafio no cabeçalho `X-Nucleo-Desafio-N3`: o corpo e a
   * `Idempotency-Key` ficam iguais entre tentativas. `auth.desafio_expirado` pede um desafio
   * novo uma vez; sem desafio pedido, `auth.nivel3_obrigatorio` pede um e tenta uma vez.
   */
  async function comNivel3(acao, pedir, alvoDe, enviar) {
    let desafio = pedir ? await obterDesafioNivel3(acao, await alvoDe()) : undefined;
    try {
      return await enviar(desafio);
    } catch (e) {
      const codigo = e && e.codigo;
      if (codigo !== 'auth.desafio_expirado' && !(codigo === 'auth.nivel3_obrigatorio' && !desafio)) throw e;
      desafio = await obterDesafioNivel3(acao, await alvoDe());
      return enviar(desafio);
    }
  }

  /** Upload SFTP cru (fetch ou XHR com progresso); o desafio vai só no cabeçalho. */
  function enviarArquivoBruto(rota, { arquivo, desafioN3, chave, sinal, aoProgresso }) {
    if (typeof aoProgresso === 'function' && typeof XMLHttpRequest === 'function' && !fetchImpl) {
      return new Promise((resolver, rejeitar) => {
        const xhr = new XMLHttpRequest();
        xhr.open('POST', rota, true);
        xhr.withCredentials = true;
        const cab = cabecalhosAuth({ Accept: 'application/json', 'Content-Type': 'application/octet-stream', 'X-Nucleo-Acao': '1' });
        if (chave) cab['Idempotency-Key'] = chave;
        if (desafioN3) cab[CABECALHO_DESAFIO_N3] = String(desafioN3);
        for (const [k, v] of Object.entries(cab)) xhr.setRequestHeader(k, v);
        if (xhr.upload) {
          xhr.upload.onprogress = (ev) => aoProgresso({ carregado: ev.loaded, total: ev.total, computavel: !!ev.lengthComputable });
        }
        if (sinal) sinal.addEventListener('abort', () => xhr.abort(), { once: true });
        xhr.onerror = () => rejeitar(new ErroApi(0, null, true));
        xhr.onabort = () => rejeitar(Object.assign(new Error('AbortError'), { name: 'AbortError' }));
        xhr.onload = () => {
          let dados = null;
          try { dados = JSON.parse(xhr.responseText || '{}'); } catch { dados = null; }
          if (xhr.status === 401) {
            const e = new ErroApi(401, dados && dados.erro);
            if (on401) on401(e);
            rejeitar(e);
            return;
          }
          if (xhr.status < 200 || xhr.status >= 300 || (dados && dados.ok === false)) {
            rejeitar(new ErroApi(xhr.status, dados && dados.erro));
            return;
          }
          resolver({ status: xhr.status, dados: dados || {} });
        };
        xhr.send(arquivo);
      });
    }
    return chamar(rota, {
      metodo: 'POST',
      corpo: arquivo,
      bruto: true,
      cabecalhos: { 'Content-Type': 'application/octet-stream' },
      desafioN3,
      chave,
      sinal,
    });
  }

  return {
    chamar,
    obterDesafioNivel3,
    painel: (filtros = {}, sinal) => chamar(`/api/v1/servidores/painel${qs(filtros)}`, { sinal }),
    listar: (sinal) => chamar('/api/v1/servidores', { sinal }),
    detalhe: (id, sinal) => chamar(`/api/v1/servidores/${enc(id)}`, { sinal }),
    criar: (corpo, { nivel3 = false, chave = novaChave(), sinal } = {}) => {
      const payload = sanitizarPayloadCadastro(corpo);
      return comNivel3(ACOES_N3.cadastrar, nivel3, () => ({ alvo: payload.host, operacao: ACOES_N3.cadastrar }),
        (desafioN3) => chamar('/api/v1/servidores', { metodo: 'POST', corpo: payload, chave, desafioN3, sinal }));
    },
    atualizar: (id, corpo, { nivel3 = false, chave = novaChave(), sinal } = {}) => {
      const payload = { ...corpo };
      return comNivel3(ACOES_N3.editar, nivel3, async () => ({ alvo: id, operacao: ACOES_N3.editar, corpo_sha256: await corpoSha256N3(payload) }),
        (desafioN3) => chamar(`/api/v1/servidores/${enc(id)}`, { metodo: 'PATCH', corpo: payload, chave, desafioN3, sinal }));
    },
    remover: (id, { revogar_chave_cofre = false, chave = novaChave(), sinal } = {}) => {
      const payload = { revogar_chave_cofre: !!revogar_chave_cofre };
      return comNivel3(ACOES_N3.remover, true, () => ({ alvo: id, operacao: ACOES_N3.remover }),
        (desafioN3) => chamar(`/api/v1/servidores/${enc(id)}`, { metodo: 'DELETE', corpo: payload, desafioN3, chave, sinal }));
    },
    testarChave: (corpo, { nivel3 = false, chave = novaChave(), sinal } = {}) => {
      const payload = { ...corpo };
      return comNivel3(ACOES_N3.testarChave, nivel3, () => ({ alvo: payload.host, operacao: ACOES_N3.testarChave }),
        (desafioN3) => chamar('/api/v1/servidores/testar-chave', { metodo: 'POST', corpo: payload, chave, desafioN3, sinal }));
    },
    confirmarChave: (id, corpo, { nivel3 = false, chave = novaChave(), sinal } = {}) => {
      const payload = { ...corpo };
      return comNivel3(ACOES_N3.confirmarChave, nivel3,
        () => ({ alvo: id, operacao: ACOES_N3.confirmarChave, impressao_digital_sha256: payload.impressao_digital_sha256 }),
        (desafioN3) => chamar(`/api/v1/servidores/${enc(id)}/confirmar-chave`, { metodo: 'POST', corpo: payload, chave, desafioN3, sinal }));
    },
    sondar: (id, { forcar = true, sinal } = {}) => chamar(`/api/v1/servidores/${enc(id)}/sondar${forcar ? '?forcar=1' : ''}`, { metodo: 'POST', corpo: {}, sinal }),
    obterPermissoes: (id, sinal) => chamar(`/api/v1/servidores/${enc(id)}/permissoes`, { sinal }),
    salvarPermissoes: (id, corpo, { nivel3 = false, chave = novaChave(), sinal } = {}) => {
      const payload = { ...corpo };
      return comNivel3(ACOES_N3.permissoes, nivel3, async () => ({ alvo: id, operacao: ACOES_N3.permissoes, corpo_sha256: await corpoSha256N3(payload) }),
        (desafioN3) => chamar(`/api/v1/servidores/${enc(id)}/permissoes`, { metodo: 'PUT', corpo: payload, chave, desafioN3, sinal }));
    },
    importarConfigLocal: ({ caminho_rel, chave = novaChave(), sinal } = {}) => {
      const payload = { modo: 'inspecionar' };
      if (caminho_rel) payload.caminho_rel = caminho_rel;
      return comNivel3(ACOES_N3.importarConfig, true, () => ({ alvo: payload.caminho_rel || 'config', operacao: ACOES_N3.importarConfig }),
        (desafioN3) => chamar('/api/v1/servidores/importar-config-local', { metodo: 'POST', corpo: payload, chave, desafioN3, sinal }));
    },
    listarTerminais: (id, sinal) => chamar(`/api/v1/servidores/${enc(id)}/terminais`, { sinal }),
    abrirTerminal: (id, { cols = 80, rows = 24, pasta_inicial, nivel3 = false, chave = novaChave(), sinal } = {}) => {
      const dim = clampTerminal(cols, rows);
      const payload = { cols: dim.cols, rows: dim.rows };
      if (pasta_inicial) payload.pasta_inicial = pasta_inicial;
      return comNivel3(ACOES_N3.terminal, nivel3, async () => ({ alvo: id, operacao: ACOES_N3.terminal, corpo_sha256: await corpoSha256N3(payload) }),
        (desafioN3) => chamar(`/api/v1/servidores/${enc(id)}/terminais`, { metodo: 'POST', corpo: payload, chave, desafioN3, sinal }));
    },
    urlFluxoTerminal: (id, tid, desdeSeq) => `/api/v1/servidores/${enc(id)}/terminais/${enc(tid)}/fluxo${desdeSeq ? `?desde_seq=${enc(desdeSeq)}` : ''}`,
    enviarEntradaTerminal: (id, tid, corpo, sinal) => chamar(`/api/v1/servidores/${enc(id)}/terminais/${enc(tid)}/entrada`, { metodo: 'POST', corpo, sinal }),
    redimensionarTerminal: (id, tid, cols, rows, sinal) => chamar(`/api/v1/servidores/${enc(id)}/terminais/${enc(tid)}/redimensionar`, {
      metodo: 'POST', corpo: clampTerminal(cols, rows), sinal,
    }),
    fecharTerminal: (id, tid, { chave = novaChave(), sinal } = {}) => chamar(`/api/v1/servidores/${enc(id)}/terminais/${enc(tid)}/fechar`, {
      metodo: 'POST', corpo: {}, chave, sinal,
    }),
    listarArquivos: (id, { caminho = '', limite = 500, cursor = '' } = {}, sinal) => chamar(
      `/api/v1/servidores/${enc(id)}/arquivos/listar${qs({ caminho, limite, cursor })}`, { sinal },
    ),
    lerArquivo: (id, { caminho, offset = 0, limite_bytes = 2097152 } = {}, sinal) => chamar(
      `/api/v1/servidores/${enc(id)}/arquivos/ler${qs({ caminho, offset, limite_bytes })}`, { sinal },
    ),
    urlBaixarArquivo: (id, caminho) => `/api/v1/servidores/${enc(id)}/arquivos/baixar${qs({ caminho })}`,
    enviarArquivo: (id, { caminho, sobrescrever = false, arquivo, nivel3 = false, chave = novaChave(), sinal, aoProgresso } = {}) => {
      const rota = `/api/v1/servidores/${enc(id)}/arquivos/enviar${qs({ caminho, sobrescrever: sobrescrever ? 1 : '' })}`;
      return comNivel3(ACOES_N3.arquivosEnviar, nivel3, () => ({ alvo: id, operacao: ACOES_N3.arquivosEnviar, caminho }),
        (desafioN3) => enviarArquivoBruto(rota, { arquivo, desafioN3, chave, sinal, aoProgresso }));
    },
    listarTarefas: (id, { estado: est = '', limite = 100 } = {}, sinal) => chamar(`/api/v1/servidores/${enc(id)}/tarefas${qs({ estado: est, limite })}`, { sinal }),
    pararTarefa: (id, tarefaId, { nivel3 = false, chave = novaChave(), sinal } = {}) => comNivel3(ACOES_N3.tarefaParar, nivel3,
      () => ({ alvo: id, operacao: ACOES_N3.tarefaParar, tarefa_id: tarefaId }),
      (desafioN3) => chamar(`/api/v1/servidores/${enc(id)}/tarefas/${enc(tarefaId)}/parar`, { metodo: 'POST', corpo: {}, chave, desafioN3, sinal })),
    listarTuneis: (id, sinal) => chamar(`/api/v1/servidores/${enc(id)}/tuneis`, { sinal }),
    abrirTunel: (id, corpo = {}, { nivel3 = false, chave = novaChave(), sinal, permiteTcp = false } = {}) => {
      const tipo_bind = validarTipoBind(corpo.tipo_bind, permiteTcp);
      const host_remoto = txt(corpo.host_remoto).trim();
      if (!host_remoto || host_remoto === '0.0.0.0' || host_remoto === '::') {
        return Promise.reject(new ErroApi(400, { codigo: 'tunel_destino_invalido', mensagem: 'Destino remoto inválido para o túnel.' }));
      }
      const payload = {
        host_remoto,
        porta_remota: Number(corpo.porta_remota),
        tipo_bind,
        ttl_s: clampTtlTunel(corpo.ttl_s),
      };
      if (tipo_bind === 'tcp_loopback') {
        const pl = corpo.porta_local === undefined || corpo.porta_local === '' ? 0 : Number(corpo.porta_local);
        if (!Number.isInteger(pl) || (pl !== 0 && (pl < 1024 || pl > 65535))) {
          return Promise.reject(new ErroApi(400, { codigo: 'porta_local_invalida', mensagem: 'Porta local deve ser 0 (efêmera) ou 1024..65535.' }));
        }
        payload.porta_local = pl;
      }
      if (corpo.descricao) payload.descricao = txt(corpo.descricao).slice(0, 140);
      return comNivel3(ACOES_N3.tunelAbrir, nivel3, () => ({ alvo: id, operacao: ACOES_N3.tunelAbrir, destino: `${payload.host_remoto}:${payload.porta_remota}` }),
        (desafioN3) => chamar(`/api/v1/servidores/${enc(id)}/tuneis`, { metodo: 'POST', corpo: payload, chave, desafioN3, sinal }));
    },
    encerrarTunel: (id, tunelId, { chave = novaChave(), sinal } = {}) => chamar(`/api/v1/servidores/${enc(id)}/tuneis/${enc(tunelId)}`, {
      metodo: 'DELETE', corpo: {}, chave, sinal,
    }),
    listarChavesCofre: (sinal) => chamar('/api/v1/conexoes/chaves', { sinal }),
    responderPermissaoRemota: (pedido, corpo, { nivel3 = false, chave = novaChave(), sinal } = {}) => {
      const limpo = {};
      for (const [k, v] of Object.entries(corpo || {})) {
        if (k === 'quem') continue; // S-24: nunca enviar campo quem
        if (v !== undefined) limpo[k] = v;
      }
      return comNivel3(ACOES_N3.s24Aprovar, nivel3, () => ({ alvo: pedido, operacao: ACOES_N3.s24Aprovar }),
        (desafioN3) => chamar(`/api/v1/permissoes/${enc(pedido)}/responder`, { metodo: 'POST', corpo: limpo, chave, desafioN3, sinal }));
    },
  };
}

let _storeSingleton = null;
export const apiServidores = criarApiServidores({
  on401: () => { if (_storeSingleton) _storeSingleton.zerar(); },
});

export function criarStoreServidores(apiSrv = apiServidores) {
  const ouvintes = new Set();
  const ouvintesSeguranca = new Set();
  const st = {
    situacao: 'ocioso',
    erro: null,
    capacidades: { servidor_no_ponte: false, tunel_tcp_loopback: false },
    nos: [],
    servidores_ssh: [],
    totais: { total: 0, online: 0, degradados: 0, offline: 0, chave_alterada: 0, terminais_ativos: 0, sessoes_ativas: 0, _carregado: false },
  };
  const notificar = (motivo) => { for (const fn of [...ouvintes]) fn(st, motivo); };
  // Sair/401/troca de área (zerar) aborta a carga em curso e descarta a resposta que chegar depois (R1 A-2).
  let geracao = 0;
  let ctlCarga = null;

  function recalcularTotais() {
    const ssh = st.servidores_ssh;
    const nos = st.nos;
    st.totais = {
      total: ssh.length + nos.length,
      online: ssh.filter((x) => x.estado_conexao === 'online').length + nos.filter((x) => x.estado_conexao === 'conectado' || x.estado_conexao === 'online').length,
      degradados: ssh.filter((x) => x.estado_conexao === 'degradado').length,
      offline: ssh.filter((x) => x.estado_conexao === 'offline' || x.estado_conexao === 'pausado').length + nos.filter((x) => x.estado_conexao !== 'conectado' && x.estado_conexao !== 'online').length,
      chave_alterada: ssh.filter((x) => x.estado_conexao === 'chave_alterada').length,
      terminais_ativos: ssh.reduce((a, x) => a + (Number(x.terminais_ativos) || 0), 0),
      sessoes_ativas: ssh.reduce((a, x) => a + (Number(x.sessoes_ativas) || 0), 0) + nos.reduce((a, x) => a + (Number(x.sessoes_ativas) || 0), 0),
      _carregado: true,
    };
  }

  return {
    estado: st,
    assinar(fn) { ouvintes.add(fn); return () => ouvintes.delete(fn); },
    aoBloquearServidor(fn) { ouvintesSeguranca.add(fn); return () => ouvintesSeguranca.delete(fn); },
    zerar() {
      geracao += 1;
      if (ctlCarga) ctlCarga.abort();
      ctlCarga = null;
      st.situacao = 'ocioso';
      st.erro = null;
      st.nos = [];
      st.servidores_ssh = [];
      st.capacidades = { servidor_no_ponte: false, tunel_tcp_loopback: false };
      st.totais = { total: 0, online: 0, degradados: 0, offline: 0, chave_alterada: 0, terminais_ativos: 0, sessoes_ativas: 0, _carregado: false };
      for (const fn of [...ouvintesSeguranca]) fn({ motivo: 'sessao_encerrada' });
      notificar('zerado');
    },
    async carregarPainel(filtros = {}, sinal) {
      if (ehSoApps()) { this.zerar(); return st; }
      const g = geracao;
      const ctl = typeof AbortController === 'function' ? new AbortController() : null;
      if (ctl && sinal) {
        if (sinal.aborted) ctl.abort();
        else if (typeof sinal.addEventListener === 'function') sinal.addEventListener('abort', () => ctl.abort(), { once: true });
      }
      ctlCarga = ctl;
      st.situacao = 'carregando';
      st.erro = null;
      notificar('carregando');
      try {
        const { dados } = await apiSrv.painel(filtros, ctl ? ctl.signal : sinal);
        if (g !== geracao) return st; // resposta da área/sessão anterior
        st.nos = Array.isArray(dados.nos) ? dados.nos : [];
        st.servidores_ssh = Array.isArray(dados.servidores_ssh) ? dados.servidores_ssh : [];
        const cap = dados.capacidades && typeof dados.capacidades === 'object' ? dados.capacidades : {};
        st.capacidades = { servidor_no_ponte: !!cap.servidor_no_ponte, tunel_tcp_loopback: !!cap.tunel_tcp_loopback };
        st.totais = dados.totais && typeof dados.totais === 'object'
          ? { ...st.totais, ...dados.totais, _carregado: true }
          : (recalcularTotais(), st.totais);
        st.situacao = 'ok';
        notificar('painel');
      } catch (e) {
        if ((e && e.name === 'AbortError') || g !== geracao) return st;
        st.situacao = 'erro';
        st.erro = e;
        notificar('erro');
      }
      return st;
    },
    aplicarEventoSse(tipo, dados = {}) {
      if (!EVENTOS_SSE_SERVIDORES.includes(tipo) || !dados || !dados.servidor_id) return false;
      const srv = st.servidores_ssh.find((x) => x.id === dados.servidor_id);
      if (tipo === 'servidor.estado' && srv) {
        if (ESTADOS_CONEXAO.includes(dados.estado_conexao)) srv.estado_conexao = dados.estado_conexao;
        if (dados.rtt_ms !== undefined) srv.rtt_ms = dados.rtt_ms;
        if (dados.telemetria !== undefined) srv.telemetria = dados.telemetria;
        if (dados.verificado_em !== undefined) srv.verificado_em = dados.verificado_em;
      } else if (tipo === 'servidor.chave_alterada') {
        if (srv) {
          srv.estado_conexao = 'chave_alterada';
          srv.impressao_digital_divergente_sha256 = dados.impressao_digital_nova_sha256 || srv.impressao_digital_divergente_sha256;
          srv.host_key_divergente_algoritmo = dados.algoritmo_novo || srv.host_key_divergente_algoritmo;
        }
        for (const fn of [...ouvintesSeguranca]) fn({ motivo: 'chave_alterada', servidor_id: dados.servidor_id, dados });
      } else if (tipo === 'servidor.terminal_aberto' && srv) {
        if (Number.isFinite(dados.terminais_ativos)) srv.terminais_ativos = dados.terminais_ativos;
        else srv.terminais_ativos = (Number(srv.terminais_ativos) || 0) + 1;
        if (dados.terminal_id) {
          srv.terminais_lista = Array.isArray(srv.terminais_lista) ? srv.terminais_lista : [];
          if (!srv.terminais_lista.some((t) => t.terminal_id === dados.terminal_id)) srv.terminais_lista.push(dados);
        }
      } else if (tipo === 'servidor.terminal_fechado' && srv) {
        if (Number.isFinite(dados.terminais_ativos)) srv.terminais_ativos = dados.terminais_ativos;
        else srv.terminais_ativos = Math.max(0, (Number(srv.terminais_ativos) || 1) - 1);
        if (dados.terminal_id && Array.isArray(srv.terminais_lista)) {
          srv.terminais_lista = srv.terminais_lista.filter((t) => t.terminal_id !== dados.terminal_id);
        }
      } else if (tipo === 'servidor.tarefa_atualizada' && srv) {
        if (Number.isFinite(dados.tarefas_ativas)) srv.tarefas_ativas = dados.tarefas_ativas;
      } else if (tipo === 'servidor.tunel_atualizado' && srv) {
        if (Number.isFinite(dados.tuneis_ativos)) srv.tuneis_ativos = dados.tuneis_ativos;
      }
      recalcularTotais();
      notificar(tipo);
      return true;
    },
  };
}

export const storeServidores = criarStoreServidores(apiServidores);
_storeSingleton = storeServidores;

/**
 * Cartão S-24 de Operação Remota (W-148, R2-1: campo canônico `motivos`).
 */
export function criarCartaoOperacaoRemota(pedido, deps = {}) {
  const apiSrv = deps.api || apiServidores;
  const motivos = Array.isArray(pedido.motivos) ? pedido.motivos : [];
  const critico = ambienteCritico(pedido.ambiente);
  const contA4 = motivos.includes('contaminado_a4') || pedido.contaminado_a4 === true;
  const nivel3 = Number(pedido.nivel_acao) === 3 || critico || motivos.includes('comando_privilegiado');
  const privil = pedido.usuario_remoto === 'root' || motivos.includes('comando_privilegiado');

  const card = h('article.cartao.srv-s24', { 'data-pedido': txt(pedido.pedido), 'aria-live': 'polite' });
  const av = criarAvatar(txt(pedido.funcionario_id || pedido.agente || pedido.pedido), 'esperando_permissao', 'm');
  const cab = h('div.srv-s24-cab',
    av,
    h('div.srv-s24-id',
      h('strong', txt(pedido.funcionario_nome || pedido.agente, 'Agente')),
      h('span.selo.marca', 'Operação remota · SSH'),
      h('span.srv-s24-prazo.num', prazo(pedido.vence_em)),
    ),
    deps.aoAbrirConversa && pedido.sessao
      ? botao('Abrir conversa', { classe: 'fantasma pequeno' }, () => deps.aoAbrirConversa(pedido.sessao))
      : null,
  );

  const destino = h('div.srv-s24-dest',
    h('span', h('strong', 'Servidor: '), revelarSpan('mono', pedido.servidor_nome || pedido.servidor_slug || pedido.servidor_id)),
    h('span.selo', ROTULO_TRANSPORTE[pedido.transporte] || txt(pedido.transporte)),
    h('span.selo', { classe: critico ? 'srv-amb-prod' : '' }, ROTULO_AMBIENTE[pedido.ambiente] || txt(pedido.ambiente)),
    revelarSpan('mono', `${txt(pedido.usuario_remoto)}@${txt(pedido.host)}:${txt(pedido.porta, '22')}`),
    privil ? h('span.selo.erro', 'privilegiado') : null,
  );

  const alertas = [];
  if (critico) {
    alertas.push(h('div.faixa.erro.srv-alerta-critico', { role: 'alert' },
      'Ambiente de PRODUÇÃO / BANCO — confirme o comando linha por linha antes de permitir.'));
  }
  if (contA4) {
    alertas.push(h('div.faixa.vez', { role: 'status' },
      'Turno leu dados externos não confiáveis (A4) — confirmação humana obrigatória.'));
  }

  const pre = h('pre.srv-s24-cru.mono', { tabindex: '0' });
  const nOcultos = revelarEm(pre, txt(pedido.conteudo_cru));
  const caminhos = Array.isArray(pedido.caminhos) ? pedido.caminhos : [];
  const metaAcao = h('div.srv-s24-meta',
    h('span.selo', txt(pedido.operacao, 'executar')),
    pedido.tamanho_bytes !== undefined ? h('span.num', bytes(Number(pedido.tamanho_bytes))) : null,
    pedido.conteudo_sha256 ? h('span.mono', `SHA-256: ${txt(pedido.conteudo_sha256)}`) : null,
    pedido.ttl_s ? h('span.num', `TTL ${txt(pedido.ttl_s)} s`) : null,
    pedido.mascarado ? h('span.selo.vez', 'segredo mascarado') : null,
    nOcultos > 0 ? h('span.selo.erro', `${nOcultos} caractere(s) oculto(s) M-73`) : null,
  );

  const listaCam = caminhos.length
    ? h('ul.srv-s24-caminhos', ...caminhos.map((c) => h('li.mono', revelarSpan('', typeof c === 'string' ? c : c && c.caminho))))
    : null;
  const statusEl = h('div.srv-s24-status', { hidden: true, role: 'status' });
  const chavePermitir = novaChave();
  const chaveNegar = novaChave();

  async function decidir(opcao, chaveIdem) {
    btSim.disabled = true;
    btNao.disabled = true;
    statusEl.hidden = true;
    try {
      const visto = typeof deps.obterVistoAte === 'function' ? deps.obterVistoAte() : (pedido.visto_ate_evento_id || 'g1:0');
      const { dados } = await apiSrv.responderPermissaoRemota(pedido.pedido, {
        sessao: pedido.sessao,
        turno: pedido.turno,
        resumo: pedido.resumo,
        opcao,
        visto_ate_evento_id: visto,
        origem_entrada: 'app',
      }, { nivel3: opcao === 'permitir' && nivel3, chave: chaveIdem });

      if (dados.situacao === 'sem_efeito') {
        const m = txt(dados.motivo);
        statusEl.hidden = false;
        statusEl.textContent = ROTULO_SEM_EFEITO[m] || `Sem efeito (${m}).`;
        if (MOTIVOS_TERMINAIS.includes(m)) { card.classList.add('resolvida'); return; }
        if (MOTIVOS_DIVERGENCIA.includes(m) && deps.aoRecarregar) deps.aoRecarregar();
        if (MOTIVOS_OPCAO_RECUSADA.includes(m)) { btSim.disabled = false; btNao.disabled = false; }
        return;
      }
      card.classList.add('resolvida');
      statusEl.hidden = false;
      statusEl.textContent = opcao === 'permitir'
        ? (dados.estado === 'executado' ? 'Aprovado e executado.' : 'Aprovado — despachando execução remota.')
        : 'Operação negada.';
      if (deps.aoDecidir) deps.aoDecidir(dados);
    } catch (e) {
      statusEl.hidden = false;
      if (e instanceof ErroApi && e.status === 409 && e.codigo === 'servidor.conteudo_alterado_apos_pedido') {
        card.classList.add('resolvida');
        statusEl.textContent = 'Arquivo local alterado após a abertura do pedido (409). Operação abortada — solicite novo pedido.';
        return;
      }
      statusEl.textContent = mensagemAmigavel(e);
      btSim.disabled = false;
      btNao.disabled = false;
    }
  }

  const btSim = botao(nivel3 ? 'Permitir (Nível 3)' : 'Permitir', { classe: 'primario', 'data-acao': 'permitir' }, () => decidir('permitir', chavePermitir));
  const btNao = botao('Negar', { classe: 'perigo', 'data-acao': 'negar' }, () => decidir('negar', chaveNegar));
  const opcoesBox = h('div.srv-s24-acoes', btSim, btNao);

  limpar(card, cab, destino, metaAcao, pre, listaCam, ...alertas, opcoesBox, statusEl);
  return card;
}

export function podeGerirServidores() {
  return !ehSoApps() && souAdmin() && (!estado.eu || estado.eu.tipo_ator === 'pessoa');
}
