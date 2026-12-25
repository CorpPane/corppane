// Rotas de Servidores SSH do servidor simulado com a mesma conferência da S2-WIRE
// (servidores_rotas.rs): Idempotency-Key obrigatória, mesma chave com outro corpo = 409,
// e Nível 3 com o desafio pedido em POST /api/v1/auth/nivel3/desafios para a ação e o
// alvo exatos que a rota monta. Só para testes: um `fetch` falso, sem rede.

import { createHash } from 'node:crypto';

const CRITICOS = new Set(['producao', 'banco']);
const CAMPOS_PATCH_N3 = [
  'host', 'ambiente', 'usuario_remoto', 'usuario_restrito_ro', 'porta', 'transporte', 'bastion_id',
  'no_ponte_id', 'hostname_access', 'cf_access_token_cofre_id', 'permitir_destino_privado',
  'permitir_loopback', 'chave_cofre_id', 'chave_publica_openssh', 'tuneis_destinos_permitidos',
];

/** `json_canonico` do servidor: chaves ordenadas recursivamente, sem espaço. */
export function canonico(v) {
  if (Array.isArray(v)) return `[${v.map(canonico).join(',')}]`;
  if (v && typeof v === 'object') {
    return `{${Object.keys(v).sort().map((k) => `${JSON.stringify(k)}:${canonico(v[k])}`).join(',')}}`;
  }
  return JSON.stringify(v);
}
const sha = (t) => createHash('sha256').update(t).digest('hex');
/** `corpo_sha256_n3`: sha256 do corpo canônico sem `desafio_nivel3_id`. */
export function corpoSha256(corpo) {
  const { desafio_nivel3_id: _fora, ...resto } = corpo || {};
  return sha(canonico(resto));
}

function resposta(dados, status = 200) {
  return {
    ok: status >= 200 && status < 300,
    status,
    headers: { get: (k) => (k.toLowerCase() === 'content-type' ? 'application/json' : null) },
    async json() { return dados; },
  };
}
const erro = (status, codigo) => resposta({ ok: false, erro: { codigo, mensagem: codigo } }, status);

/**
 * As 12 rotas com Nível 3: ação, alvo (como o servidor monta) e quando exigem.
 * `ctx` = { corpo, srv, ids, query }.
 */
const ROTAS = [
  {
    nome: 'criar', metodo: 'POST', re: /^\/api\/v1\/servidores$/,
    acao: 'servidor.cadastrar',
    alvo: ({ corpo }) => ({ alvo: corpo.host, operacao: 'servidor.cadastrar' }),
    exige: ({ corpo }) => corpo.origem_chave === 'importada_cofre' || !!corpo.permitir_destino_privado
      || !!corpo.permitir_loopback || CRITICOS.has(corpo.ambiente) || !!corpo.cf_access_token_cofre_id,
  },
  {
    nome: 'testar_chave', metodo: 'POST', re: /^\/api\/v1\/servidores\/testar-chave$/,
    acao: 'servidor.testar_chave',
    alvo: ({ corpo }) => ({ alvo: corpo.host, operacao: 'servidor.testar_chave' }),
    exige: ({ corpo }) => !!corpo.permitir_destino_privado || !!corpo.permitir_loopback || !!corpo.cf_access_token_cofre_id,
  },
  {
    nome: 'importar_config', metodo: 'POST', re: /^\/api\/v1\/servidores\/importar-config-local$/,
    acao: 'servidor.importar_config',
    alvo: ({ corpo }) => ({ alvo: corpo.caminho_rel || 'config', operacao: 'servidor.importar_config' }),
    exige: () => true,
  },
  {
    nome: 'editar', metodo: 'PATCH', re: /^\/api\/v1\/servidores\/([^/]+)$/,
    acao: 'servidor.editar',
    alvo: ({ corpo, ids }) => ({ alvo: ids[0], operacao: 'servidor.editar', corpo_sha256: corpoSha256(corpo) }),
    // Como o Rust (`Option<Option<_>>` com `is_some()`): campo presente, mesmo `null`, exige.
    exige: ({ corpo }) => CAMPOS_PATCH_N3.some((k) => k in corpo),
  },
  {
    nome: 'remover', metodo: 'DELETE', re: /^\/api\/v1\/servidores\/([^/]+)$/,
    acao: 'servidor.remover',
    alvo: ({ ids }) => ({ alvo: ids[0], operacao: 'servidor.remover' }),
    exige: () => true,
  },
  {
    nome: 'confirmar_chave', metodo: 'POST', re: /^\/api\/v1\/servidores\/([^/]+)\/confirmar-chave$/,
    acao: 'servidor.confirmar_chave',
    alvo: ({ corpo, ids }) => ({ alvo: ids[0], operacao: 'servidor.confirmar_chave', impressao_digital_sha256: corpo.impressao_digital_sha256 }),
    exige: ({ srv }) => srv.estado_conexao === 'chave_alterada',
  },
  {
    nome: 'permissoes', metodo: 'PUT', re: /^\/api\/v1\/servidores\/([^/]+)\/permissoes$/,
    acao: 'servidor.permissoes',
    alvo: ({ corpo, ids }) => ({ alvo: ids[0], operacao: 'servidor.permissoes', corpo_sha256: corpoSha256(corpo) }),
    exige: ({ corpo, srv }) => [...(corpo.permissoes || []), ...(corpo.pessoas || [])].some((p) => p.nivel_permissao === 'operar'
      || (CRITICOS.has(srv.ambiente) && ['operar_com_aprovacao', 'operar'].includes(p.nivel_permissao))),
  },
  {
    nome: 'terminal', metodo: 'POST', re: /^\/api\/v1\/servidores\/([^/]+)\/terminais$/,
    acao: 'servidor.terminal',
    alvo: ({ corpo, ids }) => ({ alvo: ids[0], operacao: 'servidor.terminal', corpo_sha256: corpoSha256(corpo) }),
    exige: ({ srv }) => CRITICOS.has(srv.ambiente),
  },
  {
    nome: 'arquivos_enviar', metodo: 'POST', re: /^\/api\/v1\/servidores\/([^/]+)\/arquivos\/enviar$/, bruto: true,
    acao: 'servidor.arquivos_enviar',
    alvo: ({ ids, query }) => ({ alvo: ids[0], operacao: 'servidor.arquivos_enviar', caminho: query.get('caminho') }),
    exige: ({ srv }) => CRITICOS.has(srv.ambiente),
  },
  {
    nome: 'tarefa_parar', metodo: 'POST', re: /^\/api\/v1\/servidores\/([^/]+)\/tarefas\/([^/]+)\/parar$/,
    acao: 'servidor.tarefa_parar',
    alvo: ({ ids }) => ({ alvo: ids[0], operacao: 'servidor.tarefa_parar', tarefa_id: ids[1] }),
    exige: ({ srv }) => CRITICOS.has(srv.ambiente),
  },
  {
    nome: 'tunel_abrir', metodo: 'POST', re: /^\/api\/v1\/servidores\/([^/]+)\/tuneis$/,
    acao: 'servidor.tunel_abrir',
    alvo: ({ corpo, ids }) => ({ alvo: ids[0], operacao: 'servidor.tunel_abrir', destino: `${corpo.host_remoto}:${corpo.porta_remota}` }),
    exige: ({ srv }) => CRITICOS.has(srv.ambiente),
  },
  {
    nome: 's24_aprovar', metodo: 'POST', re: /^\/api\/v1\/permissoes\/([^/]+)\/responder$/, semServidor: true,
    acao: 'servidor.s24_aprovar',
    alvo: ({ ids }) => ({ alvo: ids[0], operacao: 'servidor.s24_aprovar' }),
    exige: ({ corpo, s24Nivel3 }) => s24Nivel3 && corpo.opcao === 'permitir',
  },
];
export const ROTAS_N3 = Object.freeze(ROTAS.map((r) => r.nome));

/**
 * Cria o simulado. `servidores`: { id: { ambiente, estado_conexao } }.
 * Devolve `fetch` e o registro do que chegou (`chamadas`, `desafios`, `atendidas`).
 */
export function criarSimuladoServidoresN3({ servidores = {}, s24Nivel3 = true, resultadoFecharTunel = 'fechado' } = {}) {
  const desafios = new Map(); // id -> { acao_codigo, alvo, usado, expirado }
  const idem = new Map(); // rota|chave -> { resumo, resposta }
  const chamadas = [];
  const atendidas = [];
  let seq = 0;
  let expirarProximos = 0;

  function emitirDesafio(corpo) {
    const chaves = Object.keys(corpo || {}).sort().join(',');
    if (chaves !== 'acao_codigo,alvo' && chaves !== 'acao_codigo') return erro(400, 'requisicao.campo_desconhecido');
    if (typeof corpo.acao_codigo !== 'string' || !corpo.acao_codigo) return erro(400, 'requisicao.invalida');
    const id = `dn3-${++seq}`;
    desafios.set(id, { acao_codigo: corpo.acao_codigo, alvo: corpo.alvo || {}, usado: false, expirado: expirarProximos > 0 });
    if (expirarProximos > 0) expirarProximos--;
    return resposta({ ok: true, desafio_id: id }, 201);
  }

  function conferirNivel3(rota, ctx, cab, corpo) {
    const doCab = cab['x-nucleo-desafio-n3'];
    const doCorpo = corpo && corpo.desafio_nivel3_id;
    if (doCab && doCorpo && doCab !== doCorpo) return erro(400, 'servidor.desafio_divergente');
    const id = doCab || doCorpo;
    if (!id) return erro(403, 'auth.nivel3_obrigatorio');
    const d = desafios.get(id);
    if (!d || d.usado || d.expirado) return erro(403, 'auth.desafio_expirado');
    if (d.acao_codigo !== rota.acao || canonico(d.alvo) !== canonico(rota.alvo(ctx))) {
      return erro(403, 'auth.desafio_acao_divergente');
    }
    d.usado = true;
    return null;
  }

  async function fetchFalso(url, init = {}) {
    const u = new URL(url, 'http://simulado.local');
    const metodo = (init.method || 'GET').toUpperCase();
    const cab = Object.fromEntries(Object.entries(init.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)]));
    const bruto = init.body === undefined ? '' : String(init.body);
    chamadas.push({ metodo, caminho: u.pathname, query: u.search, cab, corpo: bruto });

    if (metodo !== 'GET' && metodo !== 'HEAD') {
      if (cab['x-nucleo-acao'] === undefined) return erro(403, 'acesso.cabecalho_acao_obrigatorio');
      if (cab['x-nucleo-acao'] !== '1') return erro(403, 'acesso.cabecalho_acao_invalido');
    }

    if (metodo === 'POST' && u.pathname === '/api/v1/auth/nivel3/desafios') {
      return emitirDesafio(bruto ? JSON.parse(bruto) : {});
    }
    // DELETE de túnel: Idempotency-Key obrigatória; `resultado` é o fim real e
    // `encerrado` só é true quando o fim foi confirmado.
    const mt = metodo === 'DELETE' && u.pathname.match(/^\/api\/v1\/servidores\/([^/]+)\/tuneis\/([^/]+)$/);
    if (mt) {
      if (!cab['idempotency-key']) return erro(400, 'idempotencia.chave_obrigatoria');
      const resultado = sim.resultadoFecharTunel;
      atendidas.push({ rota: 'tunel_fechar', chave: cab['idempotency-key'] });
      return resposta({ ok: true, tunel_id: decodeURIComponent(mt[2]), estado: 'encerrado', resultado,
        encerrado: ['fechado', 'expirou', 'ja_encerrado'].includes(resultado) });
    }
    for (const rota of ROTAS) {
      if (rota.metodo !== metodo) continue;
      const m = u.pathname.match(rota.re);
      if (!m) continue;
      const ids = m.slice(1).map(decodeURIComponent);
      const srv = rota.semServidor ? {} : (servidores[ids[0]] || { ambiente: 'desenvolvimento', estado_conexao: 'online' });
      let corpo = {};
      if (!rota.bruto && bruto) {
        try { corpo = JSON.parse(bruto); } catch { return erro(400, 'requisicao.json_invalido'); }
      }
      const chave = cab['idempotency-key'];
      if (!chave) return erro(400, 'idempotencia.chave_obrigatoria');
      const marca = `${rota.nome}|${u.pathname}|${chave}`;
      const resumo = sha(`${u.search}\n${bruto}`);
      const guardada = idem.get(marca);
      if (guardada) {
        if (guardada.resumo !== resumo) return erro(409, 'idempotencia.corpo_divergente');
        return resposta(guardada.dados, guardada.status);
      }
      const ctx = { corpo, srv, ids, query: u.searchParams, s24Nivel3 };
      if (rota.exige(ctx)) {
        const recusa = conferirNivel3(rota, ctx, cab, corpo);
        if (recusa) return recusa;
      }
      const dados = { ok: true, rota: rota.nome, id: ids[0] || null, servidor: { id: ids[0] || 's-novo' } };
      const status = rota.nome === 'criar' ? 201 : 200;
      idem.set(marca, { resumo, dados, status }); // como com_idempotencia: só 2xx fica guardado
      atendidas.push({ rota: rota.nome, chave });
      return resposta(dados, status);
    }
    return resposta({ ok: true });
  }

  const sim = {
    resultadoFecharTunel,
    fetch: fetchFalso,
    chamadas,
    atendidas,
    desafios,
    /** O(s) próximo(s) desafio(s) emitido(s) já nasce(m) vencido(s). */
    expirarProximos(n = 1) { expirarProximos = n; },
    /** Para o hook `pedirDesafioN3` do cliente: emite pelo mesmo caminho da rota real. */
    async pedirDesafio(acao_codigo, alvo) {
      const r = emitirDesafio({ acao_codigo, alvo });
      const d = await r.json();
      if (!r.ok) throw new Error(d.erro.codigo);
      return d.desafio_id;
    },
  };
  return sim;
}
