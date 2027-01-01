// N3-A · servidor simulado estendido: embrulha o servidor-simulado/servidor.mjs e acrescenta as
// rotas que a tela N3-A consome e o simulado ainda não tem (ver ROTAS-FALTANDO-N3A.md):
// uploads retomáveis, ditado, Por ti (dúvidas/avisos/envios), conta da conversa, pergunta
// estruturada, fila promover, processos de 2º plano, cofre de chaves, agendados, espaços, push,
// prompts/skills e o service worker versionado (/ativos/<hex>/js/lazy/n3a-sw.js, com
// Service-Worker-Allowed: /). O resto segue para o simulado original.
// Só para teste local (127.0.0.1); nada aqui fala com serviço de fora.

import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes, createHash } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { criarServidor } from './servidor-simulado/servidor.mjs';
import { criarEstadoIncremental } from './servidor-simulado/orq-estado.mjs';
import { conferirCorpo, cabecalhosObrigatorios } from './n3a-contrato.mjs';

const AQUI = dirname(fileURLToPath(import.meta.url));
const WEB = join(AQUI, '..', 'crates', 'servico', 'web');
const FATIA = 8 * 1024 * 1024;

export function criarServidorN3a(opcoes = {}) {
  const sim = criarServidor(opcoes);
  const original = sim.servidor.listeners('request')[0];
  sim.servidor.removeAllListeners('request');
  let alvo = '';
  const registro = []; // { metodo, caminho, corpo } das rotas N3-A (para as asserções do e2e)
  const id = (p) => `${p}-${randomBytes(5).toString('hex')}`;

  const estado = {
    uploads: new Map(),
    duvidas: [
      { id: 'd1', titulo: 'Qual pasta de destino?', pergunta: 'Salvo o relatório em relatorios/ ou em docs/?', agente: 'claude', sessao: null, criada_em: new Date().toISOString(), respondida: false },
    ],
    avisos: [
      {
        id: 'a1',
        ref: 'a1'.repeat(16),
        titulo: 'Rotina noturna terminou',
        detalhe: 'Backup diário concluído sem erros.',
        gravidade: 'info',
        categoria: 'aviso',
        origem_tipo: 'rotina',
        origem_id: 'rot-noturna',
        rota_destino: '/agenda/rotinas/rot-noturna',
        area_id: null,
        ocorrencias: 1,
        lido: false,
        lido_em: null,
        sinais_texto: [],
        criado_em: Math.floor(Date.now() / 1000) - 120,
        atualizado_em: Math.floor(Date.now() / 1000) - 120,
      },
      {
        id: 'a2',
        ref: 'a2'.repeat(16),
        titulo: 'Conta perto do limite',
        detalhe: '85% da janela de 5 h usada. Revise as conversas ativas ou troque para a conta reserva antes de abrir novas frentes pesadas para evitar pausas no meio do turno.',
        gravidade: 'atencao',
        categoria: 'cota',
        origem_tipo: 'sistema',
        origem_id: 'limites',
        rota_destino: '/config/agentes',
        area_id: null,
        ocorrencias: 2,
        lido: false,
        lido_em: null,
        sinais_texto: [],
        criado_em: Math.floor(Date.now() / 1000) - 60,
        atualizado_em: Math.floor(Date.now() / 1000) - 60,
      },
    ],
    envios: [
      { id: 'e1', titulo: 'Responder e-mail do fornecedor', canal: 'email', destino: 'fornecedor@exemplo.invalid', previa: 'Olá! Confirmamos o pedido 1234 para sexta.', situacao: 'pendente', criado_em: new Date().toISOString() },
    ],
    rotinasPendentes: [],
    rotinasTeto: null,
    rotinasTotalPendentes: null,
    espacos: [],
    inscricoes: [],
    // M1-WIRE-2a/2b
    vapidLigado: true,
    preferencias: null, // null = padrão do servidor (tudo ligado, sem silêncio)
    leituras: new Map(), // `${tipo}:${id}` → seq
    outbox: [], // { seq, nome, envelope, criado_em } da própria pessoa (delta)
    midias: new Map(), // midia_id → { bytes, mime, nome, etag }
    midiaComConta: true, // false: concluir devolve midia_id null (conta sem auth_contas)
    // falhas injetadas pelos testes (POST /_n3a/falhas): consumidas uma por pedido
    falhas: { patch: [], midia: [], delta: [], retomar: [] },
    retomarAtrasoMs: 0, // Fatia R: segura o POST do retomar (teste do botão desabilitado)
    // : segura o POST /api/v1/leituras ANTES de conferir a sessão (como um servidor sob carga que
    // atende o sair primeiro); soltar depois do sair faz a leitura voltar 401 se o navegador ainda esperar.
    segurarLeituras: false,
    leiturasSeguras: [], // resolvedores dos pedidos segurados
    contas: new Map(), // sessao → { conta, etag }
    sobraContador: 0, // o servidor soma e subtrai o contador de não lidos sem recontar: sobra antiga fica para sempre
    versaoAtivosOverride: null, // teste P0-2: simula servidor reiniciado com versao_ativos nova
    caixaOrq: null, // cenário opt-in para paridade da Caixa (POST /_n3a/caixa-orq)
  };

  async function eu(req) {
    if (!alvo) return null;
    const cab = {};
    if (req.headers.cookie) cab.cookie = req.headers.cookie;
    if (req.headers.authorization) cab.authorization = req.headers.authorization;
    if (!cab.cookie && !cab.authorization) return null;
    try {
      const r = await fetch(`${alvo}/api/v1/sessao-web/atual`, { headers: cab });
      if (r.ok) return await r.json();
      const r2 = await fetch(`${alvo}/api/v1/eu`, { headers: cab });
      return r2.ok ? await r2.json() : null;
    } catch {
      return null;
    }
  }

  const lerCorpo = (req, max = 16 * 1024 * 1024) => new Promise((ok, falha) => {
    const partes = [];
    let n = 0;
    req.on('data', (c) => {
      n += c.length;
      if (n > max) {
        falha(new Error('grande'));
        req.destroy();
      } else partes.push(c);
    });
    req.on('end', () => ok(Buffer.concat(partes)));
    req.on('error', falha);
  });
  const json = (res, st, obj, cab = {}) => {
    const b = Buffer.from(JSON.stringify(obj));
    res.writeHead(st, { 'Content-Type': 'application/json; charset=utf-8', 'Content-Length': b.length, 'Cache-Control': 'no-store', ...cab });
    res.end(b);
  };
  // formato único S-44 (components/schemas/Erro)
  const erro = (res, st, codigo, mensagem, detalhes, cab = {}) => json(res, st, { ok: false, erro: { codigo, mensagem, pode_repetir: st >= 500 || st === 429, ...(detalhes ? { detalhes } : {}) } }, cab);
  const seqAtual = () => Math.max(0, (sim.mundo && sim.mundo.proximoId ? sim.mundo.proximoId : 1) - 1);
  const novoSeq = () => (sim.mundo && sim.mundo.proximoId ? sim.mundo.proximoId++ : seqAtual() + 1);
  const hex32 = () => randomBytes(16).toString('hex');
  /** Confere X-Nucleo-Acao e o corpo JSON contra o esquema; responde 403/400 e devolve false se recusou. */
  function contrato(req, res, metodo, modelo, corpo) {
    const obrig = cabecalhosObrigatorios(metodo, modelo);
    if (obrig.includes('x-nucleo-acao') && req.headers['x-nucleo-acao'] !== '1') {
      erro(res, 403, req.headers['x-nucleo-acao'] === undefined ? 'acesso.cabecalho_acao_ausente' : 'acesso.cabecalho_acao_invalido', 'Ação humana sem X-Nucleo-Acao: 1.');
      return false;
    }
    if (corpo === undefined) return true;
    const errs = conferirCorpo(metodo, modelo, corpo);
    if (errs.length) {
      registro.push({ metodo, caminho: modelo, recusado: errs });
      erro(res, 400, 'contrato.campo_invalido', 'Corpo fora do contrato.', { erros: errs });
      return false;
    }
    return true;
  }
  const lerJson = (corpo) => {
    try {
      return corpo.length ? JSON.parse(corpo.toString()) : null;
    } catch {
      return Symbol.for('invalido');
    }
  };
  const evento = (sessao, nome, dados) => fetch(`${alvo}/_sim/evento`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ sessao, nome, dados }) }).catch(() => null);

  const rotas = [];
  const rota = (metodo, re, fn) => rotas.push({ metodo, re: new RegExp(`^${re}$`), fn });

  // ---------- Fatia R · coordenação (fluxo.coordenacao + retomar) ----------
  /** ItemEstadoSaida (crates/regras/src/regras.rs) com FluxoItem mínimo; `coordenacao` como veio. */
  function itemOrq(p) {
    const fluxo = {
      fase: 'trabalhando', adiado: false, motivo_adiado: '', motivo_parou: '', problema: false, conferir: false,
      entregando_travado: false, retomada: null, etapas: [], ativos: [], modelo_atual: '', situacao: 'trabalhando',
      espera: '', ultima_resposta: '', rodando: 0, trocas: [], coordenacao: null,
      ...(p && p.fluxo),
    };
    return {
      id: 1, origem: 'caixa', texto: 'Pedido', estado: 'entregue', destino: null, conversa_id: null, conversa_titulo: null,
      area: 'trabalho', motivo: '', quem: '', modelo_tarefa: '', esforco_tarefa: '', erro: '',
      ...p,
      fluxo,
    };
  }
  // POST /api/orq/itens/{id}/retomar (nucleo_rotas_no.rs retomada_manual): { novaConversa: true } passa o bastão.
  rota('POST', '/api/orq/itens/([0-9]+)/retomar', async (req, res, [id], corpo) => {
    if (req.headers['x-nucleo-acao'] !== '1') return erro(res, 403, 'acesso.cabecalho_acao_ausente', 'Ação humana sem X-Nucleo-Acao: 1.');
    const b = lerJson(corpo);
    if (b === Symbol.for('invalido') || (b !== null && (typeof b !== 'object' || Array.isArray(b)))) return erro(res, 400, 'pedido.invalido', 'JSON inválido.');
    if (estado.retomarAtrasoMs) await new Promise((ok) => setTimeout(ok, estado.retomarAtrasoMs));
    const f = estado.falhas.retomar.shift();
    if (f) return erro(res, f.status || 500, f.codigo || 'servidor.interno', f.mensagem || 'Falha interna do servidor.');
    let item = null;
    for (const d of sim.mundo.orqPorArea.values()) item = item || (Array.isArray(d.itens) ? d.itens.find((x) => String(x.id) === id) : null);
    if (!item) return erro(res, 404, 'recurso.nao_encontrado', 'Item não encontrado.');
    if (!(b && (b.novaConversa === true || b.nova_conversa === true))) return json(res, 200, { ok: true, modo: 'retomada', item_id: Number(id) });
    if (!item.conversa_id) return erro(res, 409, 'recurso.conflito', 'Este item ainda não tem conversa.');
    const antiga = item.conversa_id;
    const sucessora = antiga + 1000;
    const c = item.fluxo.coordenacao || {};
    item.conversa_id = sucessora;
    item.fluxo.coordenacao = { ...c, maeComErro: false, recuperadaDeId: antiga, recuperacaoEstado: 'ok', motivoMae: null, motivoAcao: undefined };
    return json(res, 200, {
      ok: true, modo: 'nova_conversa', novaConversa: true, conversaId: sucessora, recuperadaDeId: antiga,
      jaSubstituida: false, retornosEntregues: c.retornosPendentes || 0, delegadosAtivos: c.delegadosAtivos || 0,
    });
  });

  // ---------- uploads retomáveis (CM-32/C5-11, M1-WIRE-2b) ----------
  rota('POST', '/api/v1/uploads', async (req, res, m, corpo) => {
    const b = lerJson(corpo);
    if (!contrato(req, res, 'POST', '/api/v1/uploads', b && typeof b === 'object' ? b : {})) return;
    if (!(b.tamanho_bytes >= 1) || b.tamanho_bytes > 100 * 1024 * 1024) return erro(res, 400, 'contrato.campo_invalido', 'tamanho_bytes');
    const u = { upload_id: hex32(), total: b.tamanho_bytes, offset: 0, nome: b.nome, mime: b.mime, destino: b.destino, area_id: b.area_id || null, partes: [] };
    estado.uploads.set(u.upload_id, u);
    return json(res, 201, { ok: true, upload_id: u.upload_id, offset: 0, tamanho_fatia_max: FATIA });
  });
  const uploadVivo = (up) => {
    const u = estado.uploads.get(up);
    // quem saiu da área no meio do envio: o mesmo 404 de upload inexistente
    return u && !(u.area_id && estado.areasSaidas && estado.areasSaidas.has(u.area_id)) ? u : null;
  };
  rota('HEAD', '/api/v1/uploads/([^/]+)', async (req, res, [up]) => {
    const u = uploadVivo(up);
    if (!u) {
      res.writeHead(404, { 'Cache-Control': 'no-store' });
      return res.end();
    }
    res.writeHead(204, { 'Upload-Offset': String(u.offset), 'Upload-Length': String(u.total), 'Cache-Control': 'no-store' });
    res.end();
  });
  rota('PATCH', '/api/v1/uploads/([^/]+)', async (req, res, [up], corpo) => {
    if (!contrato(req, res, 'PATCH', '/api/v1/uploads/{id}')) return;
    const u = uploadVivo(up);
    if (!u) return erro(res, 404, 'upload.nao_encontrado', 'Upload não encontrado.');
    const cl = req.headers['content-length'];
    if (cl === undefined || !/^\d+$/.test(cl)) return erro(res, 411, 'upload.tamanho_obrigatorio', 'PATCH de upload exige Content-Length.');
    if (!/^\d+$/.test(String(req.headers['upload-offset'] || ''))) return erro(res, 400, 'upload.offset_invalido', 'Upload-Offset ausente ou inválido.');
    const off = Number(req.headers['upload-offset']);
    if (off !== u.offset) return erro(res, 409, 'upload.offset_divergente', 'Upload-Offset não coincide com o deslocamento atual no servidor.', { offset_atual: u.offset });
    if (String(req.headers['content-type'] || '').split(';')[0].trim().toLowerCase() !== 'application/offset+octet-stream') return erro(res, 415, 'upload.content_type_invalido', 'PATCH de upload exige Content-Type: application/offset+octet-stream.');
    if (Number(cl) === 0) return erro(res, 400, 'upload.fatia_vazia', 'Fatia vazia.');
    if (Number(cl) > FATIA || off + Number(cl) > u.total) return erro(res, 413, 'upload.tamanho_excedido', 'Fatia acima de 8 MiB ou além do tamanho declarado.');
    const falha = estado.falhas.patch.shift();
    if (falha === 'disco_cheio') return erro(res, 507, 'upload.disco_cheio', 'Sem espaço em disco para esta fatia agora.');
    if (falha === 'tamanho_divergente' || corpo.length !== Number(cl)) return erro(res, 400, 'upload.tamanho_divergente', 'Corpo de tamanho diferente do Content-Length.');
    u.partes.push(corpo);
    u.offset += corpo.length;
    if (falha === 'repetida') {
      // a fatia entrou, mas o cliente "não viu": o servidor responde como à fatia repetida
      return erro(res, 409, 'upload.offset_divergente', 'Upload-Offset não coincide com o deslocamento atual no servidor.', { offset_atual: u.offset });
    }
    if (falha === 'saiu_da_area') {
      estado.areasSaidas ||= new Set();
      if (u.area_id) estado.areasSaidas.add(u.area_id);
    }
    res.writeHead(204, { 'Upload-Offset': String(u.offset), 'Cache-Control': 'no-store' });
    res.end();
  });
  rota('POST', '/api/v1/uploads/([^/]+)/concluir', async (req, res, [up]) => {
    if (!contrato(req, res, 'POST', '/api/v1/uploads/{id}/concluir')) return;
    const u = uploadVivo(up);
    if (!u) return erro(res, 404, 'upload.nao_encontrado', 'Upload não encontrado.');
    if (u.offset !== u.total) return erro(res, 409, 'upload.incompleto', 'Upload ainda não recebeu todos os bytes declarados.', { offset_atual: u.offset, tamanho_bytes: u.total });
    const bytes = Buffer.concat(u.partes);
    const sha256 = createHash('sha256').update(bytes).digest('hex');
    const midia = estado.midiaComConta ? u.upload_id : null;
    if (midia) estado.midias.set(midia, { bytes, mime: u.mime, nome: u.nome, etag: `"${sha256.slice(0, 32)}"` });
    return json(res, 200, { ok: true, anexo_id: `anx-${u.upload_id}`, upload_id: u.upload_id, midia_id: midia, destino: u.destino, nome: u.nome, tamanho_bytes: u.total, mime: u.mime, sha256 });
  });
  rota('DELETE', '/api/v1/uploads/([^/]+)', async (req, res, [up]) => {
    if (!contrato(req, res, 'DELETE', '/api/v1/uploads/{id}')) return;
    if (!estado.uploads.delete(up)) return erro(res, 404, 'upload.nao_encontrado', 'Upload não encontrado.');
    res.writeHead(204, { 'Cache-Control': 'no-store' });
    res.end();
  });

  // ---------- mídias (M1-WIRE-2b, CM-34): Range, ETag, 404 único ----------
  const midia404 = (res, head) => {
    if (head) {
      res.writeHead(404, { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end();
    }
    return erro(res, 404, 'midia.nao_encontrada', 'Mídia não encontrada.');
  };
  const servirMidia = async (req, res, [mid]) => {
    const head = req.method === 'HEAD';
    if (!/^[0-9a-f]{32}$/.test(mid)) return midia404(res, head);
    const falha = estado.falhas.midia.shift();
    if (falha === 'ocupado') return erro(res, 503, 'midia.ocupado', 'Muitas leituras ao mesmo tempo.', null, { 'Retry-After': '1' });
    const m = estado.midias.get(mid);
    if (!m) return midia404(res, head);
    const inline = /^(image|audio|video)\//.test(m.mime || '') && !/svg/i.test(m.mime || '');
    const base = {
      ETag: m.etag, 'Accept-Ranges': 'bytes', 'Cache-Control': 'private, no-cache', 'X-Content-Type-Options': 'nosniff',
      'Content-Type': m.mime || 'application/octet-stream',
      'Content-Disposition': `${inline ? 'inline' : 'attachment'}; filename="${String(m.nome || 'arquivo').replace(/[^\w.-]/g, '_')}"`,
      'Content-Security-Policy': "default-src 'none'; sandbox",
    };
    if (req.headers['if-none-match'] === m.etag) {
      res.writeHead(304, base);
      return res.end();
    }
    const total = m.bytes.length;
    const range = req.headers.range;
    const usarRange = range && (!req.headers['if-range'] || req.headers['if-range'] === m.etag);
    if (usarRange) {
      const r = /^bytes=(\d*)-(\d*)$/.exec(range);
      let ini;
      let fim;
      if (r && (r[1] || r[2])) {
        if (r[1]) {
          ini = Number(r[1]);
          fim = r[2] ? Math.min(Number(r[2]), total - 1) : total - 1;
        } else {
          ini = Math.max(0, total - Number(r[2]));
          fim = total - 1;
        }
      }
      if (ini === undefined || ini > fim || ini >= total) {
        res.writeHead(416, { 'Content-Range': `bytes */${total}`, 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store' });
        return res.end(head ? undefined : JSON.stringify({ ok: false, erro: { codigo: 'midia.faixa_invalida', mensagem: 'Faixa inválida.', pode_repetir: false } }));
      }
      res.writeHead(206, { ...base, 'Content-Range': `bytes ${ini}-${fim}/${total}`, 'Content-Length': fim - ini + 1 });
      return res.end(head ? undefined : m.bytes.subarray(ini, fim + 1));
    }
    res.writeHead(200, { ...base, 'Content-Length': total });
    return res.end(head ? undefined : m.bytes);
  };
  rota('GET', '/api/v1/midias/([^/]+)', servirMidia);
  rota('HEAD', '/api/v1/midias/([^/]+)', servirMidia);

  // ---------- ditado (local no servidor do Orquestrador) ----------
  rota('POST', '/api/v1/ditado/transcrever', async (req, res, m, corpo) => {
    if (corpo.length > 15 * 1024 * 1024) return erro(res, 413, 'ditado.grande_demais', '15 MiB');
    return json(res, 200, { texto: 'texto ditado de teste', duracao_ms: 2100, motor_usado: 'local' });
  });

  // ---------- Por ti ----------
  const agoraS = () => Math.floor(Date.now() / 1000);
  const normalizarAvisoSim = (a, idx = 0) => {
    const tPadrao = agoraS() - idx;
    const criado = Number.isFinite(Number(a.criado_em)) ? Math.floor(Number(a.criado_em)) : tPadrao;
    const atualizado = Number.isFinite(Number(a.atualizado_em)) ? Math.floor(Number(a.atualizado_em)) : criado;
    const lidoEm = a.lido_em !== undefined && a.lido_em !== null
      ? (Number.isFinite(Number(a.lido_em)) ? Math.floor(Number(a.lido_em)) : agoraS())
      : (a.lido ? atualizado : null);
    return {
      id: String(a.id || `av-${idx + 1}`),
      ref: typeof a.ref === 'string' && a.ref ? a.ref : hex32(),
      titulo: String(a.titulo || 'Aviso'),
      detalhe: String(a.detalhe ?? a.texto ?? ''),
      gravidade: ['critico', 'atencao', 'info'].includes(a.gravidade) ? a.gravidade : (a.nivel === 'alerta' ? 'atencao' : 'info'),
      categoria: String(a.categoria || 'aviso'),
      origem_tipo: String(a.origem_tipo || 'sistema'),
      origem_id: String(a.origem_id || ''),
      rota_destino: typeof a.rota_destino === 'string' ? a.rota_destino : '',
      area_id: a.area_id ?? null,
      ocorrencias: Number.isInteger(a.ocorrencias) && a.ocorrencias > 0 ? a.ocorrencias : 1,
      lido: lidoEm !== null,
      lido_em: lidoEm,
      sinais_texto: Array.isArray(a.sinais_texto) ? a.sinais_texto : [],
      criado_em: criado,
      atualizado_em: atualizado,
    };
  };
  const contadoresAvisos = () => {
    const naoLidos = estado.avisos.filter((a) => !a.lido && a.lido_em === null);
    return {
      nao_lidos_total: naoLidos.length + estado.sobraContador,
      nao_lidos_rotinas: naoLidos.filter((a) => a.origem_tipo === 'rotina' || a.origem_tipo === 'script').length,
      nao_lidos_criticos: naoLidos.filter((a) => a.gravidade === 'critico').length,
      atualizado_em: agoraS(),
    };
  };
  const codificarCursorAviso = (atualizadoEm, avisoId) => Buffer.from(`${atualizadoEm}:${avisoId}`, 'utf8').toString('hex');
  const decodificarCursorAviso = (c) => {
    if (typeof c !== 'string' || c.length < 4 || c.length > 170 || c.length % 2 !== 0 || !/^[0-9a-f]+$/.test(c)) return null;
    const txt = Buffer.from(c, 'hex').toString('utf8');
    const i = txt.indexOf(':');
    if (i <= 0) return null;
    const t = Number(txt.slice(0, i));
    const aid = txt.slice(i + 1);
    if (!Number.isInteger(t) || t < 0 || !aid) return null;
    return [t, aid];
  };
  const FILTROS_POR_TI = new Set(['todos', 'nao_lidos', 'precisa_de_ti', 'pessoas', 'rotinas']);

  rota('GET', '/api/v1/por-ti/duvidas', async (req, res) => json(res, 200, { duvidas: estado.duvidas }));
  rota('GET', '/api/v1/por-ti/avisos', async (req, res, _m, _c, quem) => {
    const q = new URL(req.url, 'http://x').searchParams;
    // como c6_avisos.rs: sem `filtro` vale `todos`; `area` é opcional e, quando vem, só passa aviso DAQUELA
    // área (aviso sem área — segurança, sistema, agenda, app — fica de fora, igual ao SQL do servidor)
    const filtroBruto = (q.get('filtro') || '').trim();
    const filtro = filtroBruto || 'todos';
    if (!FILTROS_POR_TI.has(filtro)) return erro(res, 400, 'pedido.invalido', 'filtro deve ser todos, nao_lidos, precisa_de_ti, pessoas ou rotinas.');
    const area = (q.get('area') || '').trim() || null;
    if (area && !/^[A-Za-z0-9_-]{1,64}$/.test(area)) return erro(res, 400, 'pedido.invalido', 'area inválida.');
    const limBruto = (q.get('limite') || '').trim();
    let limite = 50;
    if (limBruto) {
      if (!/^\d+$/.test(limBruto)) return erro(res, 400, 'pedido.invalido', 'limite inválido.');
      limite = Math.max(1, Math.min(200, Number(limBruto)));
    }
    const cursorBruto = (q.get('cursor') || '').trim();
    let cursor = null;
    if (cursorBruto) {
      cursor = decodificarCursorAviso(cursorBruto);
      if (!cursor) return erro(res, 400, 'pedido.invalido', 'cursor inválido.');
    }
    const soApps = quem && quem.escopo_acesso === 'so_apps';
    const filtrados = estado.avisos
      .filter((a) => {
        if (soApps && !['app', 'sistema', 'seguranca'].includes(a.origem_tipo)) return false;
        if (area && a.area_id !== area) return false;
        if (filtro === 'nao_lidos') return !a.lido && a.lido_em === null;
        if (filtro === 'precisa_de_ti') return !a.lido && a.lido_em === null && (a.gravidade === 'atencao' || a.gravidade === 'critico');
        if (filtro === 'pessoas') return a.origem_tipo === 'pessoa';
        if (filtro === 'rotinas') return a.origem_tipo === 'rotina' || a.origem_tipo === 'script';
        return true;
      })
      .sort((a, b) => (b.atualizado_em - a.atualizado_em) || (a.id < b.id ? 1 : a.id > b.id ? -1 : 0))
      .filter((a) => !cursor || a.atualizado_em < cursor[0] || (a.atualizado_em === cursor[0] && a.id < cursor[1]));
    const temMais = filtrados.length > limite;
    const pagina = temMais ? filtrados.slice(0, limite) : filtrados;
    const ultimo = pagina[pagina.length - 1];
    return json(res, 200, {
      ok: true,
      itens: pagina,
      contadores: contadoresAvisos(),
      proximo_cursor: temMais && ultimo ? codificarCursorAviso(ultimo.atualizado_em, ultimo.id) : null,
    });
  });
  rota('GET', '/api/v1/por-ti/envios', async (req, res) => {
    const rotinas = Array.isArray(estado.rotinasPendentes) ? estado.rotinasPendentes : [];
    const total = Number.isFinite(estado.rotinasTotalPendentes) ? estado.rotinasTotalPendentes : rotinas.length;
    return json(res, 200, {
      ok: true,
      envios: estado.envios,
      rotinas,
      rotinas_teto: estado.rotinasTeto ?? null,
      rotinas_total_pendentes: total,
    });
  });
  rota('POST', '/api/v1/servidores/pedidos/limpar-antigos', async (req, res, _m, corpo) => {
    const b = lerJson(corpo) || {};
    const dryRun = Boolean(b.dry_run);
    const todos = Boolean(b.todos);
    const horas = todos ? 0 : (Number.isFinite(Number(b.min_idade_horas)) ? Number(b.min_idade_horas) : 24);
    const agoraS = Math.floor(Date.now() / 1000);
    const corteS = todos ? null : agoraS - horas * 3600;
    const sshPend = (estado.envios || []).filter((e) => e && e.canal === 'servidor_ssh' && (!e.situacao || e.situacao === 'pendente'));
    const filtradosArea = b.area ? sshPend.filter((e) => !e.area || e.area === b.area) : sshPend;
    const alvos = filtradosArea.filter((e) => {
      if (b.servidor_id && e.servidor_id !== b.servidor_id) return false;
      if (corteS === null) return true;
      const cr = Number(e.criado_em) || 0;
      const crS = cr > 1e11 ? Math.floor(cr / 1000) : cr;
      return crS <= corteS;
    });
    const porSrv = new Map();
    for (const e of alvos) {
      const k = e.servidor_id || e.destino || 'srv';
      const cur = porSrv.get(k) || { servidor_id: k, slug: e.servidor_slug || e.destino || k, quantidade: 0 };
      cur.quantidade += 1;
      porSrv.set(k, cur);
    }
    if (!dryRun && alvos.length) {
      const ids = new Set(alvos.map((e) => String(e.id)));
      estado.envios = (estado.envios || []).filter((e) => !ids.has(String(e.id)));
    }
    return json(res, 200, {
      ok: true,
      dry_run: dryRun,
      removidos: alvos.length,
      expirados_saneados: 0,
      total_pendentes_antes: filtradosArea.length,
      min_idade_horas: horas,
      todos,
      por_servidor: [...porSrv.values()],
    });
  });
  rota('POST', '/api/orq/rotinas-so/([^/]+)/(aprovar|recusar)', async (req, res, [id, acao], corpo) => {
    const b = lerJson(corpo) || {};
    const idx = estado.rotinasPendentes.findIndex((r) => String(r.id) === String(id));
    if (idx < 0) return erro(res, 404, 'recurso.nao_encontrado', 'Rotina não encontrada.');
    const r = estado.rotinasPendentes[idx];
    if (b.esperado_atualizado_em != null && r.atualizado_em != null && Number(b.esperado_atualizado_em) !== Number(r.atualizado_em)) {
      return erro(res, 409, 'conflito', 'Esta rotina mudou enquanto tu olhava. Confira os novos detalhes antes de aprovar.');
    }
    estado.rotinasPendentes.splice(idx, 1);
    if (Number.isFinite(estado.rotinasTotalPendentes) && estado.rotinasTotalPendentes > 0) {
      estado.rotinasTotalPendentes -= 1;
    }
    if (acao === 'aprovar') {
      return json(res, 200, { ok: true, ligada: b.ligar !== false, proxima_em: Date.now() + 3600000 });
    }
    return json(res, 200, { ok: true, acao: 'proposta_removida' });
  });
  rota('POST', '/api/v1/por-ti/duvidas/([^/]+)/responder', async (req, res, [d]) => {
    const x = estado.duvidas.find((y) => y.id === d);
    if (!x) return erro(res, 404, 'recurso.nao_encontrado', 'dúvida');
    if (x.respondida) return erro(res, 409, 'duvida.ja_respondida', 'Já respondida.');
    x.respondida = true;
    return json(res, 200, { duvida: x });
  });
  // CADERNO-6 C6-18: marcar-lidos (conta completa) e /leituras (so_apps ou aparelho de leitura)
  rota('POST', '/api/v1/por-ti/avisos/marcar-lidos', async (req, res, m, corpo, quem) => {
    if (quem && quem.escopo_acesso === 'so_apps') return erro(res, 403, 'acesso.escopo', 'Use /api/v1/leituras.');
    const b = lerJson(corpo);
    // como c6_avisos.rs (CorpoMarcarLidos, deny_unknown_fields): só `ids` (lista de texto) ou `filtro` (texto)
    if (!b || typeof b !== 'object' || Array.isArray(b) || Object.keys(b).some((k) => k !== 'ids' && k !== 'filtro')) return erro(res, 400, 'pedido.invalido', 'Corpo inválido.');
    const temIds = b.ids !== undefined && b.ids !== null;
    const temFiltro = b.filtro !== undefined && b.filtro !== null;
    if (temIds && (!Array.isArray(b.ids) || b.ids.some((i) => typeof i !== 'string'))) return erro(res, 400, 'pedido.invalido', 'Corpo inválido.');
    if (temFiltro && typeof b.filtro !== 'string') return erro(res, 400, 'pedido.invalido', 'Corpo inválido.');
    if (temIds && temFiltro) return erro(res, 400, 'pedido.invalido', 'Use ids ou filtro, não os dois.');
    const agora = agoraS();
    let marcados = 0;
    // marcar como lido também mexe em `atualizado_em` no servidor (o aviso sobe na ordem da lista)
    const marcar = (a) => {
      a.lido = true;
      a.lido_em = agora;
      a.atualizado_em = agora;
      marcados++;
    };
    if (temIds) {
      if (!b.ids.length || b.ids.length > 200) return erro(res, 400, 'pedido.invalido', 'ids deve ter de 1 a 200 itens.');
      if (!b.ids.every((i) => /^[A-Za-z0-9_-]{1,64}$/.test(i))) return erro(res, 400, 'pedido.invalido', 'ids contém identificador inválido.');
      const alvos = new Set(b.ids);
      for (const a of estado.avisos) if (alvos.has(String(a.id)) && !a.lido) marcar(a);
    } else {
      const f = (temFiltro ? b.filtro.trim() : '') || 'todos';
      if (!FILTROS_POR_TI.has(f)) return erro(res, 400, 'pedido.invalido', 'filtro deve ser todos, nao_lidos, precisa_de_ti, pessoas ou rotinas.');
      for (const a of estado.avisos) {
        if (a.lido) continue;
        if (f === 'precisa_de_ti' && a.gravidade !== 'atencao' && a.gravidade !== 'critico') continue;
        if (f === 'pessoas' && a.origem_tipo !== 'pessoa') continue;
        if (f === 'rotinas' && a.origem_tipo !== 'rotina' && a.origem_tipo !== 'script') continue;
        marcar(a);
      }
    }
    return json(res, 200, { ok: true, marcados, contadores: contadoresAvisos() });
  });
  // POST /api/v1/leituras (Z9 + M1-WIRE-2a): aviso → C6; os outros tipos com lido_ate g1:<n> obrigatório
  rota('POST', '/api/v1/leituras', async (req, res, m, corpo) => {
    const b = lerJson(corpo);
    if (!contrato(req, res, 'POST', '/api/v1/leituras', b && typeof b === 'object' ? b : {})) return;
    if (!['aviso', 'sessao', 'conversa', 'duvida', 'entrega', 'permissao'].includes(b.recurso_tipo)) return erro(res, 400, 'pedido.invalido', 'recurso_tipo deve ser aviso, sessao, conversa, duvida, entrega ou permissao.');
    if (!/^[A-Za-z0-9_.:-]{1,128}$/.test(b.recurso_id)) return erro(res, 400, 'pedido.invalido', 'recurso_id inválido.');
    if (b.recurso_tipo === 'aviso') {
      const a = estado.avisos.find((x) => x.id === b.recurso_id);
      if (!a) return erro(res, 404, 'aviso.nao_encontrado', 'Aviso não encontrado.');
      const novo = !a.lido;
      if (novo) {
        a.lido = true;
        a.lido_em = agoraS();
        a.atualizado_em = a.lido_em;
      }
      return json(res, 200, { ok: true, recurso_tipo: 'aviso', recurso_id: b.recurso_id, marcado: novo, contadores: contadoresAvisos() });
    }
    const mm = /^g1:(\d+)$/.exec(typeof b.lido_ate === 'string' ? b.lido_ate : '');
    if (!mm) return erro(res, 400, 'leitura.cursor_invalido', 'lido_ate deve ser o cursor versionado g1:<n>.');
    if (Number(mm[1]) > seqAtual()) return erro(res, 409, 'leitura.cursor_adiantado', 'lido_ate passa do último evento do servidor.');
    const chave = `${b.recurso_tipo}:${b.recurso_id}`;
    const seq = Math.max(estado.leituras.get(chave) || 0, Number(mm[1]));
    estado.leituras.set(chave, seq);
    const lido = `g1:${seq}`;
    estado.outbox.push({ seq: novoSeq(), nome: 'leitura.atualizada', criado_em: Math.floor(Date.now() / 1000), envelope: { nome: 'leitura.atualizada', dados: { recurso_tipo: b.recurso_tipo, recurso_id: b.recurso_id, lido_ate: lido } } });
    return json(res, 200, { ok: true, recurso_tipo: b.recurso_tipo, recurso_id: b.recurso_id, lido_ate: lido, marcado: true });
  });

  // GET /api/v1/sincronizar/delta (M1-WIRE-2a, CM-29/CM-30): só a própria pessoa
  rota('GET', '/api/v1/sincronizar/delta', async (req, res) => {
    const q = new URL(req.url, 'http://x').searchParams;
    const lim = q.has('limite') ? Number(q.get('limite')) : 500;
    if (!Number.isInteger(lim) || lim < 1 || lim > 1000) return erro(res, 400, 'pedido.invalido', 'limite');
    const desde = q.get('desde_seq');
    if (desde !== null && desde.length > 32) return erro(res, 400, 'pedido.invalido', 'desde_seq');
    const atual = seqAtual();
    const mm = /^g1:(\d+)$/.exec(desde || '');
    const falha = estado.falhas.delta.shift();
    let motivo = null;
    if (!mm) motivo = 'cursor_invalido_ou_ausente';
    else if (Number(mm[1]) > atual) motivo = 'cursor_adiantado';
    else if (falha === 'fora_da_retencao') motivo = 'fora_da_retencao';
    const naoLidos = estado.avisos.filter((a) => !a.lido);
    const corpo = {
      ok: true,
      modo: motivo ? 'ressincronizar' : 'delta',
      seq_atual: `g1:${atual}`,
      tem_mais: false,
      eventos: [],
      contagens_por_ti: contadoresAvisos(),
      leituras: [...estado.leituras].map(([k, v]) => {
        const i = k.indexOf(':');
        return { recurso_tipo: k.slice(0, i), recurso_id: k.slice(i + 1), lido_ate: `g1:${v}` };
      }),
      versao_ativos: estado.versaoAtivosOverride || sim.versao,
    };
    if (motivo) corpo.motivo = motivo;
    else {
      const novos = estado.outbox.filter((e) => e.seq > Number(mm[1]));
      const pag = novos.slice(0, lim);
      corpo.tem_mais = novos.length > lim;
      corpo.eventos = pag.map((e) => ({ seq: `g1:${e.seq}`, nome: e.nome, evento_id: null, sessao_id: '', area_id: '', hora: new Date(e.criado_em * 1000).toISOString(), criado_em: e.criado_em, envelope: e.envelope }));
      if (corpo.tem_mais) corpo.seq_atual = `g1:${pag[pag.length - 1].seq}`;
    }
    return json(res, 200, corpo, { 'Cache-Control': 'no-store' });
  });
  rota('POST', '/api/v1/por-ti/envios/([^/]+)/responder', async (req, res, [e], corpo) => {
    const x = estado.envios.find((y) => y.id === e);
    if (!x) return erro(res, 404, 'recurso.nao_encontrado', 'envio');
    const b = JSON.parse(corpo.toString() || '{}');
    if (!['confirmar', 'cancelar'].includes(b.decisao)) return erro(res, 400, 'contrato.campo_invalido', 'decisao');
    x.situacao = b.decisao === 'confirmar' ? 'confirmado' : 'cancelado';
    return json(res, 200, { envio: x });
  });

  // ---------- conta da conversa (W-78/EP10-16, C10-29/C10-30.15) ----------
  // Forma do servidor (agentes_rotas_extra.rs, montar_conta_sessao_json): `conta` é objeto com
  // `estado_conta`, o estado durável que a tela lê quando o aviso efêmero `conta.estado` já passou;
  // cada opção diz se é `selecionavel` e, quando não é, o `motivo`; e a conversa em turno ou fechada
  // não troca de conta (`pode_trocar: false` com o `motivo_nao_troca`; o PUT em turno responde 409).
  const CONTAS = {
    'c-pessoal': { apelido: 'Pessoal (assinatura)', tipo: 'assinatura', escopo_conta: 'pessoal' },
    'c-time': { apelido: 'Time (API)', tipo: 'api', escopo_conta: 'time' },
  };
  const estadoConta = (id) => (sim.mundo.contasEmVerificacao.has(id) ? 'verificacao_pendente' : 'ativa');
  const contaJson = (id) => ({ conta_id: id, apelido: (CONTAS[id] || {}).apelido || id, tipo: (CONTAS[id] || {}).tipo || 'assinatura', estado_conta: estadoConta(id) });
  /** Conta ligada à conversa: a do último aviso `conta.estado` dela (mundo), senão a escolhida aqui. */
  const vinculoConta = (s) => {
    const c = estado.contas.get(s) || { conta: 'c-pessoal', etag: 'e1' };
    estado.contas.set(s, c);
    const ses = sim.mundo.sessoes.get(s);
    if (ses && typeof ses.conta_id === 'string') c.conta = ses.conta_id;
    return c;
  };
  /** Por que a conversa não troca de conta agora, como o servidor decide pelo estado da sessão. */
  const motivoSemTroca = (s) => {
    const st = (sim.mundo.sessoes.get(s) || {}).estado;
    return st === 'rodando' || st === 'esperando_permissao' ? 'em_turno' : st === 'fechada' ? 'sessao_fechada' : null;
  };
  /** Corpo de GET e de PUT (o servidor responde a troca com a conta da conversa inteira, relida). */
  const respostaConta = (s, c, anterior = '') => {
    const ids = [...new Set([...Object.keys(CONTAS), c.conta])];
    const opcoes = ids.map((id) => {
      const selecionavel = estadoConta(id) === 'ativa';
      return { conta_id: id, apelido: contaJson(id).apelido, tipo: contaJson(id).tipo, escopo_conta: (CONTAS[id] || {}).escopo_conta || 'pessoal', selecionavel, motivo: selecionavel ? null : 'conta.indisponivel' };
    });
    const motivo = motivoSemTroca(s);
    return { ok: true, sessao: s, provedor: 'anthropic', conta: contaJson(c.conta), conta_anterior: anterior, escolha: 'manual', pode_trocar: motivo === null, motivo_nao_troca: motivo, opcoes, etag: c.etag };
  };
  rota('GET', '/api/v1/sessoes/([^/]+)/conta', async (req, res, [s]) => {
    const c = vinculoConta(s);
    return json(res, 200, respostaConta(s, c), { ETag: `"${c.etag}"` });
  });
  rota('PUT', '/api/v1/sessoes/([^/]+)/conta', async (req, res, [s], corpo) => {
    const b = JSON.parse(corpo.toString() || '{}');
    const c = vinculoConta(s);
    // mesma ordem do servidor (trocar_conta_sessao): o turno em andamento recusa antes do etag
    if (motivoSemTroca(s) === 'em_turno') return erro(res, 409, 'conta.troca_em_turno', 'Não é possível trocar a conta enquanto a conversa está em turno.');
    if (b.etag_base && b.etag_base !== c.etag) return erro(res, 409, 'conta.etag_divergente', 'Mudou enquanto você olhava.');
    if (!Object.hasOwn(CONTAS, b.conta_id)) return erro(res, 422, 'conta.provedor_diferente', 'Conta de outro provedor.');
    if (estadoConta(b.conta_id) !== 'ativa') return erro(res, 422, 'conta.indisponivel', 'Conta indisponível.');
    const anterior = c.conta;
    c.conta = b.conta_id;
    c.etag = `e${Number(c.etag.slice(1)) + 1}`;
    const ses = sim.mundo.sessoes.get(s);
    if (ses) ses.conta_id = b.conta_id;
    evento(s, 'sessao.perfil_trocado', { perfil_anterior: anterior, perfil_novo: b.conta_id, tipo_novo: 'api', reiniciou_processo: false });
    return json(res, 200, respostaConta(s, c, anterior));
  });

  // ---------- pergunta estruturada (CONV-50) ----------
  rota('POST', '/api/v1/sessoes/([^/]+)/perguntas/([^/]+)/responder', async (req, res, [s, p], corpo) => {
    const b = JSON.parse(corpo.toString() || '{}');
    evento(s, 'pergunta.respondida', { pergunta: p, motivo: 'respondida', opcoes: b.opcoes || (b.respostas && b.respostas[0] && b.respostas[0].opcoes) || [], texto: b.texto || null, quem: 'ana' });
    return json(res, 200, { pergunta: p, situacao: 'respondida' });
  });

  // ---------- fila: Enviar já ----------
  rota('POST', '/api/v1/sessoes/([^/]+)/fila/([^/]+)/promover', async (req, res, [s, item]) => json(res, 200, { item, prioridade: 'entrar_ja' }));

  // ---------- processos de 2º plano ----------
  rota('POST', '/api/v1/sessoes/([^/]+)/processos/([^/]+)/encerrar', async (req, res, [s, p]) => json(res, 202, { processo: p, situacao: 'encerrando' }));

  // ---------- cofre (CONV-24) ----------
  // CofreMetadados e CorpoCriarChave (c5_cofres.rs, deny_unknown_fields). O desafio não é conferido aqui
  // (o mundo N4 confere); este simulado só recusa o formato errado.
  rota('GET', '/api/v1/conexoes/cofres', async (req, res) => json(res, 200, { cofres: [
    { id: 'cf_area', nome: 'Cofre da área', provedor: 'local_hkdf', escopo: 'time', prioridade: 0, estado: 'ativo', cofres_visiveis: [], etag: 'v1', criado_em: 1, atualizado_em: 1 },
    { id: 'cf_pessoal', nome: 'Meu cofre', provedor: 'local_hkdf', escopo: 'pessoal', dono_pessoa: 'ana', prioridade: 0, estado: 'ativo', cofres_visiveis: [], etag: 'v2', criado_em: 1, atualizado_em: 1 },
  ] }));
  rota('POST', '/api/v1/conexoes/chaves', async (req, res, m, corpo) => {
    const b = JSON.parse(corpo.toString() || '{}');
    const conhecidas = ['nome', 'escopo', 'dono_ou_app_id', 'cofre_id', 'valor', 'servico', 'finalidade', 'expira_em', 'desafio_id'];
    if (Object.keys(b).some((k) => !conhecidas.includes(k))) return erro(res, 400, 'requisicao.invalida', 'campo desconhecido');
    if (!/^[A-Z0-9_]{2,64}$/.test(b.nome || '')) return erro(res, 400, 'contrato.campo_invalido', 'nome');
    if (!b.cofre_id || !b.escopo || !b.valor) return erro(res, 400, 'requisicao.invalida', 'cofre_id, escopo e valor');
    if (!b.desafio_id) return erro(res, 403, 'desafio.exigido', 'Confirmação forte exigida.');
    // o valor nunca volta nem fica no registro
    registro.push({ metodo: 'POST', caminho: '/api/v1/conexoes/chaves', corpo: { nome: b.nome, escopo: b.escopo, cofre_id: b.cofre_id, valor: '[omitido]' } });
    return json(res, 201, { ok: true, chave: { id: id('ch'), nome: b.nome, escopo: b.escopo, cofre_id: b.cofre_id, tipo_valor: 'secreto_local', sufixo_mascarado: `••••${String(b.valor).slice(-4)}` } });
  });

  // ---------- agendados inline (contrato Rust: `quando` em epoch ms inteiro) ----------
  rota('POST', '/api/v1/agenda/agendados', async (req, res, m, corpo) => {
    const b = JSON.parse(corpo.toString() || '{}');
    if (typeof b.quando !== 'number' || !Number.isInteger(b.quando) || b.quando <= 0 || !b.texto) {
      return erro(res, 400, 'contrato.campo_invalido', 'quando (epoch ms inteiro) e texto obrigatórios');
    }
    registro.push({ metodo: 'POST', caminho: '/api/v1/agenda/agendados', corpo: b });
    return json(res, 201, {
      agendado: {
        id: id('ag'),
        quando: b.quando,
        fuso: b.fuso,
        texto: b.texto,
        repetir: b.repetir || 0,
        dias: b.dias || '',
        funcionario_id: b.funcionario_id ?? null,
        modelo_tarefa: b.modelo_tarefa || '',
        esforco_tarefa: b.esforco_tarefa || '',
        situacao: 'agendado',
      },
    });
  });

  // ---------- paridade Caixa roteada (ativada por POST /_n3a/caixa-orq) ----------
  rota('GET', '/api/v1/config/agentes/contas', async (req, res) => {
    const lista = estado.caixaOrq && Array.isArray(estado.caixaOrq.contas) ? estado.caixaOrq.contas : [];
    return json(res, 200, { ok: true, contas: lista });
  });
  rota('GET', '/api/orq/desktop/resumo', async (req, res) => {
    const nos = estado.caixaOrq && Array.isArray(estado.caixaOrq.desktopNos) ? estado.caixaOrq.desktopNos : [];
    return json(res, 200, {
      nos,
      online: nos.filter((n) => n.online || n.estado === 'online').length,
      em_fila: 0,
      total: nos.length,
      pausados: 0,
      sessoes: [],
      tarefas_recentes: [],
    });
  });
  rota('POST', '/api/orq/configurar', async (req, res, m, corpo) => {
    const b = JSON.parse(corpo.toString() || '{}');
    registro.push({ metodo: 'POST', caminho: '/api/orq/configurar', corpo: b });
    if (estado.caixaOrq) {
      estado.caixaOrq.eu = { ...(estado.caixaOrq.eu || {}), ...b };
      return json(res, 200, estado.caixaOrq.eu);
    }
    return json(res, 200, b);
  });
  rota('POST', '/api/orq/itens', async (req, res, m, corpo) => {
    const b = JSON.parse(corpo.toString() || '{}');
    if (!b.texto || !String(b.texto).trim()) return erro(res, 400, 'contrato.campo_invalido', 'texto obrigatório');
    registro.push({ metodo: 'POST', caminho: '/api/orq/itens', corpo: b });
    const novoId = estado.caixaOrq ? ++estado.caixaOrq.seqItem : 1;
    const funcs = (estado.caixaOrq && estado.caixaOrq.funcionarios) || [];
    const func = b.funcionario_id ? funcs.find((f) => Number(f.id) === Number(b.funcionario_id)) : null;
    const item = {
      id: novoId,
      origem: 'caixa',
      texto: String(b.texto),
      estado: 'pendente',
      destino: null,
      conversa_id: null,
      conversa_titulo: null,
      area: b.area || 'trabalho',
      motivo: b.forcar_modelo ? 'modelo forçado' : 'na fila do roteador',
      quem: func ? `@${func.slug}` : '',
      modelo_tarefa: b.modelo_tarefa || '',
      esforco_tarefa: b.esforco_tarefa || '',
      erro: '',
    };
    if (estado.caixaOrq) {
      estado.caixaOrq.itens.unshift(item);
    }
    return json(res, 201, {
      id: novoId,
      estado: 'pendente',
      roteador_vivo: estado.caixaOrq && estado.caixaOrq.roteador ? estado.caixaOrq.roteador.ligado !== false : true,
    });
  });
  rota('POST', '/api/orq/itens/([^/]+)/destinar', async (req, res, [itemId], corpo) => {
    const b = JSON.parse(corpo.toString() || '{}');
    registro.push({ metodo: 'POST', caminho: `/api/orq/itens/${itemId}/destinar`, corpo: b });
    if (estado.caixaOrq) {
      const it = estado.caixaOrq.itens.find((x) => String(x.id) === String(itemId));
      if (it && b.rotear) {
        it.estado = 'pendente';
        it.erro = '';
        it.motivo = 'reencaminhado ao roteador';
      }
    }
    return json(res, 200, { ok: true, id: Number(itemId) || itemId });
  });

  // ---------- espaços de trabalho ----------
  rota('GET', '/api/v1/espacos', async (req, res) => json(res, 200, { espacos: estado.espacos }));
  rota('POST', '/api/v1/espacos', async (req, res, m, corpo) => {
    const b = JSON.parse(corpo.toString() || '{}');
    if (estado.espacos.length >= 60) return erro(res, 409, 'espacos.limite', '60 espaços.');
    const e = { id: id('esp'), nome: b.nome || '', area: b.area, abas: b.abas || [], arranjo: b.arranjo || null, criado_em: Date.now(), aberto_em: Date.now() };
    estado.espacos.unshift(e);
    return json(res, 201, { espaco: e });
  });
  rota('PATCH', '/api/v1/espacos/([^/]+)', async (req, res, [e]) => json(res, 200, { espaco: estado.espacos.find((x) => x.id === e) || null }));
  rota('DELETE', '/api/v1/espacos/([^/]+)', async (req, res, [e]) => {
    estado.espacos = estado.espacos.filter((x) => x.id !== e);
    res.writeHead(204);
    res.end();
  });

  // ---------- Web Push (M1-WIRE-2a, CM-25.1/CM-26) ----------
  const VAPID = 'BEl62iUYgUivxIkv69yViEuiBIa-Ib9-SkvMeAtA3LFgDzkrxZJjSgSnfckjBJuBkr3qBUYIHBQFLXYp5Nksh8U';
  const FUSOS = new Set(['UTC', 'Etc/UTC', 'GMT', 'America/Noronha', 'America/Sao_Paulo', 'America/Bahia', 'America/Fortaleza', 'America/Recife', 'America/Belem', 'America/Maceio', 'America/Araguaina', 'America/Santarem', 'America/Manaus', 'America/Cuiaba', 'America/Campo_Grande', 'America/Porto_Velho', 'America/Boa_Vista', 'America/Rio_Branco', 'America/Eirunepe']);
  const PREF_PADRAO = { duvida: true, permissao: true, aviso: true, entrega: true, silencio_inicio_min: null, silencio_fim_min: null, fuso_iana: 'America/Sao_Paulo' };
  rota('GET', '/api/v1/push/vapid', async (req, res) => json(res, 200, { ok: true, ligado: estado.vapidLigado, chave_publica: estado.vapidLigado ? VAPID : null }));
  rota('POST', '/api/v1/push/inscricoes', async (req, res, m, corpo) => {
    const b = lerJson(corpo);
    if (!contrato(req, res, 'POST', '/api/v1/push/inscricoes', b && typeof b === 'object' ? b : {})) return;
    // pela sessão de navegador só web_push (APNs/FCM são do aparelho com DPoP)
    if (b.canal !== 'web_push') return erro(res, 400, 'push.canal_invalido', 'Pela sessão de navegador, só web_push.');
    const d = typeof b.destino === 'string' ? (() => { try { return JSON.parse(b.destino); } catch { return null; } })() : b.destino;
    if (!d || typeof d.endpoint !== 'string' || !/^https:\/\//.test(d.endpoint) || !d.keys || typeof d.keys.p256dh !== 'string' || typeof d.keys.auth !== 'string') {
      return erro(res, 400, 'web_push_destino_invalido', 'PushSubscription inválida.');
    }
    const i = { inscricao_id: id('insc'), endpoint: d.endpoint };
    estado.inscricoes.push(i);
    return json(res, 201, { ok: true, inscricao_id: i.inscricao_id, canal: 'web_push' });
  });
  rota('DELETE', '/api/v1/push/inscricoes/([^/]+)', async (req, res, [i]) => {
    if (!contrato(req, res, 'DELETE', '/api/v1/push/inscricoes/{id}')) return;
    const antes = estado.inscricoes.length;
    estado.inscricoes = estado.inscricoes.filter((x) => x.inscricao_id !== i);
    if (estado.inscricoes.length === antes) return erro(res, 404, 'push.inscricao_nao_encontrada', 'Inscrição não encontrada.');
    return json(res, 200, { ok: true, inscricao_id: i, removida: true });
  });
  rota('GET', '/api/v1/push/preferencias', async (req, res) => json(res, 200, { ok: true, ...(estado.preferencias || PREF_PADRAO) }));
  rota('PUT', '/api/v1/push/preferencias', async (req, res, m, corpo) => {
    const b = lerJson(corpo);
    if (!contrato(req, res, 'PUT', '/api/v1/push/preferencias', b && typeof b === 'object' ? b : {})) return;
    if (!FUSOS.has(String(b.fuso_iana).trim()) && !/^[+-]\d{2}:[0-5]\d$/.test(String(b.fuso_iana).trim())) return erro(res, 400, 'pedido.invalido', 'fuso_iana fora da lista aceita (UTC, fusos do Brasil ou ±HH:MM).');
    const ini = b.silencio_inicio_min ?? null;
    const fim = b.silencio_fim_min ?? null;
    if ((ini === null) !== (fim === null)) return erro(res, 400, 'push_silencio_invalido', 'Janela de silêncio precisa de início e fim.');
    estado.preferencias = { duvida: b.duvida, permissao: b.permissao, aviso: b.aviso, entrega: b.entrega, silencio_inicio_min: ini, silencio_fim_min: fim, fuso_iana: String(b.fuso_iana).trim() };
    return json(res, 200, { ok: true, ...estado.preferencias });
  });

  // ---------- paleta ----------
  rota('GET', '/api/v1/habilidades', async (req, res) => json(res, 200, { habilidades: [{ id: 'revisar', nome: 'revisar', descricao: 'Revisa a mudança atual' }, { id: 'deploy', nome: 'deploy', descricao: 'Procedimento de subida' }] }));
  rota('GET', '/api/v1/prompts', async (req, res, _, __, quem) => {
    const u = new URL(req.url, 'http://x');
    const base = [{ id: 'p1', nome: 'resumo', titulo: 'Resumo do dia', texto: 'Resuma o que mudou em {{pasta}} hoje.' }];
    const areaParam = u.searchParams.get('area');
    const ideias = u.searchParams.get('incluir_ideias') === '1' && sim.lojaIdeias
      ? sim.lojaIdeias.listarPromptsParaPaleta(quem, areaParam || null)
      : [];
    return json(res, 200, { ok: true, itens: base, prompts: [...base, ...ideias] });
  });
  // Arquivos do "@": arquivos/arvore e arquivos/buscar do simulado original (#105534; o servidor não tem
  // /api/v1/arquivos/citaveis, e fingir a rota aqui escondeu o 404 que virava auto-correção).
  // ---------- ficha do funcionário: esforço como o backend P0-R1 (crates/equipe/src/empresa.rs,
  // validar_esforco_opcional_equipe): ausente ou "" = sem esforço; fora isso só o valor exato da lista,
  // sem aparar nem dobrar maiúscula; o resto é 400. O corpo vai para o `registro` (/_n3a/registro).
  const ESFORCOS_VALIDOS = ['low', 'medium', 'high', 'xhigh', 'max', 'persistent'];
  const salvarFicha = async (req, res, _params, corpo) => {
    const b = lerJson(corpo);
    if (b === Symbol.for('invalido') || !b || typeof b !== 'object' || Array.isArray(b)) return erro(res, 400, 'pedido.invalido', 'JSON inválido.');
    if (b.esforco !== undefined && b.esforco !== null && b.esforco !== '' && !ESFORCOS_VALIDOS.includes(b.esforco)) {
      return erro(res, 400, 'entrada.invalida', 'Esforço inválido: use low, medium, high, xhigh, max ou persistent.');
    }
    return json(res, 200, { ok: true });
  };
  rota('PATCH', '/api/v1/equipe/funcionarios/([^/]+)', salvarFicha);
  rota('POST', '/api/v1/equipe/funcionarios', salvarFicha);
  rota('GET', '/api/v1/equipe/agentes', async (req, res) => {
    if (estado.caixaOrq && estado.caixaOrq.agentesVazios) return json(res, 200, { agentes: [] });
    return json(res, 200, { agentes: [{ id: 'revisor', nome: 'revisor' }] });
  });
  rota('GET', '/api/orq/equipe', async (req, res) => {
    if (estado.caixaOrq) {
      return json(res, 200, {
        ok: true,
        funcionarios: estado.caixaOrq.funcionarios || [],
        startups: estado.caixaOrq.startups || [],
        setores: estado.caixaOrq.setores || [],
      });
    }
    return original(req, res);
  });
  const estadoIncremental = criarEstadoIncremental();
  rota('GET', '/api/orq/estado', async (req, res) => {
    if (estado.caixaOrq) {
      const u = new URL(req.url, 'http://x');
      const valor = {
        agora: Date.now(),
        area: u.searchParams.get('area') || 'trabalho',
        aba_carregada: u.searchParams.get('aba') || null,
        contagens: { por_ti: 0, conferir: 0, conversas_orq: 0, subir_pedem: 0, agendados_espera: 0, agendados_chama: false },
        eu: estado.caixaOrq.eu || {},
        roteador: estado.caixaOrq.roteador || null,
        permissoes: estado.caixaOrq.permissoes || null,
        permissao_nova: [],
        modo_fora: estado.caixaOrq.modo_fora || null,
        itens: estado.caixaOrq.itens || [],
        duvidas: [],
        entregas: [],
        conversas: [],
        colisoes_calculadas: false,
      };
      return sim.mundo.orqEstadoAntigo ? json(res, 200, valor) : estadoIncremental.responder(req, res, json, 'n3a', valor);
    }
    return original(req, res);
  });

  async function tratar(req, res) {
    const u = new URL(req.url, 'http://x');
    const caminho = u.pathname;
    if (caminho === '/compartilhar/receber' && req.method === 'POST') {
      // sem service worker (1ª visita): não há como guardar; volta para a Caixa com aviso
      res.writeHead(303, { Location: '/caixa?compartilhado=erro', 'Cache-Control': 'no-store' });
      return res.end();
    }
    if (caminho === '/_n3a/registro') return json(res, 200, { registro });
    if (caminho === '/_n3a/avisos' && req.method === 'POST') {
      const b = JSON.parse((await lerCorpo(req)).toString() || '{}');
      const lista = Array.isArray(b.itens) ? b.itens : Array.isArray(b.avisos) ? b.avisos : [];
      estado.avisos = lista.map((a, i) => normalizarAvisoSim(a, i));
      return json(res, 200, { ok: true, total: estado.avisos.length, contadores: contadoresAvisos() });
    }
    if (caminho === '/_n3a/versao-ativos' && req.method === 'POST') {
      const b = JSON.parse((await lerCorpo(req)).toString() || '{}');
      estado.versaoAtivosOverride = typeof b.versao_ativos === 'string' && b.versao_ativos.trim() ? b.versao_ativos.trim() : null;
      return json(res, 200, { ok: true, versao_ativos: estado.versaoAtivosOverride || sim.versao });
    }
    if (caminho === '/api/v1/sessao-web/atual' && req.method === 'GET' && estado.versaoAtivosOverride) {
      delete req.headers['accept-encoding'];
      const wh = res.writeHead.bind(res);
      const fim = res.end.bind(res);
      let st = 200;
      let cab = {};
      const partes = [];
      res.writeHead = (s, a, b) => {
        st = s;
        cab = (typeof a === 'object' && a) || (typeof b === 'object' && b) || {};
        return res;
      };
      res.write = (c) => {
        if (c) partes.push(Buffer.from(c));
        return true;
      };
      res.end = (c) => {
        if (c) partes.push(Buffer.from(c));
        let corpo = Buffer.concat(partes);
        if (st === 200 && /application\/json/.test(String(cab['Content-Type'] || cab['content-type'] || ''))) {
          try {
            const obj = JSON.parse(corpo.toString('utf8'));
            obj.versao_ativos = estado.versaoAtivosOverride;
            corpo = Buffer.from(JSON.stringify(obj));
          } catch { /* mantém corpo original */ }
        }
        const limpo = Object.fromEntries(Object.entries(cab).filter(([k]) => !/^(content-length|content-encoding|etag)$/i.test(k)));
        limpo['Content-Length'] = corpo.length;
        wh(st, limpo);
        return fim(corpo);
      };
      return original(req, res);
    }
    if (caminho === '/_n3a/caixa-orq' && req.method === 'POST') {
      const b = JSON.parse((await lerCorpo(req)).toString() || '{}');
      estado.caixaOrq = b.desligar ? null : {
        seqItem: 100,
        eu: b.eu || {},
        roteador: b.roteador || null,
        permissoes: b.permissoes || null,
        modo_fora: b.modo_fora || null,
        funcionarios: Array.isArray(b.funcionarios) ? b.funcionarios : [],
        desktopNos: Array.isArray(b.desktopNos) ? b.desktopNos : [],
        contas: Array.isArray(b.contas) ? b.contas : [],
        itens: Array.isArray(b.itens) ? b.itens : [],
        agentesVazios: Boolean(b.agentesVazios),
      };
      return json(res, 200, { ok: true, ativo: Boolean(estado.caixaOrq) });
    }
    if (caminho === '/_n3a/rotinas-pendentes' && req.method === 'POST') {
      const b = JSON.parse((await lerCorpo(req)).toString() || '{}');
      estado.rotinasPendentes = Array.isArray(b.rotinas) ? b.rotinas : [];
      estado.rotinasTeto = Number.isFinite(b.teto) && b.teto > 0 ? b.teto : null;
      estado.rotinasTotalPendentes = Number.isFinite(b.total) ? b.total : estado.rotinasPendentes.length;
      if (Array.isArray(b.envios)) estado.envios = b.envios;
      return json(res, 200, { ok: true, rotinas: estado.rotinasPendentes.length, total: estado.rotinasTotalPendentes });
    }
    if (caminho === '/_n3a/orq-itens' && req.method === 'POST') {
      // Fatia R: itens do /api/orq/estado com fluxo.coordenacao ({ area?, itens: [...] })
      const b = JSON.parse((await lerCorpo(req)).toString() || '{}');
      const area = typeof b.area === 'string' && b.area ? b.area : 'trabalho';
      const d = sim.mundo.orqPorArea.get(area);
      if (!d) return erro(res, 404, 'area.nao_encontrada', 'Área sem orquestração no simulado.');
      d.itens = (Array.isArray(b.itens) ? b.itens : []).map(itemOrq);
      return json(res, 200, { ok: true, area, itens: d.itens.length });
    }
    if (caminho === '/_n3a/falhas' && req.method === 'POST') {
      // controle dos testes: { patch: [...], midia: [...], delta: [...], vapidLigado, midiaComConta, sairDaArea }
      const b = JSON.parse((await lerCorpo(req)).toString() || '{}');
      for (const k of ['patch', 'midia', 'delta', 'retomar']) if (Array.isArray(b[k])) estado.falhas[k].push(...b[k]);
      if (Number.isFinite(b.retomarAtrasoMs)) estado.retomarAtrasoMs = Math.max(0, b.retomarAtrasoMs);
      if (typeof b.vapidLigado === 'boolean') estado.vapidLigado = b.vapidLigado;
      if (typeof b.midiaComConta === 'boolean') estado.midiaComConta = b.midiaComConta;
      if (typeof b.segurarLeituras === 'boolean') {
        estado.segurarLeituras = b.segurarLeituras;
        if (!b.segurarLeituras) for (const soltar of estado.leiturasSeguras.splice(0)) soltar();
      }
      return json(res, 200, { ok: true, falhas: estado.falhas, seq_atual: `g1:${seqAtual()}`, leiturasSeguras: estado.leiturasSeguras.length });
    }
    // Igual ao servidor Rust (web.rs, tests/casca.rs): ativos versionados em /ativos/<hex>/…, sem "v".
    // O simulado compartilhado usa /ativos/v<hex>/; aqui a URL é traduzida e o HTML reescrito.
    if (/^\/ativos\/v[0-9a-f]{6,64}\//.test(caminho)) {
      res.writeHead(404, { 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
      return res.end('não encontrado');
    }
    const mv = /^\/ativos\/([0-9a-f]{12,64})\/(.+)$/.exec(caminho);
    if (mv && mv[2] === 'js/lazy/n3a-sw.js' && mv[1] === sim.versao && (req.method === 'GET' || req.method === 'HEAD')) {
      // Igual ao Rust (web.rs CAMINHO_SERVICE_WORKER): só o SW versionado amplia o escopo para "/".
      // Não existe /sw.js: o portal registra este caminho com scope "/".
      const b = readFileSync(join(WEB, 'ativos', 'js', 'lazy', 'n3a-sw.js'));
      res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Cache-Control': 'public, max-age=31536000, immutable', 'Service-Worker-Allowed': '/', 'X-Content-Type-Options': 'nosniff', 'Content-Length': b.length });
      return res.end(req.method === 'HEAD' ? undefined : b);
    }
    if (mv) {
      req.url = `/ativos/v${mv[1]}/${mv[2]}${u.search}`;
      return original(req, res);
    }
    const ehHtml = (req.method === 'GET' || req.method === 'HEAD') && !caminho.startsWith('/api/') && !caminho.startsWith('/ativos/') && !caminho.startsWith('/_')
      && (caminho === '/' || /text\/html/.test(req.headers.accept || ''));
    if (ehHtml) return reescreverHtml(req, res);
    if (estado.segurarLeituras && req.method === 'POST' && caminho === '/api/v1/leituras') {
      await new Promise((ok) => estado.leiturasSeguras.push(ok));
    }
    for (const r of rotas) {
      if (r.metodo !== req.method) continue;
      const m = r.re.exec(caminho);
      if (!m) continue;
      const quem = await eu(req);
      if (!quem) return erro(res, 401, 'auth.ausente', 'Entre de novo.');
      let corpo = Buffer.alloc(0);
      if (!['GET', 'HEAD', 'DELETE'].includes(req.method)) corpo = await lerCorpo(req, 110 * 1024 * 1024);
      if (!(req.method === 'POST' && caminho === '/api/v1/conexoes/chaves')) {
        let c = null;
        try {
          c = corpo.length && /json/.test(req.headers['content-type'] || '') ? JSON.parse(corpo.toString()) : null;
        } catch {
          c = null;
        }
        registro.push({ metodo: req.method, caminho, corpo: c });
      }
      return r.fn(req, res, m.slice(1).map(decodeURIComponent), corpo, quem);
    }
    // envio de mensagem: registra estrategia_envio/origem_entrada e segue para o simulado
    if (req.method === 'POST' && /^\/api\/v1\/sessoes\/[^/]+\/mensagens$/.test(caminho)) {
      const corpo = await lerCorpo(req);
      let c = null;
      try {
        c = JSON.parse(corpo.toString());
      } catch {
        c = null;
      }
      registro.push({ metodo: 'POST', caminho, corpo: c });
      const { Readable } = await import('node:stream');
      const novo = Object.assign(Readable.from([corpo]), { method: req.method, url: req.url, headers: { ...req.headers, 'content-length': String(corpo.length) }, socket: req.socket, connection: req.socket });
      return original(novo, res);
    }
    return original(req, res);
  }

  /** Chama o simulado e troca /ativos/v<hex>/ por /ativos/<hex>/ no HTML (sem gzip). */
  function reescreverHtml(req, res) {
    // O original recebe o pedido sem gzip (o HTML é reescrito em texto); a resposta volta comprimida
    // aqui quando o cliente aceita, como o Rust serve (o TW-15 mede o pacote inicial servido).
    const aceitaGz = /\bgzip\b/.test(req.headers['accept-encoding'] || '');
    delete req.headers['accept-encoding'];
    const wh = res.writeHead.bind(res);
    const fim = res.end.bind(res);
    let st = 200;
    let cab = {};
    const partes = [];
    res.writeHead = (s, a, b) => {
      st = s;
      cab = (typeof a === 'object' && a) || (typeof b === 'object' && b) || {};
      return res;
    };
    res.write = (c) => {
      if (c) partes.push(Buffer.from(c));
      return true;
    };
    res.end = (c) => {
      if (c) partes.push(Buffer.from(c));
      let corpo = Buffer.concat(partes);
      if (/text\/html/.test(String(cab['Content-Type'] || cab['content-type'] || ''))) {
        corpo = Buffer.from(corpo.toString('utf8').replaceAll(`/ativos/v${sim.versao}/`, `/ativos/${sim.versao}/`));
      }
      const limpo = Object.fromEntries(Object.entries(cab).filter(([k]) => !/^(content-length|content-encoding|etag)$/i.test(k)));
      if (aceitaGz && st === 200 && corpo.length) {
        corpo = gzipSync(corpo, { level: 9 });
        limpo['Content-Encoding'] = 'gzip';
        limpo.Vary = 'Accept-Encoding';
      }
      if (st !== 304) limpo['Content-Length'] = corpo.length;
      wh(st, limpo);
      return fim(req.method === 'HEAD' || st === 304 ? undefined : corpo);
    };
    return original(req, res);
  }

  sim.servidor.on('request', (req, res) => {
    tratar(req, res).catch((e) => {
      if (!res.headersSent) erro(res, 500, 'sim.n3a', String(e && e.message));
      else res.end();
    });
  });
  const escutarOrig = sim.escutar.bind(sim);
  sim.escutar = async (...a) => {
    alvo = await escutarOrig(...a);
    return alvo;
  };
  sim.n3a = { estado, registro };
  return sim;
}

if (process.argv[1] && process.argv[1] === fileURLToPath(import.meta.url)) {
  const sim = criarServidorN3a();
  const porta = Number(process.argv[2] || 0);
  sim.escutar(porta, '127.0.0.1').then((u) => {
    process.stdout.write(`n3a-servidor em ${u} (pessoa ana; senha só na memória deste processo)\n`);
  });
}
