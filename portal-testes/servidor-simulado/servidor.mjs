#!/usr/bin/env node
// Servidor simulado do portal N1: serve web/ com os cabeçalhos de C-8 e
// implementa /api/v1/* + SSE (Caderno 2, §5) sobre o Mundo simulado.
// Node 22 puro, sem dependências. Só para desenvolvimento e testes.
//
// Uso: node servidor-simulado/servidor.mjs [--porta 0] [--host 127.0.0.1] [--pasta web]
// Imprime uma linha JSON {"pronto":true,"url":...,"pessoa":...,"senha":...,"token":...}
// com credenciais aleatórias geradas a cada execução.

import http from 'node:http';
import { readFileSync, readdirSync, statSync, realpathSync } from 'node:fs';
import { join, resolve, sep, extname, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createHash, randomBytes, timingSafeEqual } from 'node:crypto';
import { gzipSync } from 'node:zlib';
import { Mundo, anuncioPadrao } from './mundo.mjs';
import { criarLojaIdeias } from './ideias-catalogo.mjs';
import { criarEstadoIncremental } from './orq-estado.mjs';

/** O mesmo arquivo que `CAMINHO_SERVICE_WORKER` em crates/servico/src/web.rs. */
const CAMINHO_SERVICE_WORKER = 'js/lazy/n3a-sw.js';

const AQUI = dirname(fileURLToPath(import.meta.url));

export const CSP = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data: blob:; media-src 'self'; connect-src 'self'; frame-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types nucleo";
export const CSP_CONTEUDO = "sandbox; default-src 'none'; frame-ancestors 'none'";
export const CSP_PREVIA = "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'";
const CABECALHOS_PAGINA = {
  'Content-Security-Policy': CSP,
  'Cross-Origin-Opener-Policy': 'same-origin',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'same-origin',
  'X-Frame-Options': 'DENY',
  'Permissions-Policy': 'camera=(), microphone=(), geolocation=(), payment=()',
};
const TIPOS = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.json': 'application/json',
  '.webmanifest': 'application/manifest+json',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};
const TEXTUAL = new Set(['.html', '.css', '.js', '.mjs', '.svg', '.json', '.webmanifest', '.txt']);
const RE_ID = /^[A-Za-z0-9._:-]{1,128}$/;
const RE_CHAVE = /^[A-Za-z0-9._:-]{16,128}$/;
const MIB = 1024 * 1024;

function listarArquivos(raiz) {
  const out = [];
  const andar = (d) => {
    for (const nome of readdirSync(d).sort()) {
      const c = join(d, nome);
      if (statSync(c).isDirectory()) andar(c);
      else out.push(c);
    }
  };
  andar(raiz);
  return out;
}

export function criarServidor(opcoes = {}) {
  const pasta = realpathSync(resolve(opcoes.pasta || join(AQUI, '..', '..', 'crates', 'servico', 'web')));
  const origensApps = Array.isArray(opcoes.origensApps) ? opcoes.origensApps : [];
  const cspPagina = origensApps.length
    ? CSP.replace("frame-src 'self';", `frame-src 'self' ${origensApps.join(' ')};`)
    : CSP;
  const cabPagina = { ...CABECALHOS_PAGINA, 'Content-Security-Policy': cspPagina };
  const mundo = new Mundo();
  if (origensApps.length && mundo.apps[0]) {
    mundo.apps[0].url_isolada = `${origensApps[0]}/achados`;
  }
  const h = createHash('sha256');
  for (const f of listarArquivos(pasta)) h.update(f.slice(pasta.length)).update(readFileSync(f));
  const versao = h.digest('hex').slice(0, 12);

  // credenciais aleatórias por execução (nada fixo no repositório)
  const contas = new Map(); // pessoa → { senha }
  const tokens = new Map(); // sha256(token) → pessoa
  const sessoesWeb = new Map(); // sha256(id) → { pessoa, revogada }
  const senhaAna = opcoes.senha || randomBytes(12).toString('base64url');
  contas.set('ana', { senha: senhaAna });
  const senhaBia = randomBytes(12).toString('base64url');
  contas.set('bia', { senha: senhaBia });
  const senhaCaio = randomBytes(12).toString('base64url');
  contas.set('caio', { senha: senhaCaio });
  const tokenAna = opcoes.token || randomBytes(32).toString('base64url');
  // bia (papel usuario) também tem token, para conferir a visão de usuário comum (S-22)
  const tokenBia = randomBytes(32).toString('base64url');
  // caio (escopo_acesso: so_apps) para conferir ocultação e bloqueio 403 de contas só de apps
  const tokenCaio = randomBytes(32).toString('base64url');
  const resumo = (x) => createHash('sha256').update(String(x)).digest('hex');
  tokens.set(resumo(tokenAna), 'ana');
  tokens.set(resumo(tokenBia), 'bia');
  tokens.set(resumo(tokenCaio), 'caio');

  const falhas = [];
  const atrasosArea = new Map(); // area → ms (para testar PS-G9 em tw-playwright)
  const registro = [];
  const idem = new Map();
  const tentativasLogin = new Map(); // chave → [instantes]
  const clientesSSE = new Set();
  let origens = [];

  const cache = new Map();
  function arquivo(rel) {
    if (rel.includes('\0') || rel.includes('\\')) return null;
    const alvo = resolve(pasta, '.' + sep + rel);
    if (alvo !== pasta && !alvo.startsWith(pasta + sep)) return null;
    let real;
    try {
      real = realpathSync(alvo);
    } catch {
      return null;
    }
    if (!real.startsWith(pasta + sep)) return null; // C-7: link simbólico para fora
    try {
      if (!statSync(real).isFile()) return null;
    } catch {
      return null;
    }
    if (cache.has(real)) return cache.get(real);
    let corpo = readFileSync(real);
    const ext = extname(real);
    if (rel === 'index.html') corpo = Buffer.from(corpo.toString('utf8').replace(/"\/ativos\//g, `"/ativos/v${versao}/`));
    const etag = `"${createHash('sha256').update(corpo).digest('base64url').slice(0, 22)}"`;
    const item = { corpo, gz: TEXTUAL.has(ext) ? gzipSync(corpo, { level: 9 }) : null, tipo: TIPOS[ext] || 'application/octet-stream', etag };
    cache.set(real, item);
    return item;
  }

  function servirArquivo(req, res, rel, cacheControl, extras = {}) {
    const a = arquivo(rel);
    if (!a) {
      res.writeHead(404, { ...cabPagina, 'Content-Type': 'text/plain; charset=utf-8', 'Cache-Control': 'no-store' });
      res.end('não encontrado');
      return;
    }
    const cab = { ...cabPagina, 'Content-Type': a.tipo, 'Cache-Control': cacheControl, ETag: a.etag, 'X-Versao-Ativos': versao, Vary: 'Accept-Encoding', ...extras };
    if (req.headers['if-none-match'] === a.etag) {
      res.writeHead(304, cab);
      res.end();
      return;
    }
    const aceitaGz = /\bgzip\b/.test(req.headers['accept-encoding'] || '');
    if (a.gz && aceitaGz) {
      cab['Content-Encoding'] = 'gzip';
      res.writeHead(200, cab);
      res.end(req.method === 'HEAD' ? undefined : a.gz);
    } else {
      res.writeHead(200, cab);
      res.end(req.method === 'HEAD' ? undefined : a.corpo);
    }
  }

  // ---------- Respostas JSON ----------
  function json(res, status, corpo, extra = {}) {
    const txt = JSON.stringify(corpo);
    res.writeHead(status, {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Versao-Ativos': versao,
      ...extra,
    });
    res.end(txt);
  }
  function erro(res, status, codigo, mensagem, pode_repetir = false, extra = {}, cab = {}) {
    json(res, status, { ok: false, erro: { codigo, mensagem, pode_repetir, ...extra } }, cab);
  }

  // ---------- Autenticação (S-5, C-11..C-13) ----------
  function cookies(req) {
    const out = {};
    for (const parte of String(req.headers.cookie || '').split(';')) {
      const i = parte.indexOf('=');
      if (i > 0) out[parte.slice(0, i).trim()] = parte.slice(i + 1).trim();
    }
    return out;
  }
  function autenticar(req) {
    const a = req.headers.authorization;
    if (a && /^Bearer\s+/i.test(a)) {
      const t = a.replace(/^Bearer\s+/i, '').trim();
      const p = tokens.get(resumo(t));
      if (!p) return null;
      return { ...mundo.pessoas.get(p), tipo_ator: 'pessoa', modo: 'bearer' };
    }
    const c = cookies(req).portal_sessao;
    if (c) {
      const sw = sessoesWeb.get(resumo(c));
      if (sw && !sw.revogada) return { ...mundo.pessoas.get(sw.pessoa), tipo_ator: 'pessoa', modo: 'cookie', idSessao: resumo(c) };
    }
    return null;
  }
  function origemPermitida(o) {
    return origens.includes(o);
  }
  /** C-15 / S-6. Devolve mensagem de recusa ou null. */
  function conferirOrigem(req, eu, sse) {
    const o = req.headers.origin;
    if (o !== undefined) return origemPermitida(o) ? null : 'Origem não permitida.';
    if (!eu || eu.modo === 'bearer') return null;
    if (!sse) return 'Mutação por cookie exige cabeçalho Origin.';
    const sfs = req.headers['sec-fetch-site'];
    if (sfs === 'same-origin') return null;
    if (sfs === 'cross-site' || sfs === 'same-site') return 'Fluxo de outra origem.';
    const ref = req.headers.referer;
    if (ref) {
      try {
        if (origemPermitida(new URL(ref).origin)) return null;
      } catch {
        // cai na recusa
      }
    }
    return 'Fluxo sem Origin, Sec-Fetch-Site nem Referer permitidos.';
  }

  function lerCorpo(req, limite) {
    return new Promise((ok, falha) => {
      const partes = [];
      let total = 0;
      let estourou = false;
      req.on('data', (c) => {
        if (estourou) return; // descarta o resto sem guardar
        total += c.length;
        if (total > limite) {
          // S-45: recusa antes de gravar; responde 413 (S-44) em vez de
          // derrubar a conexão, e só depois fecha para não ler mais nada
          estourou = true;
          partes.length = 0;
          falha(Object.assign(new Error('grande'), { grande: true }));
          return;
        }
        partes.push(c);
      });
      req.on('end', () => ok(Buffer.concat(partes).toString('utf8')));
      req.on('error', falha);
    });
  }

  // ---------- SSE (S-42, C-21) ----------
  function abrirSSE(req, res, eu, sessao, area = null) {
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Versao-Ativos': versao,
      Connection: 'keep-alive',
    });
    const u = new URL(req.url, 'http://x');
    const brutoCursor = String(req.headers['last-event-id'] || u.searchParams.get('desde_seq') || u.searchParams.get('desde_evento') || '').trim();
    let desde = 0;
    if (brutoCursor) {
      const m = /^g1:(\d+)$/.exec(brutoCursor);
      if (!m) {
        const ult = mundo.eventos.length ? mundo.eventos[mundo.eventos.length - 1].evento_id : 0;
        res.write(`event: reconectar\ndata: ${JSON.stringify({ motivo: 'ressincronizar', seq_atual: `g1:${ult}` })}\n\n`);
        res.end();
        return;
      }
      desde = Number(m[1]);
    }
    const cli = { res, eu, sessao, ultimo: desde, idSessao: eu.idSessao };
    const daArea = (env) => {
      if (!area || !env.sessao) return true;
      const s = mundo.sessoes.get(env.sessao);
      return !!s && (s.area || 'trabalho') === area;
    };
    const visivel = (env) => (sessao ? env.sessao === sessao : mundo.eventoGlobal(env, eu.pessoa, eu.papel) && daArea(env));
    const escrever = (env) => {
      if (env.evento_id == null) {
        res.write(`event: ${env.nome}\ndata: ${JSON.stringify(env)}\n\n`);
      } else {
        if (env.evento_id <= cli.ultimo) return; // deduplicação por seq_global
        cli.ultimo = env.evento_id;
        res.write(`id: g1:${env.evento_id}\nevent: ${env.nome}\ndata: ${JSON.stringify(env)}\n\n`);
      }
      if (res.writableLength > 4 * MIB) {
        // contrapressão: avisa e derruba (S-42 / CM-29)
        res.write(`event: reconectar\ndata: ${JSON.stringify({ motivo: 'atraso', desde_seq: `g1:${cli.ultimo}`, ultimo_evento_id: cli.ultimo })}\n\n`);
        res.end();
      }
    };
    cli.escrever = (env) => {
      if (visivel(env)) escrever(env);
    };
    // retomada: primeiro o gravado após `desde` (só quando o cliente pediu), depois ao vivo
    if (desde > 0 || sessao) for (const env of mundo.eventos) if (env.evento_id > desde && visivel(env)) escrever(env);
    res.write(': conectado\n\n');
    clientesSSE.add(cli);
    const vivo = setInterval(() => res.write(': vivo\n\n'), 20000);
    const fim = () => {
      clearInterval(vivo);
      clientesSSE.delete(cli);
    };
    req.on('close', fim);
    res.on('close', fim);
  }
  mundo.ouvintes.add((env) => {
    for (const c of clientesSSE) c.escrever(env);
  });

  // ---------- Roteamento da API ----------
  const rotas = [];
  const rota = (metodo, padrao, fn, opc = {}) => rotas.push({ metodo, re: new RegExp(`^${padrao}$`), fn, opc });
  const donoOuAut = (n, eu) => n.dono === eu.pessoa || (Array.isArray(n.autorizados) && n.autorizados.includes(eu.pessoa));
  const visivelNo = (n, eu) => eu.papel === 'administrador' || donoOuAut(n, eu);
  const veAutorizados = (n, eu) => n.dono === eu.pessoa || eu.papel === 'administrador';
  // api-v1: rotas de comando respondem { ok, resultado: {...}, repetida? }
  const comResultado = (res, resultado, extra = {}) => json(res, 200, { ok: true, ...extra, resultado });
  const sessaoDe = (res, eu, id) => {
    if (!RE_ID.test(id)) {
      erro(res, 400, 'pedido.campo_invalido', 'Identificador de sessão inválido.', false, { detalhes: { campo: 'sessao' } });
      return null;
    }
    const s = mundo.sessoes.get(id);
    if (!s) {
      erro(res, 404, 'sessao.nao_encontrada', 'Sessão não encontrada.');
      return null;
    }
    if (s.dono !== eu.pessoa) {
      erro(res, 403, 'acesso.negado', 'Você não tem permissão para esta sessão.');
      return null;
    }
    return s;
  };
  const noConectado = (res, n) => {
    if (n.estado_conexao !== 'conectado') {
      erro(res, 503, 'no_desconectado', 'O nó não está conectado agora.', true);
      return false;
    }
    return true;
  };

  const esperarAtrasoArea = async (area) => {
    const ms = atrasosArea.get(area) || 0;
    if (ms > 0) await new Promise((r) => setTimeout(r, ms));
  };
  const orqArea = (area) => mundo.orqPorArea.get(area) || mundo.orqPorArea.get('trabalho') || {};
  const areaAtivaDe = (eu) => mundo.areaAtivaPorPessoa.get(eu.pessoa) || 'trabalho';
  const areaAutorizada = (id) => {
    const a = mundo.areas.get(String(id || ''));
    return !!a && !a.arquivada;
  };
  const areasLista = (incluirArq = false) => [...mundo.areas.values()].filter((a) => incluirArq || !a.arquivada);
  // Formas do backend: resumo da sessão (sem caminho) e item de GET /areas (caminho só pra admin).
  const resumoSessao = (a) => ({ id: a.id, nome: a.nome, cor: a.cor, arquivada: a.arquivada, pendencias: a.pendencias, somente_leitura: a.somente_leitura === true });
  const itemArea = (a, admin) => {
    const o = { id: a.id, nome: a.nome, descricao: a.descricao || '', cor: a.cor, origem: a.origem || 'pasta_existente', arquivada: a.arquivada, membros_qtd: 1, somente_leitura: a.somente_leitura === true, etag: a.etag };
    if (admin) o.caminho = a.pasta;
    return o;
  };

  const lojaIdeias = criarLojaIdeias({ mundo, orqArea, areaAtivaDe });
  lojaIdeias.registrarRotas({ rota, json, erro });

  rota('GET', '/api/v1/sessao-web/atual', (req, res, eu) => json(res, 200, {
    ok: true,
    autenticado: true,
    pessoa: eu.pessoa,
    nome: eu.nome,
    papel: eu.papel,
    tipo_ator: eu.tipo_ator || 'pessoa',
    escopo_acesso: eu.escopo_acesso || 'completo',
    modo_auth: eu.modo,
    versao_ativos: versao,
    area_ativa: areaAtivaDe(eu),
    areas: areasLista(false).map(resumoSessao),
    capacidades: { orquestracao: true, apps: true, arquivos_vps: true, navegador_interno: true, terminal: true },
    origens_apps_permitidas: origensApps.length ? origensApps : ['https://apps.nucleo.teste'],
  }));
  rota('PUT', '/api/v1/sessao-web/area-ativa', (req, res, eu, _, corpo) => {
    const a = String(corpo.area || '').trim();
    const reg = mundo.areas.get(a);
    if (!reg) return erro(res, 404, 'area.nao_encontrada', 'Área não encontrada.');
    if (reg.arquivada) return erro(res, 409, 'recurso.conflito', 'Esta área está arquivada.');
    mundo.areaAtivaPorPessoa.set(eu.pessoa, a);
    json(res, 200, { ok: true, area_ativa: a });
  });
  // C11 (c11_rede.rs `estado_impl`): o servidor real sempre tem esta rota, e a faixa de rede
  // (lazy/n4t-faixa-rede.js) a consulta ao carregar; sem ela o simulador dava 404 no console.
  // Resposta de instalação nova: os padrões de `rede_config` (migração 051), sem alteração aberta,
  // sem cota (interface WAN vazia) e sem ajudante. Membro recebe só o resumo dele.
  rota('GET', '/api/v1/rede/estado', (req, res, eu) => {
    if (eu.papel !== 'administrador') return json(res, 200, { ok: true, contagem_ligada: true, visibilidade: 'proprias_entidades' });
    return json(res, 200, {
      ok: true, contagem_ligada: true, interface_wan: '', gestao_firewall: 'somente_leitura', gestor_detectado: null,
      portas_emergencia: [22], banda_ligada: false, escudo_l7: 'desligado', escudo_l4: 'desligado',
      alteracao_aberta: null, cota: null, deriva: null, ajudante: false, etag: 'sim-rede-0',
    });
  });
  rota('GET', '/api/v1/areas', (req, res, eu) => {
    const u = new URL(req.url, 'http://x');
    const inc = u.searchParams.get('incluir_arquivadas') === '1';
    json(res, 200, { ok: true, areas: areasLista(inc).map((a) => itemArea(a, eu.papel === 'administrador')) });
  });
  rota('POST', '/api/v1/areas', (req, res, eu, _, corpo) => {
    if (eu.papel !== 'administrador') return erro(res, 403, 'acesso.negado', 'Somente administradores criam áreas.');
    const id = String(corpo.id || '').trim().toLowerCase();
    const nome = String(corpo.nome || '').trim();
    if (!/^[a-z0-9][a-z0-9-]{0,30}$/.test(id) || !nome) return erro(res, 400, 'pedido.campo_invalido', 'Slug ou nome de área inválido.');
    if (mundo.areas.has(id)) return erro(res, 409, 'area.duplicada', 'Já existe uma área com este identificador.');
    const origem = String(corpo.origem || 'vazia');
    if (!['vazia', 'pasta_existente', 'promover_pasta', 'repositorio'].includes(origem)) return erro(res, 400, 'pedido.campo_invalido', 'origem inválida.');
    const nova = { id, nome, cor: String(corpo.cor || 'azul'), origem, pasta: String(origem === 'pasta_existente' && corpo.caminho ? corpo.caminho : `/srv/exemplo/areas/${id}`), arquivada: false, pendencias: 0, etag: 'v1' };
    mundo.areas.set(id, nova);
    mundo.arquivosPorArea.set(id, new Map());
    mundo.orqPorArea.set(id, { duvidas: [], avisos: [], entregas: [], lotes: [], regras_subida: [], funcionarios: [], startups: [], setores: [], memorias: [], tarefas: [], agendados: [], rotinas: [], fontes: [], webhook_entregas: [], eventos_orq: [], chaves_evento: [], regras_gatilho: [], drive: [], wiki_projetos: [], wiki_paginas: [], conectores: [] });
    json(res, 201, { ok: true, area: itemArea(nova, true) });
  });
  rota('PATCH', '/api/v1/areas/([^/]+)', (req, res, eu, [id], corpo) => {
    if (eu.papel !== 'administrador') return erro(res, 403, 'acesso.negado', 'Somente administradores editam áreas.');
    const reg = mundo.areas.get(id);
    if (!reg) return erro(res, 404, 'area.nao_encontrada', 'Área não encontrada.');
    if (corpo.etag_base && corpo.etag_base !== reg.etag) return erro(res, 409, 'area.conflito', 'Área alterada concorrentemente.');
    if (typeof corpo.nome === 'string' && corpo.nome.trim()) reg.nome = corpo.nome.trim();
    if (typeof corpo.cor === 'string') reg.cor = corpo.cor;
    if (typeof corpo.caminho === 'string' && corpo.caminho.trim() !== reg.pasta) return erro(res, 400, 'pedido.invalido', 'Não é permitido alterar o caminho de uma área após a criação (PS-A1).');
    reg.etag = `v${Number(reg.etag.slice(1) || 1) + 1}`;
    json(res, 200, { ok: true, area: itemArea(reg, true) });
  });
  rota('POST', '/api/v1/areas/([^/]+)/arquivar', (req, res, eu, [id]) => {
    if (eu.papel !== 'administrador') return erro(res, 403, 'acesso.negado', 'Somente administradores arquivam áreas.');
    if (id === 'trabalho') return erro(res, 400, 'area.padrao', 'A área principal não pode ser arquivada.');
    const reg = mundo.areas.get(id);
    if (!reg) return erro(res, 404, 'area.nao_encontrada', 'Área não encontrada.');
    reg.arquivada = true;
    json(res, 200, { ok: true, area: itemArea(reg, true) });
  });
  rota('POST', '/api/v1/areas/([^/]+)/desarquivar', (req, res, eu, [id]) => {
    if (eu.papel !== 'administrador') return erro(res, 403, 'acesso.negado', 'Somente administradores reativam áreas.');
    const reg = mundo.areas.get(id);
    if (!reg) return erro(res, 404, 'area.nao_encontrada', 'Área não encontrada.');
    reg.arquivada = false;
    json(res, 200, { ok: true, area: itemArea(reg, true) });
  });
  rota('GET', '/api/v1/apps', (req, res) => {
    json(res, 200, { ok: true, apps: mundo.apps, fixados: mundo.appsFixados, origens_permitidas: origensApps.length ? origensApps : ['https://apps.nucleo.teste'] });
  });
  rota('PUT', '/api/v1/apps/fixados', (req, res, eu, _, corpo) => {
    if (Array.isArray(corpo.fixados)) mundo.appsFixados = corpo.fixados.slice(0, 6).map(String);
    json(res, 200, { ok: true, fixados: mundo.appsFixados });
  });
  // ---------- Rotas Onda 2: Arquivos da VPS (/api/v1/areas/{area}/arquivos/*) ----------
  const RE_AREA_ID = /^[a-z0-9][a-z0-9-]{0,30}$/;
  const MIMES_CONTEUDO_SEGUROS = new Set([
    'image/png', 'image/jpeg', 'image/webp', 'image/gif', 'image/avif', 'image/bmp', 'image/x-icon', 'image/svg+xml',
    'video/mp4', 'video/webm', 'video/quicktime', 'video/x-matroska', 'video/ogg',
    'audio/mpeg', 'audio/wav', 'audio/ogg', 'audio/mp4', 'audio/flac', 'audio/webm', 'audio/aac',
  ]);
  const ehExecAuto = (cam) => {
    const c = String(cam || '').toLowerCase();
    return c === '.mcp.json' || c === '.envrc' || /^\.claude\/settings[^/]*\.json$/.test(c)
      || c.startsWith('.claude/hooks/') || c.startsWith('.codex/') || c.startsWith('.husky/')
      || c.startsWith('.githooks/') || c.startsWith('.github/workflows/');
  };
  const ehOcultoGit = (cam) => String(cam || '').split('/').some((s) => s.toLowerCase() === '.git');
  const ehTrancado = (cam) => {
    const segs = String(cam || '').normalize('NFC').split('/').map((s) => s.toLowerCase());
    if (segs.some((s) => ['.secrets', '.ssh', '.gnupg', '.aws', '.azure', '.kube', '.docker', '.password-store'].includes(s))) return true;
    const base = segs[segs.length - 1] || '';
    if (base === '.env' || (base.startsWith('.env.') && !['.env.example', '.env.sample', '.env.template', '.env.dist'].includes(base)) || base.endsWith('.env')) return true;
    if (['.envrc', '.npmrc', '.yarnrc.yml', '.pypirc', '.netrc', '_netrc', '.git-credentials', '.pgpass', '.my.cnf', 'auth.json', 'storagestate.json'].includes(base)) return true;
    if (/\.(pem|key|p12|pfx|jks|keystore|kdbx|cookies)$/.test(base)) return true;
    if (/^(id_rsa|id_dsa|id_ecdsa|id_ed25519)$/.test(base)) return true;
    if (segs.join('/') === '.claude/settings.local.json') return true;
    return false;
  };
  const validarCaminhoRel = (bruto, permitirVazio = false) => {
    const s = String(bruto ?? '');
    if (!s) return permitirVazio ? '' : null;
    if (s.length > 1024 || s.startsWith('/') || s.includes('\\') || /[\u0000-\u001f\u007f]/.test(s)) return null;
    const segs = s.split('/');
    if (segs.length > 64 || segs.some((x) => !x || x === '.' || x === '..' || x.length > 255)) return null;
    return s;
  };
  const conferirFetchMeta = (req, res, eu) => {
    if (eu && eu.modo === 'cookie') {
      const sfs = req.headers['sec-fetch-site'];
      if (sfs && sfs !== 'same-origin' && sfs !== 'none') {
        erro(res, 403, 'acesso.origem', 'Sec-Fetch-Site não permitido (PS-A5).');
        return false;
      }
    }
    return true;
  };
  const mapaArquivosArea = (res, eu, areaId) => {
    if (!RE_AREA_ID.test(areaId)) {
      erro(res, 400, 'pedido.campo_invalido', 'Identificador de área inválido.');
      return null;
    }
    const a = mundo.areas.get(areaId);
    if (!a || a.arquivada) {
      erro(res, eu.papel === 'administrador' ? 404 : 403, 'acesso.negado', 'Área indisponível ou sem permissão.');
      return null;
    }
    if (!mundo.arquivosPorArea.has(areaId)) mundo.arquivosPorArea.set(areaId, new Map());
    return { area: a, mapa: mundo.arquivosPorArea.get(areaId) };
  };
  const resumirArvore = (it) => ({
    nome: it.nome,
    caminho: it.caminho,
    tipo: it.tipo,
    tamanho: it.trancado ? null : it.tamanho,
    modificado_em: it.trancado ? null : it.modificado_em,
    mime: it.trancado ? null : it.mime,
    trancado: !!it.trancado,
    destino_interno: it.tipo === 'link' ? (it.destino_interno || null) : null,
    anomalia_unicode: /[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/.test(it.nome),
    execucao_automatica: !!it.execucao_automatica,
  });
  const encDisposition = (nome) => encodeURIComponent(String(nome || 'arquivo')).replace(/[!'()*]/g, (c) => `%${c.charCodeAt(0).toString(16).toUpperCase()}`);
  const publicarArquivoAlterado = (areaId, caminho, acao) => {
    mundo.publicar(null, 'arquivo.alterado', { area: areaId, caminho, acao }, { visivelPara: () => true });
  };

  rota('GET', '/api/v1/areas/([^/]+)/arquivos/arvore', async (req, res, eu, [areaId]) => {
    if (!conferirFetchMeta(req, res, eu)) return;
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    await esperarAtrasoArea(areaId);
    const u = new URL(req.url, 'http://x');
    const cam = validarCaminhoRel(u.searchParams.get('caminho') || '', true);
    if (cam === null) return erro(res, 400, 'arquivo.caminho_invalido', 'Caminho inválido (PS-A2).');
    if (ehOcultoGit(cam)) return erro(res, 404, 'arquivo.nao_encontrado', 'Não encontrado.');
    if (cam && ehTrancado(cam)) return erro(res, 403, 'arquivo.trancado', 'Item trancado (PS-A6).');
    const prefixo = cam ? `${cam}/` : '';
    const itens = [];
    for (const it of ctx.mapa.values()) {
      if (ehOcultoGit(it.caminho)) continue;
      if (cam && !it.caminho.startsWith(prefixo)) continue;
      const resto = cam ? it.caminho.slice(prefixo.length) : it.caminho;
      if (!resto || resto.includes('/')) continue;
      itens.push(resumirArvore(it));
    }
    const limite = Math.min(3000, Math.max(1, Number(u.searchParams.get('limite')) || 500));
    json(res, 200, { ok: true, area: areaId, caminho: cam, itens: itens.slice(0, limite), total: itens.length, truncado: itens.length > limite, proximo_cursor: null }, { 'Cross-Origin-Resource-Policy': 'same-origin' });
  });

  rota('GET', '/api/v1/areas/([^/]+)/arquivos/buscar', async (req, res, eu, [areaId]) => {
    if (!conferirFetchMeta(req, res, eu)) return;
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    const u = new URL(req.url, 'http://x');
    const q = (u.searchParams.get('q') || '').trim().toLowerCase();
    if (!q || q.length > 120) return erro(res, 400, 'pedido.campo_invalido', 'Consulta q inválida.');
    const limite = Math.min(200, Math.max(1, Number(u.searchParams.get('limite')) || 50));
    const achados = [];
    for (const it of ctx.mapa.values()) {
      if (ehOcultoGit(it.caminho)) continue;
      if (it.caminho.toLowerCase().includes(q) || it.nome.toLowerCase().includes(q)) achados.push(resumirArvore(it));
    }
    json(res, 200, { ok: true, itens: achados.slice(0, limite), truncado: achados.length > limite }, { 'Cross-Origin-Resource-Policy': 'same-origin' });
  });

  rota('GET', '/api/v1/areas/([^/]+)/arquivos/texto', async (req, res, eu, [areaId]) => {
    if (!conferirFetchMeta(req, res, eu)) return;
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    await esperarAtrasoArea(areaId);
    const u = new URL(req.url, 'http://x');
    const cam = validarCaminhoRel(u.searchParams.get('caminho'));
    if (!cam) return erro(res, 400, 'arquivo.caminho_invalido', 'Caminho inválido (PS-A2).');
    if (ehOcultoGit(cam)) return erro(res, 404, 'arquivo.nao_encontrado', 'Não encontrado.');
    if (ehTrancado(cam)) return erro(res, 403, 'arquivo.trancado', 'Item protegido pela política de segurança (PS-A6).');
    const it = ctx.mapa.get(cam);
    if (!it || it.tipo !== 'arquivo') return erro(res, 404, 'arquivo.nao_encontrado', 'Arquivo não encontrado.');
    if (it.trancado) return erro(res, 403, 'arquivo.trancado', 'Item protegido pela política de segurança (PS-A6).');
    if (it.conteudo === null) return erro(res, 415, 'arquivo.binario', 'Arquivo binário não legível como texto UTF-8.');
    const anomalia = /[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/.test(it.conteudo + it.caminho);
    json(res, 200, {
      ok: true,
      caminho: it.caminho,
      tamanho: it.bytes.length,
      modificado_em: it.modificado_em,
      etag: it.etag,
      mime: it.mime,
      conteudo: it.conteudo,
      anomalia_unicode: anomalia,
      somente_leitura: ctx.area.somente_leitura === true || it.somente_leitura === true,
      execucao_automatica: it.execucao_automatica === true || ehExecAuto(it.caminho),
    }, { 'Cross-Origin-Resource-Policy': 'same-origin' });
  });

  const handlerConteudo = async (req, res, eu, [areaId]) => {
    if (!conferirFetchMeta(req, res, eu)) return;
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    await esperarAtrasoArea(areaId);
    const u = new URL(req.url, 'http://x');
    const cam = validarCaminhoRel(u.searchParams.get('caminho'));
    if (!cam) return erro(res, 400, 'arquivo.caminho_invalido', 'Caminho inválido (PS-A2).');
    if (ehOcultoGit(cam)) return erro(res, 404, 'arquivo.nao_encontrado', 'Não encontrado.');
    if (ehTrancado(cam)) return erro(res, 403, 'arquivo.trancado', 'Item protegido pela política de segurança (PS-A6).');
    const it = ctx.mapa.get(cam);
    if (!it || it.tipo !== 'arquivo') return erro(res, 404, 'arquivo.nao_encontrado', 'Arquivo não encontrado.');
    if (it.trancado) return erro(res, 403, 'arquivo.trancado', 'Item protegido pela política de segurança (PS-A6).');

    const buf = it.bytes;
    const total = buf.length;
    const mime = MIMES_CONTEUDO_SEGUROS.has(it.mime) ? it.mime : 'application/octet-stream';
    const cabBase = {
      'Content-Type': mime,
      'Content-Disposition': `attachment; filename*=UTF-8''${encDisposition(it.nome)}`,
      'Content-Security-Policy': CSP_CONTEUDO,
      'X-Content-Type-Options': 'nosniff',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Referrer-Policy': 'no-referrer',
      'Cache-Control': 'no-store',
      'Accept-Ranges': 'bytes',
      ETag: it.etag,
    };

    if (req.headers['if-none-match'] === it.etag) {
      res.writeHead(304, cabBase);
      res.end();
      return;
    }

    const rangeCab = req.headers.range;
    const ifRange = req.headers['if-range'];
    const aplicarRange = !!rangeCab && (!ifRange || ifRange === it.etag);
    if (aplicarRange && /^bytes=/i.test(rangeCab)) {
      const espec = rangeCab.slice(6).trim();
      if (espec.includes(',')) {
        res.writeHead(416, { ...cabBase, 'Content-Range': `bytes */${total}` });
        res.end();
        return;
      }
      const m = /^(\d*)-(\d*)$/.exec(espec);
      if (m && (m[1] !== '' || m[2] !== '')) {
        let ini;
        let fim;
        if (m[1] === '') {
          const suf = Number(m[2]);
          if (suf <= 0 || total === 0) {
            res.writeHead(416, { ...cabBase, 'Content-Range': `bytes */${total}` });
            res.end();
            return;
          }
          ini = Math.max(0, total - suf);
          fim = total - 1;
        } else {
          ini = Number(m[1]);
          fim = m[2] === '' ? total - 1 : Math.min(total - 1, Number(m[2]));
        }
        if (ini >= total || ini > fim) {
          res.writeHead(416, { ...cabBase, 'Content-Range': `bytes */${total}` });
          res.end();
          return;
        }
        const fatia = buf.subarray(ini, fim + 1);
        res.writeHead(206, {
          ...cabBase,
          'Content-Range': `bytes ${ini}-${fim}/${total}`,
          'Content-Length': String(fatia.length),
        });
        res.end(req.method === 'HEAD' ? undefined : fatia);
        return;
      }
    }

    res.writeHead(200, { ...cabBase, 'Content-Length': String(total) });
    res.end(req.method === 'HEAD' ? undefined : buf);
  };
  rota('GET', '/api/v1/areas/([^/]+)/arquivos/conteudo', handlerConteudo);
  rota('HEAD', '/api/v1/areas/([^/]+)/arquivos/conteudo', handlerConteudo);

  rota('GET', '/api/v1/areas/([^/]+)/arquivos/previa', async (req, res, eu, [areaId]) => {
    if (!conferirFetchMeta(req, res, eu)) return;
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    await esperarAtrasoArea(areaId);
    const u = new URL(req.url, 'http://x');
    const cam = validarCaminhoRel(u.searchParams.get('caminho'));
    if (!cam) return erro(res, 400, 'arquivo.caminho_invalido', 'Caminho inválido (PS-A2).');
    if (ehOcultoGit(cam)) return erro(res, 404, 'arquivo.nao_encontrado', 'Não encontrado.');
    if (ehTrancado(cam)) return erro(res, 403, 'arquivo.trancado', 'Item protegido (PS-A6).');
    if (!/\.(html|htm)$/i.test(cam)) return erro(res, 415, 'arquivo.tipo_invalido', 'A prévia aceita apenas .html e .htm.');
    const it = ctx.mapa.get(cam);
    if (!it || it.tipo !== 'arquivo' || it.trancado) return erro(res, 404, 'arquivo.nao_encontrado', 'Arquivo não encontrado.');
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Security-Policy': CSP_PREVIA,
      'X-DNS-Prefetch-Control': 'off',
      'Referrer-Policy': 'no-referrer',
      'X-Content-Type-Options': 'nosniff',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Cache-Control': 'no-store',
    });
    res.end(it.bytes);
  });

  rota('GET', '/api/v1/areas/([^/]+)/arquivos/pdf/meta', async (req, res, eu, [areaId]) => {
    if (!conferirFetchMeta(req, res, eu)) return;
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    await esperarAtrasoArea(areaId);
    const u = new URL(req.url, 'http://x');
    const cam = validarCaminhoRel(u.searchParams.get('caminho'));
    if (!cam) return erro(res, 400, 'arquivo.caminho_invalido', 'Caminho inválido.');
    if (ehTrancado(cam)) return erro(res, 403, 'arquivo.trancado', 'Item protegido (PS-A6).');
    const it = ctx.mapa.get(cam);
    if (!it || it.tipo !== 'arquivo') return erro(res, 404, 'arquivo.nao_encontrado', 'PDF não encontrado.');
    if (!it.bytes.subarray(0, 1024).toString('latin1').includes('%PDF-')) return erro(res, 415, 'arquivo.nao_pdf', 'Não deu pra mostrar. Baixar?');
    json(res, 200, { ok: true, caminho: it.caminho, etag: it.etag, paginas: it.paginas || 1, tamanho: it.bytes.length, modificado_em: it.modificado_em }, { 'Cross-Origin-Resource-Policy': 'same-origin' });
  });

  rota('GET', '/api/v1/areas/([^/]+)/arquivos/pdf/pagina/(\\d+)', async (req, res, eu, [areaId, numStr]) => {
    if (!conferirFetchMeta(req, res, eu)) return;
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    await esperarAtrasoArea(areaId);
    const u = new URL(req.url, 'http://x');
    const cam = validarCaminhoRel(u.searchParams.get('caminho'));
    if (!cam) return erro(res, 400, 'arquivo.caminho_invalido', 'Caminho inválido.');
    if (ehTrancado(cam)) return erro(res, 403, 'arquivo.trancado', 'Item protegido (PS-A6).');
    const it = ctx.mapa.get(cam);
    if (!it || it.tipo !== 'arquivo' || !Array.isArray(it.pdfPaginas)) return erro(res, 404, 'arquivo.nao_encontrado', 'Página não encontrada.');
    const n = Number(numStr);
    if (!Number.isInteger(n) || n < 1 || n > it.pdfPaginas.length) return erro(res, 404, 'pdf.pagina_invalida', 'Página fora da faixa.');
    const png = it.pdfPaginas[n - 1];
    res.writeHead(200, {
      'Content-Type': 'image/png',
      'Content-Length': String(png.length),
      'Content-Security-Policy': CSP_CONTEUDO,
      'X-Content-Type-Options': 'nosniff',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Cache-Control': 'no-store',
    });
    res.end(png);
  });

  rota('GET', '/api/v1/areas/([^/]+)/arquivos/pdf/original', async (req, res, eu, [areaId]) => {
    if (!conferirFetchMeta(req, res, eu)) return;
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    const u = new URL(req.url, 'http://x');
    const cam = validarCaminhoRel(u.searchParams.get('caminho'));
    if (!cam) return erro(res, 400, 'arquivo.caminho_invalido', 'Caminho inválido.');
    if (ehTrancado(cam)) return erro(res, 403, 'arquivo.trancado', 'Item protegido (PS-A6).');
    const it = ctx.mapa.get(cam);
    if (!it || it.tipo !== 'arquivo' || !it.bytes.subarray(0, 1024).toString('latin1').includes('%PDF-')) return erro(res, 404, 'arquivo.nao_encontrado', 'PDF não encontrado.');
    res.writeHead(200, {
      'Content-Type': 'application/pdf',
      'Content-Disposition': `inline; filename*=UTF-8''${encDisposition(it.nome)}`,
      'Content-Security-Policy': CSP_CONTEUDO,
      'X-Content-Type-Options': 'nosniff',
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Cache-Control': 'no-store',
      'Content-Length': String(it.bytes.length),
    });
    res.end(it.bytes);
  });

  rota('PUT', '/api/v1/areas/([^/]+)/arquivos/conteudo', (req, res, eu, [areaId], corpo) => {
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    if (ctx.area.somente_leitura === true) return erro(res, 403, 'area.somente_leitura', 'Área em modo somente leitura.');
    const cam = validarCaminhoRel(corpo.caminho);
    if (!cam) return erro(res, 400, 'arquivo.caminho_invalido', 'Caminho inválido.');
    if (ehOcultoGit(cam) || ehTrancado(cam)) return erro(res, 403, 'arquivo.trancado', 'Escrita proibida neste caminho (PS-A6).');
    const it = ctx.mapa.get(cam);
    if (!it || it.tipo !== 'arquivo') return erro(res, 404, 'arquivo.nao_encontrado', 'Arquivo não encontrado.');
    if (it.somente_leitura) return erro(res, 403, 'area.somente_leitura', 'Arquivo em modo somente leitura.');
    if ((it.execucao_automatica || ehExecAuto(cam)) && (eu.papel !== 'administrador' || corpo.confirmacao_execucao !== true)) {
      return erro(res, 403, 'arquivo.execucao_automatica', 'Escrita em arquivo de execução automática exige administrador e confirmação explícita (PS-A7).');
    }
    if (corpo.etag_base && corpo.etag_base !== it.etag) {
      return erro(res, 409, 'arquivo.conflito', 'O arquivo foi alterado no disco.', false, { detalhes: { etag_atual: it.etag } });
    }
    const novoTxt = String(corpo.conteudo ?? '');
    const buf = Buffer.from(novoTxt, 'utf8');
    if (buf.length > 4 * MIB) return erro(res, 413, 'pedido.grande_demais', 'Limite de 4 MiB excedido.');
    it.conteudo = novoTxt;
    it.bytes = buf;
    it.tamanho = buf.length;
    it.modificado_em = new Date().toISOString();
    it.etag = `"sim-${createHash('sha256').update(buf).update(it.modificado_em).digest('hex').slice(0, 16)}"`;
    publicarArquivoAlterado(areaId, cam, 'salvo');
    json(res, 200, { ok: true, etag: it.etag, tamanho: it.tamanho, modificado_em: it.modificado_em });
  }, { limite: 5 * MIB });

  rota('POST', '/api/v1/areas/([^/]+)/arquivos/criar', (req, res, eu, [areaId], corpo) => {
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    if (ctx.area.somente_leitura === true) return erro(res, 403, 'area.somente_leitura', 'Área em modo somente leitura.');
    const cam = validarCaminhoRel(corpo.caminho);
    if (!cam) return erro(res, 400, 'arquivo.caminho_invalido', 'Caminho inválido.');
    if (ehOcultoGit(cam) || ehTrancado(cam)) return erro(res, 403, 'arquivo.trancado', 'Criação proibida neste caminho (PS-A6).');
    if (ehExecAuto(cam) && (eu.papel !== 'administrador' || corpo.confirmacao_execucao !== true)) {
      return erro(res, 403, 'arquivo.execucao_automatica', 'Criação exige administrador e confirmação explícita (PS-A7).');
    }
    if (ctx.mapa.has(cam)) return erro(res, 409, 'arquivo.existe', 'Já existe um item neste caminho.');
    const tipo = corpo.tipo === 'pasta' ? 'pasta' : 'arquivo';
    const nome = cam.split('/').pop();
    const agoraIso = new Date().toISOString();
    const txtConteudo = tipo === 'pasta' ? null : String(corpo.conteudo ?? '');
    const buf = tipo === 'pasta' ? Buffer.alloc(0) : Buffer.from(txtConteudo, 'utf8');
    const novo = {
      caminho: cam,
      nome,
      tipo,
      mime: tipo === 'pasta' ? null : 'text/plain; charset=utf-8',
      conteudo: txtConteudo,
      bytes: buf,
      tamanho: tipo === 'pasta' ? null : buf.length,
      modificado_em: agoraIso,
      etag: `"sim-${createHash('sha256').update(buf).update(agoraIso).digest('hex').slice(0, 16)}"`,
      trancado: false,
      destino_interno: null,
      somente_leitura: false,
      execucao_automatica: ehExecAuto(cam),
      versoes: [],
    };
    ctx.mapa.set(cam, novo);
    publicarArquivoAlterado(areaId, cam, 'criado');
    json(res, 201, { ok: true, item: resumirArvore(novo), etag: novo.etag });
  });

  rota('POST', '/api/v1/areas/([^/]+)/arquivos/renomear', (req, res, eu, [areaId], corpo) => {
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    if (ctx.area.somente_leitura === true) return erro(res, 403, 'area.somente_leitura', 'Área em modo somente leitura.');
    const origem = validarCaminhoRel(corpo.origem);
    const destino = validarCaminhoRel(corpo.destino);
    if (!origem || !destino) return erro(res, 400, 'arquivo.caminho_invalido', 'Origem ou destino inválido.');
    if (ehOcultoGit(origem) || ehOcultoGit(destino) || ehTrancado(origem) || ehTrancado(destino)) {
      return erro(res, 403, 'arquivo.trancado', 'Operação proibida em caminho protegido (PS-A6).');
    }
    if ((ehExecAuto(origem) || ehExecAuto(destino)) && (eu.papel !== 'administrador' || corpo.confirmacao_execucao !== true)) {
      return erro(res, 403, 'arquivo.execucao_automatica', 'Renomear item de execução automática exige administrador e confirmação (PS-A7).');
    }
    const it = ctx.mapa.get(origem);
    if (!it) return erro(res, 404, 'arquivo.nao_encontrado', 'Origem não encontrada.');
    if (ctx.mapa.has(destino)) return erro(res, 409, 'arquivo.existe', 'Destino já existe.');
    ctx.mapa.delete(origem);
    it.caminho = destino;
    it.nome = destino.split('/').pop();
    it.modificado_em = new Date().toISOString();
    ctx.mapa.set(destino, it);
    publicarArquivoAlterado(areaId, destino, 'renomeado');
    json(res, 200, { ok: true, item: resumirArvore(it) });
  });

  rota('DELETE', '/api/v1/areas/([^/]+)/arquivos/item', (req, res, eu, [areaId], corpo) => {
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    if (ctx.area.somente_leitura === true) return erro(res, 403, 'area.somente_leitura', 'Área em modo somente leitura.');
    const u = new URL(req.url, 'http://x');
    const cam = validarCaminhoRel(corpo.caminho || u.searchParams.get('caminho'));
    if (!cam) return erro(res, 400, 'arquivo.caminho_invalido', 'Caminho inválido.');
    if (ehOcultoGit(cam) || ehTrancado(cam)) return erro(res, 403, 'arquivo.trancado', 'Exclusão proibida (PS-A6).');
    const it = ctx.mapa.get(cam);
    if (!it) return erro(res, 404, 'arquivo.nao_encontrado', 'Item não encontrado.');
    if ((it.execucao_automatica || ehExecAuto(cam)) && (eu.papel !== 'administrador' || corpo.confirmacao_execucao !== true)) {
      return erro(res, 403, 'arquivo.execucao_automatica', 'Exclusão exige administrador e confirmação explícita (PS-A7).');
    }
    ctx.mapa.delete(cam);
    if (it.tipo === 'pasta') {
      const pref = `${cam}/`;
      for (const k of [...ctx.mapa.keys()]) if (k.startsWith(pref)) ctx.mapa.delete(k);
    }
    publicarArquivoAlterado(areaId, cam, 'apagado');
    json(res, 200, { ok: true, caminho: cam });
  });

  rota('GET', '/api/v1/areas/([^/]+)/arquivos/versoes/([0-9a-f]{7,40})/diff', (req, res, eu, [areaId, sha]) => {
    if (!conferirFetchMeta(req, res, eu)) return;
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    const u = new URL(req.url, 'http://x');
    const cam = validarCaminhoRel(u.searchParams.get('caminho'));
    if (!cam) return erro(res, 400, 'arquivo.caminho_invalido', 'Caminho inválido.');
    if (ehTrancado(cam)) return erro(res, 403, 'arquivo.trancado', 'Item protegido (PS-A6).');
    const it = ctx.mapa.get(cam);
    if (!it) return erro(res, 404, 'arquivo.nao_encontrado', 'Arquivo não encontrado.');
    const versoes = Array.isArray(it.versoes) ? it.versoes : [];
    const ach = versoes.find((v) => String(v.sha || '').toLowerCase() === sha.toLowerCase());
    if (!ach) return erro(res, 404, 'arquivo.nao_encontrado', 'Versão (commit) não encontrada.');
    if (ach.semAlteracao) return erro(res, 404, 'versoes.sem_alteracao', 'Esta versão não altera o arquivo pedido.');
    const diffTxt = typeof ach.diff === 'string' ? ach.diff : '';
    const estadoDiff = ach.estado || (ach.binario ? 'binario' : 'alterado');
    json(res, 200, {
      ok: true,
      sha: ach.sha,
      caminho: cam,
      estado: estadoDiff,
      diff: estadoDiff === 'binario' ? '' : diffTxt,
      truncado: !!ach.truncado,
      sinais_texto: Array.isArray(ach.sinais_texto) ? ach.sinais_texto : [],
      mensagem: ach.mensagem || '',
      autor: ach.autor || '',
      data: ach.data || '',
      ...(ach.proveniencia ? { proveniencia: ach.proveniencia } : {}),
      ...(ach.mudanca ? { mudanca: ach.mudanca } : {}),
    }, { 'Cross-Origin-Resource-Policy': 'same-origin' });
  });

  rota('GET', '/api/v1/areas/([^/]+)/arquivos/versoes', (req, res, eu, [areaId]) => {
    if (!conferirFetchMeta(req, res, eu)) return;
    const ctx = mapaArquivosArea(res, eu, areaId);
    if (!ctx) return;
    const u = new URL(req.url, 'http://x');
    const cam = validarCaminhoRel(u.searchParams.get('caminho'));
    if (!cam) return erro(res, 400, 'arquivo.caminho_invalido', 'Caminho inválido.');
    if (ehTrancado(cam)) return erro(res, 403, 'arquivo.trancado', 'Item protegido (PS-A6).');
    const it = ctx.mapa.get(cam);
    if (!it) return erro(res, 404, 'arquivo.nao_encontrado', 'Arquivo não encontrado.');
    const versoes = Array.isArray(it.versoes) ? it.versoes : [];
    const sha = u.searchParams.get('sha') || '';
    const ach = sha ? versoes.find((v) => v.sha === sha) : null;
    json(res, 200, {
      ok: true,
      disponivel: versoes.length > 0,
      versoes: versoes.map((v) => ({
        sha: v.sha,
        sha_curto: v.sha.slice(0, 7),
        autor: v.autor,
        data: v.data,
        mensagem: v.mensagem,
        ...(v.proveniencia ? { proveniencia: v.proveniencia } : {}),
      })),
      ...(ach ? { diff: ach.diff || '', mudanca: ach.mudanca || null, ...(ach.proveniencia ? { proveniencia: ach.proveniencia } : {}) } : {}),
    }, { 'Cross-Origin-Resource-Policy': 'same-origin' });
  });

  // Rotas /api/orq/* simuladas (N2 Lote 2 + Onda 1 Backend)
  const estadoIncremental = criarEstadoIncremental();
  rota('GET', '/api/orq/estado', async (req, res, eu) => {
    const u = new URL(req.url, 'http://x');
    const area = u.searchParams.get('area') || areaAtivaDe(eu);
    await esperarAtrasoArea(area);
    const d = orqArea(area);
    // EstadoTela (crates/regras/src/regras.rs): sem `ok`, sem lotes/avisos/funcionários soltos.
    const entregas = d.entregas || [];
    const duvidas = (d.duvidas || []).filter((x) => x.estado === undefined || x.estado === 'aberta');
    const conversas = Array.isArray(d.conversas) ? d.conversas : [];
    const conferir = conversas.filter((c) => c && c.conferir === true).length;
    const valor = {
      agora: Date.now(),
      area,
      aba_carregada: u.searchParams.get('aba') || null,
      contagens: {
        por_ti: duvidas.length + conferir,
        conferir,
        conversas_orq: conversas.length,
        subir_pedem: entregas.filter((e) => e.estado === 'pronta' || e.estado === 'falhou').length,
        agendados_espera: 0,
        agendados_chama: false,
      },
      eu: { email: `${eu.pessoa}@exemplo.invalid`, usuario: eu.pessoa, nome: eu.nome },
      permissao_nova: [],
      modo_fora: null,
      // ItemEstadoSaida: o n3a-servidor põe itens com fluxo.coordenacao (POST /_n3a/orq-itens)
      itens: Array.isArray(d.itens) ? d.itens : [],
      duvidas,
      entregas,
      conversas,
      colisoes_calculadas: false,
    };
    // `mundo.orqEstadoAntigo`: servidor de antes da #2257, que devolve sempre o estado inteiro, sem `versao`
    if (mundo.orqEstadoAntigo) return json(res, 200, valor);
    estadoIncremental.responder(req, res, json, eu.pessoa, valor, { 'X-Versao-Ativos': versao });
  });
  rota('POST', '/api/orq/conversas/conferir-todas', (req, res, eu, _, corpo) => {
    const ids = Array.isArray(corpo && corpo.ids) ? corpo.ids.map(Number).filter((n) => Number.isInteger(n) && n > 0) : [];
    if (!ids.length || ids.length > 200) return invalido(res, 'Informe entre 1 e 200 IDs positivos de conversa.');
    const set = new Set(ids);
    let marcadas = 0;
    const d = orqArea(areaAtivaDe(eu));
    for (const c of Array.isArray(d.conversas) ? d.conversas : []) {
      if (c && set.has(Number(c.id)) && c.conferir) {
        c.conferir = false;
        c.conferir_em = null;
        marcadas++;
      }
    }
    json(res, 200, { ok: true, marcadas });
  });
  // Lote de "Limpar chats antigos" (nucleo_rotas_api.rs post_concluir_lote, #102844). Os chats moram em `mundo.chatsLote`:
  // { id, titulo, situacao, horas, sessao, sem_sessao, rodando, duvida, entrega, agendado }. Sem a lista é um servidor
  // de antes da rota: 404 "Rota desconhecida.", como o web::fallback. Quem tem `sessao` manda `sessao.situacao` ao fechar.
  rota('POST', '/api/orq/conversas/concluir-lote', (req, res, eu, _, corpo) => {
    if (!Array.isArray(mundo.chatsLote)) return erro(res, 404, 'recurso.nao_encontrado', 'Rota desconhecida.');
    if (eu.escopo_acesso === 'so_apps') return erro(res, 403, 'acesso.somente_apps', 'Conta com acesso só a apps não pode concluir conversas em lote.');
    if (Object.keys(corpo).some((k) => !['modo', 'ids', 'dry_run'].includes(k))) return malformado(res);
    const livres = mundo.chatsLote.filter((c) => c.situacao !== 'concluida' && !c.rodando && !c.duvida && !c.entrega).sort((a, b) => a.id - b.id);
    let alvo;
    if (corpo.modo === 'legadas') alvo = livres.filter((c) => c.id < 10000 || c.sem_sessao);
    else if (corpo.modo === 'zumbis_sem_pendencia') alvo = livres.filter((c) => c.horas >= 24 && !c.agendado);
    else if (corpo.modo === 'ids') {
      const { ids } = corpo;
      if (!Array.isArray(ids) || !ids.length || ids.length > 500 || !ids.every((x) => Number.isInteger(x) && x > 0)) return invalido(res, 'Informe entre 1 e 500 IDs positivos em ids.');
      alvo = [...new Set(ids)].map((x) => livres.find((c) => c.id === x)).filter(Boolean);
    } else return invalido(res, 'modo inválido: use "legadas", "zumbis_sem_pendencia" ou "ids".');
    const amostra = alvo.slice(0, 50).map(({ id, titulo, situacao }) => ({ id, titulo, situacao }));
    const previa = corpo.dry_run === true;
    if (!previa) for (const c of alvo) {
      c.situacao = 'concluida';
      const s = c.sessao && mundo.sessoes.get(c.sessao);
      if (!s) continue;
      s.orq = { ...s.orq, conversa_id: c.id, situacao: 'concluida', espera: '', esperando_ok: false, motivo_espera: '' };
      mundo.publicar(null, 'sessao.situacao', { sessao: c.sessao, resumo: '', situacao_em: Date.now(), ...s.orq }, { visivelPara: (pessoa) => pessoa === s.dono });
    }
    json(res, 200, { ok: true, dry_run: previa, total: alvo.length, concluidas: previa ? 0 : alvo.length, ids: alvo.map((c) => c.id), amostra });
  });
  rota('POST', '/api/orq/area', (req, res, eu, _, corpo) => {
    const a = String(corpo.area || 'trabalho');
    mundo.areaAtivaPorPessoa.set(eu.pessoa, a);
    json(res, 200, { ok: true, area: a });
  });
  rota('POST', '/api/orq/duvidas/([^/]+)/responder', (req, res, eu, [id], corpo) => {
    const d = orqArea(areaAtivaDe(eu));
    d.duvidas = (d.duvidas || []).filter((x) => String(x.id) !== id);
    json(res, 200, { ok: true, id, resposta: corpo.resposta || '' });
  });
  rota('POST', '/api/orq/duvidas/([^/]+)/descartar', (req, res, eu, [id]) => {
    const d = orqArea(areaAtivaDe(eu));
    d.duvidas = (d.duvidas || []).filter((x) => String(x.id) !== id);
    json(res, 200, { ok: true, id });
  });
  rota('GET', '/api/orq/subidas/fiscal', (req, res, eu) => {
    const d = orqArea(areaAtivaDe(eu));
    json(res, 200, { ok: true, estado: 'ativo', resumo: 'Fiscal acompanhando lotes e conferência pós-subida.', itens: (d.lotes || []).map((l) => ({ nome: `Lote #${l.id} (${l.produto})`, situacao: l.situacao })) });
  });
  // EntradaAprovarLote (subir/release.rs): { entregas: [ids], auto? }; só pronta/falhou entram no lote.
  let proximoLote = 100;
  rota('POST', '/api/orq/subidas/lotes/aprovar', (req, res, eu, _, corpo) => {
    if (!Array.isArray(corpo.entregas) || !corpo.entregas.length || !corpo.entregas.every((x) => Number.isInteger(x) && x > 0)) return invalido(res, 'Informe entre 1 e 20 IDs válidos de entrega.');
    const d = orqArea(areaAtivaDe(eu));
    const alvo = (d.entregas || []).filter((e) => corpo.entregas.includes(e.id));
    if (alvo.length !== corpo.entregas.length || alvo.some((e) => e.estado !== 'pronta' && e.estado !== 'falhou')) return erro(res, 409, 'recurso.conflito', 'Entrega fora de pronta/falhou.');
    const lote = ++proximoLote;
    for (const e of alvo) Object.assign(e, { estado: 'aprovada', lote, aprovada_em: Date.now(), atualizado_em: Date.now() });
    json(res, 201, { ok: true, lote_id: lote });
  });
  const acaoLote = (res, eu, id, de, para) => {
    const d = orqArea(areaAtivaDe(eu));
    const alvo = (d.entregas || []).filter((e) => String(e.lote) === String(id) && de.includes(e.estado));
    if (!alvo.length) return erro(res, 409, 'recurso.conflito', 'Lote sem entrega nesse estado.');
    for (const e of alvo) Object.assign(e, { estado: para, atualizado_em: Date.now(), ...(para === 'pronta' ? { lote: null } : {}) });
    json(res, 200, { ok: true, afetadas: alvo.length });
  };
  rota('POST', '/api/orq/subidas/lotes/([^/]+)/mandar', (req, res, eu, [id]) => acaoLote(res, eu, id, ['aprovada'], 'subindo'));
  rota('POST', '/api/orq/subidas/lotes/([^/]+)/voltar', (req, res, eu, [id]) => acaoLote(res, eu, id, ['aprovada', 'subindo'], 'pronta'));
  // ---------- Aparência padrão da empresa (#4), Config empresa e Lembretes de conversa (#2) ----------
  const PALETAS_VALIDAS = ['grade', 'oldschool', 'matrix', 'ambar', 'contraste', 'neutro', 'noturno', 'solar', 'sepia', 'lavanda'];
  const matizValidaAp = (v) => Number.isInteger(v) && v >= 0 && v < 360 && (v % 5 === 0 || v === 268);
  const ehAdminEu = (eu) => eu && (eu.papel === 'administrador' || eu.papel === 'admin');

  rota('GET', '/api/v1/config/empresa', (req, res) => json(res, 200, {
    ok: true,
    nome: 'Empresa Exemplo',
    fuso: 'America/Sao_Paulo',
    idioma: 'pt-BR',
    primeiro_dia: 'domingo',
    projetos: [{ id: 'trabalho', nome: 'Trabalho', integrantes: 2, pasta: 'trabalho' }],
    primeiros_passos: { feitos: ['empresa', 'agentes'] },
    etag: 'em1',
  }));
  rota('PUT', '/api/v1/config/empresa', (req, res, eu) => {
    if (!ehAdminEu(eu)) return erro(res, 403, 'acesso.admin', 'Apenas administradores.');
    return json(res, 200, { ok: true });
  });
  // Formas de c3_aparencia.rs: `versao` = 16 hex do sha256 de `paleta:matiz:atualizado_em`; a rota
  // pública só leva ok/paleta/matiz/versao; GET da config vale para qualquer pessoa logada.
  const aparenciaComVersao = (paleta, matiz, atualizadoEm) => ({
    paleta,
    matiz,
    atualizado_em: atualizadoEm,
    versao: createHash('sha256').update(`${paleta}:${matiz === null ? 'None' : `Some(${matiz})`}:${atualizadoEm}`).digest('hex').slice(0, 16),
  });
  const aparenciaAtual = () => {
    const a = mundo.aparenciaEmpresa || {};
    return aparenciaComVersao(a.paleta || 'grade', a.matiz === undefined ? 268 : a.matiz, a.atualizado_em || 0);
  };
  rota('GET', '/api/v1/config/aparencia', (req, res) => json(res, 200, { ok: true, ...aparenciaAtual() }));
  rota('PUT', '/api/v1/config/aparencia', (req, res, eu, _, corpo) => {
    if (!ehAdminEu(eu)) return erro(res, 403, 'acesso.admin', 'Apenas administradores podem alterar a aparência padrão da empresa.');
    const paleta = String(corpo.paleta || '').trim();
    if (!PALETAS_VALIDAS.includes(paleta)) return erro(res, 400, 'contrato.campo_invalido', 'Paleta inválida. Use uma das 10 paletas oficiais verificadas.');
    let matiz = null;
    if (corpo.matiz !== undefined && corpo.matiz !== null) {
      if (paleta !== 'grade') return erro(res, 400, 'contrato.campo_invalido', 'Matiz só se aplica à paleta "grade"; paletas com nome preservam contraste fixo.');
      const m = Number(corpo.matiz);
      if (!matizValidaAp(m)) return erro(res, 400, 'contrato.campo_invalido', 'Matiz inválida: use múltiplo de 5 entre 0 e 355 (ou 268, padrão da grade).');
      matiz = m;
    }
    mundo.aparenciaEmpresa = aparenciaComVersao(paleta, matiz, Math.max(Date.now(), ((mundo.aparenciaEmpresa && mundo.aparenciaEmpresa.atualizado_em) || 0) + 1));
    return json(res, 200, { ok: true, ...mundo.aparenciaEmpresa });
  });

  // Formas de sessoes_lembretes.rs: id inteiro (agendado), `quando` RFC 3339 UTC + `quando_ms`,
  // estado 'agendado', origem 'pessoa' (tela), lista em ordem de `quando`; DELETE devolve `cancelado`.
  const quandoRfc = (ms) => new Date(ms).toISOString().replace('.000Z', 'Z');
  const quandoParaMs = (v) => {
    if (Number.isInteger(v)) return v;
    if (typeof v !== 'string' || !/(Z|[+-]\d{2}:\d{2})$/i.test(v.trim())) return NaN;
    return Date.parse(v.trim());
  };
  const resumoLembrete = (l) => (l ? { id: l.id, quando: l.quando, quando_ms: l.quando_ms, sem_texto: l.sem_texto, texto_previa: l.texto_previa } : null);
  const lembretesDe = (sid) => {
    const lista = mundo.lembretesPorSessao.get(sid) || [];
    lista.sort((a, b) => a.quando_ms - b.quando_ms || a.id - b.id);
    return lista;
  };
  const comTexto = (item, texto) => {
    const limpo = String(texto || '').trim();
    item.texto = String(texto || '');
    item.sem_texto = limpo.length === 0;
    item.texto_previa = [...limpo].slice(0, 140).join('');
  };
  const sessaoDoDono = (res, eu, sid) => {
    const s = mundo.sessoes.get(sid);
    if (!s) { erro(res, 404, 'sessao.nao_encontrada', 'Sessão não encontrada.'); return null; }
    return s;
  };
  rota('GET', '/api/v1/sessoes/([^/]+)/lembretes', (req, res, eu, [sid]) => {
    if (!sessaoDoDono(res, eu, sid)) return undefined;
    return json(res, 200, { ok: true, sessao: sid, lembretes: lembretesDe(sid) });
  });
  rota('POST', '/api/v1/sessoes/([^/]+)/lembretes', (req, res, eu, [sid], corpo) => {
    const s = sessaoDoDono(res, eu, sid);
    if (!s) return undefined;
    const quandoMs = quandoParaMs(corpo.quando);
    if (!Number.isFinite(quandoMs)) return erro(res, 400, 'contrato.campo_invalido', 'Data/hora do lembrete inválida.');
    const agora = Date.now();
    const item = { id: mundo.lembreteSeq++, quando: quandoRfc(quandoMs), quando_ms: quandoMs, estado: 'agendado', origem: 'pessoa', de_agente: false, criado_em: agora, atualizado_em: agora };
    comTexto(item, corpo.texto);
    const lista = lembretesDe(sid);
    lista.push(item);
    mundo.lembretesPorSessao.set(sid, lista);
    s.orq = { ...(s.orq || {}), lembrete: resumoLembrete(lembretesDe(sid)[0]), lembrado_em: null };
    return json(res, 201, { ok: true, lembrete: item });
  });
  const acharLembrete = (res, sid, lid) => {
    const id = /^\d+$/.test(String(lid).trim()) ? Number(lid) : NaN;
    if (!(id > 0)) { erro(res, 400, 'contrato.campo_invalido', 'Identificador de lembrete inválido.'); return null; }
    const item = lembretesDe(sid).find((x) => x.id === id);
    if (!item) { erro(res, 404, 'recurso.nao_encontrado', 'Lembrete não encontrado.'); return null; }
    return item;
  };
  rota('PATCH', '/api/v1/sessoes/([^/]+)/lembretes/([^/]+)', (req, res, eu, [sid, lid], corpo) => {
    const s = sessaoDoDono(res, eu, sid);
    if (!s) return undefined;
    const item = acharLembrete(res, sid, lid);
    if (!item) return undefined;
    if (corpo.quando !== undefined && corpo.quando !== null) {
      const q = quandoParaMs(corpo.quando);
      if (!Number.isFinite(q)) return erro(res, 400, 'contrato.campo_invalido', 'Data/hora inválida.');
      item.quando_ms = q;
      item.quando = quandoRfc(q);
    }
    if (corpo.texto !== undefined && corpo.texto !== null) comTexto(item, corpo.texto);
    item.atualizado_em = Date.now();
    s.orq = { ...(s.orq || {}), lembrete: resumoLembrete(lembretesDe(sid)[0]) };
    return json(res, 200, { ok: true, lembrete: item });
  });
  rota('DELETE', '/api/v1/sessoes/([^/]+)/lembretes/([^/]+)', (req, res, eu, [sid, lid]) => {
    const s = sessaoDoDono(res, eu, sid);
    if (!s) return undefined;
    const item = acharLembrete(res, sid, lid);
    if (!item) return undefined;
    const lista = lembretesDe(sid);
    lista.splice(lista.indexOf(item), 1);
    if (s.orq) s.orq.lembrete = resumoLembrete(lista[0]);
    return json(res, 200, { ok: true, cancelado: item.id });
  });

  rota('GET', '/api/orq/subidas/entregas', (req, res, eu) => json(res, 200, { ok: true, entregas: orqArea(areaAtivaDe(eu)).entregas || [] }));
  rota('GET', '/api/orq/por-ti/resumo', (req, res, eu) => json(res, 200, { ok: true, por_area: {}, memorias_disputa: 0 }));
  rota('GET', '/api/orq/conectores/pedidos', (req, res) => json(res, 200, { ok: true, pedidos: [] }));
  rota('GET', '/api/orq/equipe', (req, res, eu) => {
    const d = orqArea(areaAtivaDe(eu));
    json(res, 200, { ok: true, funcionarios: d.funcionarios || [], startups: d.startups || [], setores: d.setores || [] });
  });
  rota('GET', '/api/orq/memorias', (req, res, eu) => {
    const u = new URL(req.url, 'http://x');
    // get_memorias lê `consulta` (FiltroBuscaMemoria); `q` é ignorado como no backend.
    const q = (u.searchParams.get('consulta') || '').toLowerCase();
    const d = orqArea(areaAtivaDe(eu));
    const lista = (d.memorias || []).filter((m) => !q || `${m.titulo} ${m.conteudo}`.toLowerCase().includes(q));
    json(res, 200, { ok: true, memorias: lista });
  });
  rota('POST', '/api/orq/memorias', (req, res, eu, _, corpo) => {
    const d = orqArea(areaAtivaDe(eu));
    const m = { id: (d.memorias || []).length + 10, titulo: String(corpo.titulo || ''), tipo: String(corpo.tipo || 'fato'), escopo: String(corpo.escopo || 'global'), conteudo: String(corpo.conteudo || '') };
    d.memorias = [m, ...(d.memorias || [])];
    json(res, 201, { ok: true, memoria: m });
  });
  // ---------- Agenda: espelho do backend real (feat/nucleo-agenda-gatilhos-20261129, 707935c) ----------
  // Mesmos nomes de campo, horas em ms, ids inteiros e as recusas do serde/validação do Rust
  // (400 pedido.invalido / entrada.invalida): contrato errado na tela falha aqui também.
  const msAgora = () => Date.now();
  const emMin = (min) => Date.now() + Math.round(min * 60000);
  let idAgenda = 1000;
  const novoIdAgenda = () => ++idAgenda;
  const invalido = (res, msg) => erro(res, 400, 'entrada.invalida', msg);
  const malformado = (res) => erro(res, 400, 'pedido.invalido', 'Corpo JSON inválido ou malformado.');
  const achar = (lista, id) => (lista || []).find((x) => String(x.id) === String(id));
  const eTexto = (v) => typeof v === 'string';
  const eObjeto = (v) => Boolean(v) && typeof v === 'object' && !Array.isArray(v);
  const casaPadrao = (padrao, nome) => {
    const p = String(padrao || '');
    if (!p) return false;
    if (p === '*' || p === nome) return true;
    return p.endsWith('*') && nome.startsWith(p.slice(0, -1));
  };
  const MODOS_AUTH = ['bearer', 'header_secreto', 'path_token', 'hmac_github', 'hmac_stripe', 'hmac_padrao'];
  const ACOES_REGRA = { criar_tarefa: ['titulo', 160], caixa: ['texto', 4000], webhook_saida: ['url', 2048] };
  const BASE_HOOKS_SIM = 'https://hooks-sim.exemplo.invalid';
  const slugOk = (s) => /^[a-z0-9][a-z0-9_-]{1,79}$/.test(s);
  const padraoEventoOk = (p) => /^[a-z0-9_-]+(\.[a-z0-9_-]+)*(\.\*)?$|^\*$/.test(p) && p.length <= 90;
  const viewFonte = (f) => ({ ...f, url_relativa: f.modo_auth === 'path_token' ? '/api/orq/webhooks/gatilho/<token>' : `/api/orq/webhooks/fontes/${f.slug}` });
  const segredoFonte = (modo, slug, rot = '') => `${String(modo).startsWith('hmac_') ? 'whsec_' : 'orq_wh_'}sim_${rot}${slug}${rot ? '' : '_once'}`;
  const dica = (s) => `${s.slice(0, 6)}…${s.slice(-4)}`;
  const areaPermiteEscritaOrq = (areaId) => {
    const reg = mundo.areas.get(areaId);
    if (!reg) return { ok: true };
    if (reg.arquivada) return { ok: false, status: 409, codigo: 'area.arquivada', mensagem: 'Esta área está arquivada.' };
    if (reg.somente_leitura === true) return { ok: false, status: 403, codigo: 'acesso.somente_leitura', mensagem: 'Esta área está em modo somente leitura.' };
    return { ok: true };
  };
  const rotinaDe = (res, eu, id) => {
    let r = achar(orqArea(areaAtivaDe(eu)).rotinas, id);
    if (!r) {
      for (const a of mundo.orqPorArea.values()) {
        r = achar(a.rotinas, id);
        if (r) break;
      }
    }
    if (!r) erro(res, 404, 'nao_encontrado', 'Rotina não encontrada.');
    return r;
  };

  rota('GET', '/api/orq/tarefas', (req, res, eu) => {
    const u = new URL(req.url, 'http://x');
    const area = u.searchParams.get('area') || areaAtivaDe(eu);
    const tarefas = orqArea(area).tarefas || [];
    // O backend devolve ListaTarefas direto (sem "ok").
    json(res, 200, { agora: msAgora(), resumo: { abertas: tarefas.length }, area: null, area_id: area, recebido: null, onde_aqui: 'vps', velha: false, tarefas, concluidas: [], concluidas_total: 0, pedidos: [] });
  });
  rota('POST', '/api/orq/tarefas', (req, res, eu, _, corpo) => {
    if (!eTexto(corpo.titulo) || !eTexto(corpo.objetivo) || typeof corpo.fazer !== 'boolean') return malformado(res);
    const titulo = corpo.titulo.trim();
    const objetivo = corpo.objetivo.trim();
    if (!titulo || titulo.length > 200) return invalido(res, 'titulo obrigatório (1..=200 caracteres).');
    if (!objetivo || objetivo.length > 2000) return invalido(res, 'objetivo obrigatório (1..=2000 caracteres).');
    // post_tarefas: `area` do corpo (ou da query), senão a ativa; área que não existe ou arquivada recusa.
    const areaPedida = typeof corpo.area === 'string' && corpo.area ? corpo.area : areaAtivaDe(eu);
    const regArea = mundo.areas.get(areaPedida);
    if (!regArea || regArea.arquivada) return erro(res, 403, 'acesso.proibido', 'Sem permissão para esta área.');
    const d = orqArea(areaPedida);
    const base = titulo.toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 40) || 'tarefa';
    const id = `${base}-${novoIdAgenda()}`;
    d.tarefas = [{ id, titulo, objetivo, status: 'aberta', owner: eu.pessoa, criada: msAgora(), atualizada: msAgora() }, ...(d.tarefas || [])];
    json(res, 201, { ok: true, id, caminho: `operacao/tarefas/aberta/${id}/task.json`, area: areaPedida });
  });

  rota('GET', '/api/orq/agendados', (req, res, eu) => {
    const u = new URL(req.url, 'http://x');
    const area = u.searchParams.get('area') || areaAtivaDe(eu);
    json(res, 200, { ok: true, agendados: orqArea(area).agendados || [] });
  });
  rota('POST', '/api/orq/agendados', (req, res, eu, _, corpo) => {
    if (!eTexto(corpo.texto)) return malformado(res);
    for (const k of ['quando', 'repetir', 'conversa', 'funcionario_id', 'espera_min']) {
      if (corpo[k] != null && !Number.isInteger(corpo[k])) return malformado(res);
    }
    for (const k of ['area_trabalho', 'dias', 'evento']) if (corpo[k] != null && !eTexto(corpo[k])) return malformado(res);
    const texto = corpo.texto.trim();
    if (!texto) return invalido(res, 'texto obrigatório.');
    const repetir = corpo.repetir || 0;
    if (repetir !== 0 && (repetir < 60 || repetir > 43200)) return invalido(res, 'repetir: 0, ou de 60 a 43200 minutos.');
    if (!corpo.evento) {
      if (corpo.quando == null) return invalido(res, 'Diga quando mandar.');
      if (corpo.quando <= msAgora()) return invalido(res, 'Essa hora já passou.');
    }
    const area = corpo.area_trabalho || corpo.area || areaAtivaDe(eu);
    const permArea = areaPermiteEscritaOrq(area);
    if (!permArea.ok) return erro(res, permArea.status, permArea.codigo, permArea.mensagem);
    const d = orqArea(area);
    const a = { id: novoIdAgenda(), texto, quando: corpo.quando ?? null, repetir, origem: 'tela', de_agente: false, estado: corpo.evento ? 'armado' : 'agendado', area_trabalho: area, vezes: 0, ultimo_em: null, evento: corpo.evento || '', dias_semana: corpo.dias || '', criado_em: msAgora(), atualizado_em: msAgora() };
    d.agendados = [a, ...(d.agendados || [])];
    json(res, 201, { ok: true, id: a.id });
  });
  rota('DELETE', '/api/orq/agendados/([^/]+)', (req, res, eu, [id]) => {
    const d = orqArea(areaAtivaDe(eu));
    d.agendados = (d.agendados || []).filter((x) => String(x.id) !== id);
    json(res, 200, { ok: true });
  });
  rota('POST', '/api/orq/agendados/([^/]+)/mandar-agora', (req, res, eu, [id]) => {
    const item = achar(orqArea(areaAtivaDe(eu)).agendados, id);
    if (!item) return erro(res, 404, 'nao_encontrado', 'Agendamento não encontrado.');
    item.vezes = (item.vezes || 0) + 1;
    item.ultimo_em = msAgora();
    if (!item.repetir) item.estado = 'mandado';
    json(res, 200, { ok: true, via: 'caixa', item_id: novoIdAgenda(), de_agente: false });
  });
  rota('POST', '/api/orq/agendados/([^/]+)/cancelar', (req, res, eu, [id]) => {
    const d = orqArea(areaAtivaDe(eu));
    d.agendados = (d.agendados || []).filter((x) => String(x.id) !== id);
    json(res, 200, { ok: true });
  });

  rota('GET', '/api/orq/rotinas-so', (req, res, eu) => {
    const u = new URL(req.url, 'http://x');
    const area = u.searchParams.get('area') || areaAtivaDe(eu);
    json(res, 200, { ok: true, rotinas: orqArea(area).rotinas || [] });
  });
  rota('POST', '/api/orq/rotinas-so', (req, res, eu, _, corpo) => {
    if (!eTexto(corpo.nome) || !eTexto(corpo.cron)) return malformado(res);
    const nome = corpo.nome.trim();
    const cron = corpo.cron.trim();
    if (!nome || cron.split(/\s+/).length !== 5) return invalido(res, 'nome obrigatório e cron com 5 campos.');
    const area = corpo.area_trabalho || corpo.area || areaAtivaDe(eu);
    const permArea = areaPermiteEscritaOrq(area);
    if (!permArea.ok) return erro(res, permArea.status, permArea.codigo, permArea.mensagem);
    const slugDerivado = nome
      .normalize('NFD')
      .replace(/[\u0300-\u036f]/g, '')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 80);
    const slug = eTexto(corpo.slug) && corpo.slug.trim() ? corpo.slug.trim() : (slugDerivado || `rot-${idAgenda + 1}`);
    if (!slugOk(slug)) return invalido(res, 'slug deve ter de 2 a 80 caracteres [a-z0-9_-] começando por letra ou dígito.');
    const slugJaExiste = [...mundo.orqPorArea.values()].some((a) => Array.isArray(a.rotinas) && a.rotinas.some((x) => x.slug === slug));
    if (slugJaExiste) return erro(res, 409, 'recurso.conflito', `Já existe uma rotina com o slug "${slug}".`);
    const d = orqArea(area);
    const agora = msAgora();
    const id = novoIdAgenda();
    const rotina = {
      id,
      slug,
      nome,
      descricao: eTexto(corpo.descricao) ? corpo.descricao.trim() : '',
      grupo: eTexto(corpo.grupo) ? corpo.grupo.trim() : 'ideias',
      modo: eTexto(corpo.modo) ? corpo.modo.trim() : 'agente',
      cron,
      fuso: eTexto(corpo.fuso) ? corpo.fuso.trim() : 'America/Sao_Paulo',
      ligada: corpo.ligada !== false,
      prompt: eTexto(corpo.prompt) ? corpo.prompt : '',
      area_trabalho: area,
      tem_webhook: corpo.webhook === true,
      proxima_em: corpo.ligada === false ? null : emMin(60),
      total_execucoes: 0,
      falhas_seguidas: 0,
      criado_em: agora,
      atualizado_em: agora,
      hash_revisao: `hr-${id}-${agora}`,
    };
    d.rotinas = [rotina, ...(d.rotinas || [])];
    json(res, 201, { ok: true, id, slug, area, rotina });
  });
  rota('PATCH', '/api/orq/rotinas-so/([^/]+)', (req, res, eu, [id], corpo) => {
    if (eu.papel !== 'administrador') return erro(res, 403, 'acesso.proibido', 'Editar rotina do SO exige permissão de administrador.');
    const r = rotinaDe(res, eu, id);
    if (!r) return;
    const permArea = areaPermiteEscritaOrq(r.area_trabalho || areaAtivaDe(eu));
    if (!permArea.ok) return erro(res, permArea.status, permArea.codigo, permArea.mensagem);
    for (const k of ['cron', 'fuso', 'prompt', 'gatilho_evento', 'hash_revisao', 'nome', 'descricao', 'modo']) if (corpo[k] != null && !eTexto(corpo[k])) return malformado(res);
    if (corpo.ligada != null && typeof corpo.ligada !== 'boolean') return malformado(res);
    if (corpo.esperado_atualizado_em != null && corpo.esperado_atualizado_em !== r.atualizado_em) return erro(res, 409, 'conflito.versao', 'A rotina mudou desde que a tela leu: recarregue.');
    if (corpo.hash_revisao != null && corpo.hash_revisao !== r.hash_revisao) return erro(res, 409, 'conflito.revisao', 'A revisão da rotina mudou: recarregue.');
    if (eTexto(corpo.cron)) {
      if (corpo.cron.trim().split(/\s+/).length !== 5) return invalido(res, 'cron precisa de 5 campos.');
      r.cron = corpo.cron.trim();
    }
    if (eTexto(corpo.fuso) && corpo.fuso.trim()) r.fuso = corpo.fuso.trim();
    if (eTexto(corpo.prompt)) r.prompt = corpo.prompt;
    if (typeof corpo.ligada === 'boolean') {
      r.ligada = corpo.ligada;
      r.proxima_em = r.ligada ? emMin(60) : null;
    }
    if (eTexto(corpo.gatilho_evento)) r.gatilho_evento = corpo.gatilho_evento.trim();
    r.atualizado_em = msAgora();
    r.hash_revisao = `hr-${r.id}-${r.atualizado_em}`;
    json(res, 200, { ok: true, soltou_conversa: false, pendencias: [] });
  });
  rota('POST', '/api/orq/rotinas-so/([^/]+)/alternar', (req, res, eu, [id], corpo) => {
    const r = rotinaDe(res, eu, id);
    if (!r) return;
    if (corpo.ligada != null && typeof corpo.ligada !== 'boolean') return malformado(res);
    r.ligada = typeof corpo.ligada === 'boolean' ? corpo.ligada : !r.ligada;
    r.proxima_em = r.ligada ? emMin(15) : null;
    json(res, 200, { ok: true, ligada: r.ligada, proxima_em: r.proxima_em });
  });
  rota('POST', '/api/orq/rotinas-so/([^/]+)/rodar', (req, res, eu, [id]) => {
    const r = rotinaDe(res, eu, id);
    if (!r) return;
    r.total_execucoes = (r.total_execucoes || 0) + 1;
    json(res, 200, { ok: true, chave: `exec-${id}-${novoIdAgenda()}`, via: r.modo === 'script' ? 'script' : 'agente', tarefa_id: null, no_slug: null });
  });
  rota('GET', '/api/orq/rotinas-so/([^/]+)/execucoes', (req, res, eu, [id]) => {
    const r = rotinaDe(res, eu, id);
    if (!r) return;
    const rid = Number(id);
    json(res, 200, {
      ok: true,
      execucoes: [
        { id: rid * 100 + 2, rotina_id: rid, email: eu.pessoa, chave: `exec-${id}-2`, origem: 'cron', estado: 'ok', codigo: 0, inicio: emMin(-15), fim: emMin(-14), duracao_ms: 41000, conversa_id: null, item_id: null, cauda_log: 'checagem 12/12\nTudo verde.', gatilho: 'cron', autoridade: 'app' },
        { id: rid * 100 + 1, rotina_id: rid, email: eu.pessoa, chave: `exec-${id}-1`, origem: 'evento', estado: 'falhou', codigo: 1, inicio: emMin(-30), fim: emMin(-15), duracao_ms: 900000, conversa_id: null, item_id: null, cauda_log: 'checagem 3/12\nErro: tempo esgotado no health do Painel', gatilho: 'evento:saude.alerta', autoridade: 'app' },
      ],
    });
  });
  rota('POST', '/api/orq/rotinas-so/([^/]+)/webhook', (req, res, eu, [id]) => {
    const r = rotinaDe(res, eu, id);
    if (!r) return;
    const token = `rtk_sim_${id}`;
    r.tem_webhook = true;
    r.webhook_dica = dica(token);
    json(res, 200, { ok: true, token, url_relativa: `/api/orq/webhooks/rotinas/${id}`, base_url_publica: BASE_HOOKS_SIM });
  });
  rota('DELETE', '/api/orq/rotinas-so/([^/]+)/webhook', (req, res, eu, [id]) => {
    const r = achar(orqArea(areaAtivaDe(eu)).rotinas, id);
    if (r) {
      r.tem_webhook = false;
      r.webhook_dica = '';
    }
    json(res, 200, { ok: true });
  });
  rota('POST', '/api/orq/rotinas-so/([^/]+)/aprovar', (req, res, eu, [id], corpo) => {
    const r = rotinaDe(res, eu, id);
    if (!r) return;
    if (typeof corpo.ligar !== 'boolean') return malformado(res);
    if (corpo.hash_revisao != null && corpo.hash_revisao !== r.hash_revisao) return erro(res, 409, 'conflito.revisao', 'A revisão da rotina mudou: recarregue.');
    r.proposta = null;
    r.ligada = corpo.ligar;
    r.proxima_em = r.ligada ? emMin(15) : null;
    json(res, 200, { ok: true, ligada: r.ligada, proxima_em: r.proxima_em });
  });
  rota('POST', '/api/orq/rotinas-so/([^/]+)/recusar', (req, res, eu, [id], corpo) => {
    const r = rotinaDe(res, eu, id);
    if (!r) return;
    if (corpo.hash_revisao != null && corpo.hash_revisao !== r.hash_revisao) return erro(res, 409, 'conflito.revisao', 'A revisão da rotina mudou: recarregue.');
    r.proposta = null;
    json(res, 200, { ok: true, acao: 'recusada' });
  });

  rota('GET', '/api/orq/webhooks/fontes', (req, res, eu) => json(res, 200, {
    ok: true,
    fontes: (orqArea(areaAtivaDe(eu)).fontes || []).map(viewFonte),
    base_url_publica: BASE_HOOKS_SIM,
  }));
  rota('POST', '/api/orq/webhooks/fontes', (req, res, eu, _, corpo) => {
    if (!eTexto(corpo.slug) || !eTexto(corpo.nome)) return malformado(res);
    for (const k of ['descricao', 'modo_auth', 'header_nome', 'segredo_inicial']) if (corpo[k] != null && !eTexto(corpo[k])) return malformado(res);
    if (corpo.teto_hora != null && !Number.isInteger(corpo.teto_hora)) return malformado(res);
    const slug = corpo.slug.trim();
    const nome = corpo.nome.trim();
    if (!slugOk(slug)) return invalido(res, 'Slug inválido: use letras minúsculas, números e hífen (2..=40 chars).');
    if (!nome || nome.length > 80) return invalido(res, 'Nome da fonte obrigatório (1..=80 caracteres).');
    const modo = corpo.modo_auth || 'bearer';
    if (!MODOS_AUTH.includes(modo)) return invalido(res, 'modo_auth inválido: use bearer, header_secreto, path_token, hmac_github, hmac_stripe ou hmac_padrao.');
    if (corpo.header_nome && !/^[A-Za-z0-9_-]{1,64}$/.test(corpo.header_nome)) return invalido(res, "header_nome inválido: use letras, números, '-' ou '_' (até 64 chars).");
    const d = orqArea(areaAtivaDe(eu));
    if ((d.fontes || []).some((f) => f.slug === slug)) return erro(res, 409, 'conflito.slug', 'Já existe uma fonte com este slug.');
    const segredo = segredoFonte(modo, slug);
    const f = { id: novoIdAgenda(), slug, nome, descricao: corpo.descricao || '', modo_auth: modo, header_nome: corpo.header_nome || '', segredo_dica: dica(segredo), evento_base: `externo.${slug}`, teto_hora: corpo.teto_hora ?? 600, ativa: corpo.ativa !== false, criado_em: msAgora(), atualizado_em: msAgora() };
    d.fontes = [f, ...(d.fontes || [])];
    json(res, 201, { ok: true, fonte: viewFonte(f), segredo });
  });
  rota('PATCH', '/api/orq/webhooks/fontes/([^/]+)', (req, res, eu, [id], corpo) => {
    const f = achar(orqArea(areaAtivaDe(eu)).fontes, id);
    if (!f) return erro(res, 404, 'nao_encontrado', 'Fonte não encontrada.');
    for (const k of ['nome', 'descricao', 'header_nome']) if (corpo[k] != null && !eTexto(corpo[k])) return malformado(res);
    if (corpo.ativa != null && typeof corpo.ativa !== 'boolean') return malformado(res);
    if (corpo.teto_hora != null && !Number.isInteger(corpo.teto_hora)) return malformado(res);
    for (const k of ['nome', 'descricao', 'header_nome', 'teto_hora', 'ativa']) if (corpo[k] != null) f[k] = corpo[k];
    f.atualizado_em = msAgora();
    json(res, 200, { ok: true, fonte: viewFonte(f) });
  });
  rota('POST', '/api/orq/webhooks/fontes/([^/]+)/rotacionar', (req, res, eu, [id], corpo) => {
    const f = achar(orqArea(areaAtivaDe(eu)).fontes, id);
    if (!f) return erro(res, 404, 'nao_encontrado', 'Fonte não encontrada.');
    if (corpo.segredo_manual != null && !eTexto(corpo.segredo_manual)) return malformado(res);
    const segredo = segredoFonte(f.modo_auth, f.slug, 'rot_');
    f.segredo_dica = dica(segredo);
    f.atualizado_em = msAgora();
    json(res, 200, { ok: true, fonte: viewFonte(f), segredo });
  });
  rota('DELETE', '/api/orq/webhooks/fontes/([^/]+)', (req, res, eu, [id]) => {
    const d = orqArea(areaAtivaDe(eu));
    d.fontes = (d.fontes || []).filter((x) => String(x.id) !== id);
    json(res, 200, { ok: true });
  });
  rota('GET', '/api/orq/webhooks/entregas', (req, res, eu) => json(res, 200, { ok: true, entregas: orqArea(areaAtivaDe(eu)).webhook_entregas || [] }));
  rota('POST', '/api/orq/webhooks/entregas/([^/]+)/reenviar', (req, res, eu, [id]) => {
    const ent = achar(orqArea(areaAtivaDe(eu)).webhook_entregas, id);
    if (!ent) return erro(res, 404, 'nao_encontrado', 'Entrega não encontrada.');
    ent.disparos = (ent.disparos || 0) + 1;
    json(res, 200, { ok: true, situacao: 'reenviada', entrega_id: ent.id });
  });

  rota('GET', '/api/orq/eventos', (req, res, eu) => {
    const evs = orqArea(areaAtivaDe(eu)).eventos_orq || [];
    json(res, 200, {
      ok: true,
      catalogo: [
        { nome: 'pedido.entregue', quando: 'um pedido da Caixa chegou numa conversa', campos: 'pedido, conversa, area, funcionario' },
        { nome: 'subir.entrega_pronta', quando: 'uma entrega foi declarada pronta pra subir', campos: 'entrega, conversa' },
        { nome: 'saude.alerta', quando: 'o vigia de saúde viu um produto caído', campos: 'produto, checagem' },
      ],
      eventos: evs,
      recentes: evs,
      resumo: { ultimo: evs.length ? evs[0].id : 0, em: evs.length ? evs[0].em : 0 },
    });
  });
  rota('POST', '/api/orq/eventos/simular', (req, res, eu, _, corpo) => {
    if (!eTexto(corpo.evento)) return malformado(res);
    if (corpo.dry_run != null && typeof corpo.dry_run !== 'boolean') return malformado(res);
    const evento = corpo.evento.trim();
    if (!evento || evento.length > 90 || !/^[a-z0-9_.-]+$/.test(evento)) return invalido(res, 'Nome de evento inválido.');
    const dry = corpo.dry_run !== false;
    const d = orqArea(areaAtivaDe(eu));
    const alvos = [
      ...(d.regras_gatilho || []).map((r) => {
        const casa = r.ativa !== false && casaPadrao(r.gatilho_evento, evento);
        return { tipo: 'regra', id: r.id, nome: r.nome, padrao: r.gatilho_evento, casa, motivo: casa ? 'padrão casa' : r.ativa === false ? 'regra pausada' : 'padrão não casa' };
      }),
      ...(d.rotinas || []).filter((r) => r.gatilho_evento).map((r) => {
        const casa = r.ligada !== false && casaPadrao(r.gatilho_evento, evento);
        return { tipo: 'rotina', id: r.id, nome: r.nome, padrao: r.gatilho_evento, casa, motivo: casa ? 'padrão casa' : r.ligada === false ? 'rotina pausada' : 'padrão não casa' };
      }),
    ];
    const disparos = dry ? 0 : alvos.filter((a) => a.casa).length;
    if (!dry) d.eventos_orq = [{ id: novoIdAgenda(), nome: evento, dados: eObjeto(corpo.dados) ? corpo.dados : {}, em: msAgora(), conversa_id: null, origem: 'simulador', disparos }, ...(d.eventos_orq || [])];
    json(res, 200, { ok: true, resultado: { evento, dry_run: dry, disparos, alvos } });
  });
  rota('GET', '/api/orq/eventos/chaves', (req, res, eu) => json(res, 200, { ok: true, chaves: orqArea(areaAtivaDe(eu)).chaves_evento || [] }));
  rota('POST', '/api/orq/eventos/chaves', (req, res, eu, _, corpo) => {
    if (!eTexto(corpo.nome)) return malformado(res);
    if (corpo.prefixos != null && (!Array.isArray(corpo.prefixos) || !corpo.prefixos.every(eTexto))) return malformado(res);
    if (corpo.teto_hora != null && !Number.isInteger(corpo.teto_hora)) return malformado(res);
    const nome = corpo.nome.trim();
    if (!nome || nome.length > 80) return invalido(res, 'Nome da chave obrigatório (1..=80 caracteres).');
    const brutos = corpo.prefixos || [];
    if (brutos.length > 16) return invalido(res, 'Máximo de 16 prefixos por chave.');
    const prefixos = [];
    for (const raw of brutos.length ? brutos : ['externo.*']) {
      let p = raw.trim();
      if (!p.startsWith('externo.')) p = `externo.${p}`;
      if (!padraoEventoOk(p)) return invalido(res, `Prefixo de evento inválido: '${raw}' (use ex.: externo.* ou externo.stripe.*).`);
      if (!prefixos.includes(p)) prefixos.push(p);
    }
    const d = orqArea(areaAtivaDe(eu));
    const id = novoIdAgenda();
    const token = `orq_ev_sim_${id}`;
    const chave = { id, nome, prefixos, token_dica: dica(token), teto_hora: corpo.teto_hora ?? 600, ativa: true, ultimo_uso_em: null, criado_em: msAgora() };
    d.chaves_evento = [chave, ...(d.chaves_evento || [])];
    json(res, 201, { ok: true, chave, token });
  });
  rota('DELETE', '/api/orq/eventos/chaves/([^/]+)', (req, res, eu, [id]) => {
    const d = orqArea(areaAtivaDe(eu));
    d.chaves_evento = (d.chaves_evento || []).filter((x) => String(x.id) !== id);
    json(res, 200, { ok: true });
  });

  rota('GET', '/api/orq/gatilhos/regras', (req, res, eu) => json(res, 200, { ok: true, regras: orqArea(areaAtivaDe(eu)).regras_gatilho || [] }));
  rota('POST', '/api/orq/gatilhos/regras', (req, res, eu, _, corpo) => {
    if (!eTexto(corpo.nome) || !eTexto(corpo.gatilho_evento) || !eTexto(corpo.acao_tipo) || corpo.acao_config === undefined) return malformado(res);
    for (const k of ['espera_min', 'teto_hora']) if (corpo[k] != null && !Number.isInteger(corpo[k])) return malformado(res);
    const nome = corpo.nome.trim();
    const padrao = corpo.gatilho_evento.trim();
    if (!nome || nome.length > 80) return invalido(res, 'Nome da regra inválido.');
    if (!padraoEventoOk(padrao)) return invalido(res, 'Padrão de evento inválido.');
    const acao = ACOES_REGRA[corpo.acao_tipo];
    if (!acao) return invalido(res, 'acao_tipo inválido: use criar_tarefa, caixa ou webhook_saida.');
    if (!eObjeto(corpo.acao_config)) return invalido(res, 'acao_config deve ser um objeto JSON.');
    const [campo, max] = acao;
    const valor = corpo.acao_config[campo];
    if (!eTexto(valor) || !valor.trim() || valor.trim().length > max) {
      if (corpo.acao_tipo === 'criar_tarefa') return invalido(res, 'criar_tarefa exige titulo (1..=160 caracteres).');
      if (corpo.acao_tipo === 'caixa') return invalido(res, 'caixa exige texto (1..=4000 caracteres).');
      return invalido(res, 'webhook_saida exige url http(s) pública.');
    }
    if (corpo.acao_tipo === 'webhook_saida' && !/^https?:\/\/[a-z0-9.-]+\.[a-z]{2,}(\/|$)/i.test(valor.trim())) return invalido(res, 'webhook_saida exige url http(s) pública.');
    const d = orqArea(areaAtivaDe(eu));
    const regra = { id: novoIdAgenda(), nome, ativa: corpo.ativa !== false, aprovada: true, gatilho_evento: padrao, gatilho_filtro: eObjeto(corpo.gatilho_filtro) ? corpo.gatilho_filtro : {}, espera_min: corpo.espera_min ?? 0, teto_hora: corpo.teto_hora ?? 60, acao_tipo: corpo.acao_tipo, acao_config: { ...corpo.acao_config, [campo]: valor.trim() }, disparos_total: 0, ultimo_em: null, criado_em: msAgora(), atualizado_em: msAgora() };
    d.regras_gatilho = [regra, ...(d.regras_gatilho || [])];
    json(res, 201, { ok: true, regra });
  });
  rota('PATCH', '/api/orq/gatilhos/regras/([^/]+)', (req, res, eu, [id], corpo) => {
    const r = achar(orqArea(areaAtivaDe(eu)).regras_gatilho, id);
    if (!r) return erro(res, 404, 'nao_encontrado', 'Regra não encontrada.');
    for (const k of ['nome', 'gatilho_evento']) if (corpo[k] != null && !eTexto(corpo[k])) return malformado(res);
    if (corpo.ativa != null && typeof corpo.ativa !== 'boolean') return malformado(res);
    for (const k of ['espera_min', 'teto_hora']) if (corpo[k] != null && !Number.isInteger(corpo[k])) return malformado(res);
    for (const k of ['nome', 'gatilho_evento', 'ativa', 'espera_min', 'teto_hora']) if (corpo[k] != null) r[k] = corpo[k];
    if (eObjeto(corpo.acao_config)) r.acao_config = corpo.acao_config;
    r.atualizado_em = msAgora();
    json(res, 200, { ok: true, regra: r });
  });
  rota('DELETE', '/api/orq/gatilhos/regras/([^/]+)', (req, res, eu, [id]) => {
    const d = orqArea(areaAtivaDe(eu));
    d.regras_gatilho = (d.regras_gatilho || []).filter((x) => String(x.id) !== id);
    json(res, 200, { ok: true });
  });
  // ListaDrive (arquivos-eventos/src/drive.rs): { modo, pasta, q, pastas, arquivos, total, lixeira, uso, ... } por pasta.
  const driveDe = (eu) => orqArea('trabalho');
  rota('GET', '/api/orq/drive', (req, res, eu) => {
    const u = new URL(req.url, 'http://x');
    const pasta = String(u.searchParams.get('pasta') || '').replace(/^\/+|\/+$/g, '');
    const d = driveDe(eu);
    const filhoDireto = (c) => (pasta ? c.startsWith(`${pasta}/`) && !c.slice(pasta.length + 1).includes('/') : !c.includes('/'));
    const todasPastas = d.drive_pastas || [];
    const pastas = todasPastas.filter(filhoDireto).map((c) => ({
      nome: c.split('/').pop(), caminho: c,
      itens: todasPastas.filter((x) => x.startsWith(`${c}/`)).length + (d.drive || []).filter((a) => a.caminho.startsWith(`${c}/`)).length,
    }));
    const arquivos = (d.drive || []).filter((a) => filhoDireto(a.caminho));
    json(res, 200, { modo: 'pasta', pasta, q: null, pastas, arquivos, total: pastas.length + arquivos.length, lixeira: 0, uso: { bytes: 0, arquivos: (d.drive || []).length }, ignorados: 0, ignorados_porque: '' });
  });
  rota('POST', '/api/orq/drive/pasta', (req, res, eu, _, corpo) => {
    // CorpoDrivePasta { caminho: String }: sem `caminho` o serde recusa (400), como no backend.
    if (typeof corpo.caminho !== 'string') return erro(res, 400, 'pedido.invalido', 'JSON inválido: falta o campo `caminho`.');
    const c = corpo.caminho.trim().replace(/^\/+|\/+$/g, '');
    if (!c || c.split('/').some((x) => !x || x === '.' || x === '..')) return invalido(res, 'caminho inválido.');
    const d = driveDe(eu);
    const partes = c.split('/');
    for (let i = 1; i <= partes.length; i++) {
      const sub = partes.slice(0, i).join('/');
      if (!(d.drive_pastas || []).includes(sub)) d.drive_pastas = [...(d.drive_pastas || []), sub];
    }
    json(res, 201, { ok: true, caminho: c });
  });
  // Drive e Wiki são da empresa toda no N2 (sem área, A-3 /): o simulador lê os da área padrão.
  rota('GET', '/api/orq/wiki/projetos', (req, res) => json(res, 200, { ok: true, projetos: orqArea('trabalho').wiki_projetos || [] }));
  rota('GET', '/api/orq/wiki/paginas', (req, res, eu) => {
    const u = new URL(req.url, 'http://x');
    // get_wiki_paginas: com `q` (ou `busca`) devolve { busca: ResultadoBuscaWiki }; sem, { projeto, paginas }.
    const qBruto = (u.searchParams.get('q') || u.searchParams.get('busca') || '').trim();
    const q = qBruto.toLowerCase();
    const d = orqArea('trabalho');
    if (q) {
      const resultados = (d.wiki_paginas || []).filter((p) => `${p.titulo} ${p.resumo}`.toLowerCase().includes(q))
        .map((p) => ({ caminho: p.caminho, titulo: p.titulo, tipo: p.tipo || 'pagina', resumo: p.resumo, score: 1, origemHit: 'texto' }));
      return json(res, 200, { ok: true, busca: { projeto: 'principal', consulta: qBruto, modo: 'texto', totalDiretos: resultados.length, totalExpandidosGrafo: 0, resultados, fontesEncontradas: [], citacoes: [], contextoNumerado: '' } });
    }
    json(res, 200, { ok: true, projeto: 'principal', paginas: d.wiki_paginas || [] });
  });
  rota('GET', '/api/orq/conectores', (req, res, eu) => json(res, 200, { ok: true, conectores: orqArea(areaAtivaDe(eu)).conectores || [] }));
  rota('GET', '/api/orq/chrome/sessoes', (req, res) => json(res, 200, { ok: true, sessoes: [] }));
  rota('GET', '/api/orq/nuvem/chaves', (req, res) => json(res, 200, { ok: true, chaves: [] }));
  rota('POST', '/api/v1/sessao-web/sair', (req, res, eu) => {
    if (eu.idSessao) {
      const sw = sessoesWeb.get(eu.idSessao);
      if (sw) sw.revogada = true;
      for (const c of clientesSSE) if (c.idSessao === eu.idSessao) c.res.destroy(); // C-13
    }
    for (const ab of mundo.navAbas.values()) {
      if (ab.pessoa === eu.pessoa) for (const r of ab.sseClientes) r.destroy();
    }
    for (const ts of mundo.termSessoes.values()) {
      if (ts.pessoa === eu.pessoa) for (const r of ts.sseClientes) r.destroy();
    }
    if (typeof opcoes.aoRevogarSessao === 'function') opcoes.aoRevogarSessao(eu.pessoa);
    json(res, 200, { ok: true }, { 'Set-Cookie': 'portal_sessao=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0' });
  });

  // ---------- Rotas Onda 3: Navegador ao Vivo (/api/v1/areas/{area}/navegador/*) ----------
  // JPEG 8x8 (eb com DHT completa) e PNG 1x1 válidos para createImageBitmap e capturas reais em Chromium
  const JPEG_1X1_B64 = '/9j/4AAQSkZJRgABAgAAAQABAAD//gAQTGF2YzYwLjMxLjEwMgD/2wBDAAgEBAQEBAUFBQUFBQYGBgYGBgYGBgYGBgYHBwcICAgHBwcGBgcHCAgICAkJCQgICAgJCQoKCgwMCwsODg4RERT/xABMAAEBAAAAAAAAAAAAAAAAAAAABgEBAQAAAAAAAAAAAAAAAAAABgcQAQAAAAAAAAAAAAAAAAAAAAARAQAAAAAAAAAAAAAAAAAAAAD/wAARCAAIAAgDASIAAhEAAxEA/9oADAMBAAIRAxEAPwCeAU8Vf//Z';
  const PNG_1X1_B64 = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+a8b8AAAAASUVORK5CYII=';

  const PERFIS_NAV_META = [
    { id: 'padrao', tipo: 'persistente_pessoa', rotulo: 'Meu navegador (VPS)' },
    { id: 'anonimo', tipo: 'efemero', rotulo: 'Anônimo' },
    { id: 'funcionario', tipo: 'persistente_funcionario', rotulo: 'Funcionários (@slug)' },
    { id: 'site', tipo: 'persistente_site', rotulo: 'Por site' },
    { id: 'nuvem', tipo: 'nuvem', rotulo: 'Na nuvem' },
  ];

  const validarUrlNav = (bruto) => {
    const s = String(bruto || '').trim();
    if (!s || s === 'about:blank') return 'about:blank';
    let u;
    try { u = new URL(s); } catch { return null; }
    if (u.protocol !== 'http:' && u.protocol !== 'https:') return null;
    const host = u.hostname.toLowerCase();
    if (host === 'localhost' || host.endsWith('.localhost') || host === '127.0.0.1' || host === '[::1]' || host.startsWith('169.254.') || host.startsWith('10.') || host.startsWith('192.168.')) {
      return null; // R12 / D6: zero loopback/privado
    }
    return u.href;
  };

  const exigirPessoaArea = (res, eu, areaId) => {
    if ((eu.tipo_ator || 'pessoa') !== 'pessoa') {
      erro(res, 403, 'acesso.negado', 'Somente pessoa pode operar navegador/terminal.');
      return false;
    }
    if (!RE_AREA_ID.test(areaId) || !areaAutorizada(areaId)) {
      erro(res, 403, 'area.negada', 'Área indisponível ou sem permissão.');
      return false;
    }
    return true;
  };

  const abaNavDe = (res, eu, areaId, abaId) => {
    if (!exigirPessoaArea(res, eu, areaId)) return null;
    const ab = mundo.navAbas.get(abaId);
    if (!ab || ab.area !== areaId) {
      erro(res, 404, 'navegador.aba_inexistente', 'Aba do navegador não encontrada.');
      return null;
    }
    if (ab.pessoa !== eu.pessoa) {
      erro(res, 403, 'acesso.dono', 'Somente o dono da sessão do navegador pode operá-la (S-23).');
      return null;
    }
    return ab;
  };

  const resumoAbaNav = (ab) => ({
    aba_id: ab.aba_id,
    titulo: ab.titulo,
    url: ab.url,
    ativa: ab.ativa,
    carregando: ab.carregando,
    pode_voltar: ab.idxHist > 0,
    pode_avancar: ab.idxHist < ab.historico.length - 1,
    largura: ab.largura,
    altura: ab.altura,
    modo_controle: ab.modo_controle,
    aguardando_ajuda: ab.aguardando_ajuda || null,
  });

  const emitirNavSse = (ab, evento, payload) => {
    const bloco = `event: ${evento}\ndata: ${JSON.stringify(payload)}\n\n`;
    for (const r of [...ab.sseClientes]) {
      try { r.write(bloco); } catch { ab.sseClientes.delete(r); }
    }
  };

  const abasNavDoPerfil = (pessoa, area, perfil) => [...mundo.navAbas.values()]
    .filter((a) => a.pessoa === pessoa && a.area === area && a.perfil === perfil);

  rota('GET', '/api/v1/areas/([^/]+)/navegador/estado', (req, res, eu, [areaId]) => {
    if (!exigirPessoaArea(res, eu, areaId)) return;
    const perfis = PERFIS_NAV_META.map((p) => {
      const abas = abasNavDoPerfil(eu.pessoa, areaId, p.id);
      const ligado = abas.length > 0 || mundo.navPerfisLigados.has(`${eu.pessoa}|${areaId}|${p.id}`);
      return { ...p, ligado, abas_qtd: abas.length, rss_mb: ligado ? 180 : 0 };
    });
    json(res, 200, { ok: true, disponivel: true, perfis, teto_abas: 8, teto_perfis: 2 });
  });

  rota('GET', '/api/v1/areas/([^/]+)/navegador/abas', (req, res, eu, [areaId]) => {
    if (!exigirPessoaArea(res, eu, areaId)) return;
    const u = new URL(req.url, 'http://x');
    const perfil = String(u.searchParams.get('perfil') || 'padrao');
    const abas = abasNavDoPerfil(eu.pessoa, areaId, perfil).map(resumoAbaNav);
    json(res, 200, { ok: true, perfil, abas });
  });

  rota('POST', '/api/v1/areas/([^/]+)/navegador/abas', (req, res, eu, [areaId], corpo) => {
    if (!exigirPessoaArea(res, eu, areaId)) return;
    const perfil = String(corpo.perfil || 'padrao');
    const tipo_perfil = String(corpo.tipo_perfil || 'persistente_pessoa');
    const url = corpo.url ? validarUrlNav(corpo.url) : 'about:blank';
    if (!url) return erro(res, 400, 'navegador.url_recusada', 'URL recusada pela guarda de rede (R12/D6).');
    const existentes = abasNavDoPerfil(eu.pessoa, areaId, perfil);
    if (existentes.length >= 8) return erro(res, 429, 'navegador.teto_abas', 'Limite de 8 abas por perfil atingido.');
    const perfisAtivos = new Set([...mundo.navAbas.values()].filter((a) => a.pessoa === eu.pessoa).map((a) => `${a.area}|${a.perfil}`));
    if (!perfisAtivos.has(`${areaId}|${perfil}`) && perfisAtivos.size >= 2) {
      return erro(res, 429, 'navegador.teto_perfis', 'Limite de 2 perfis simultâneos atingido.');
    }
    for (const a of existentes) a.ativa = false;
    const id = `nav-${mundo.navSeq++}`;
    const ab = {
      aba_id: id,
      pessoa: eu.pessoa,
      area: areaId,
      perfil,
      tipo_perfil,
      url,
      titulo: url === 'about:blank' ? 'Nova guia' : new URL(url).hostname,
      ativa: true,
      carregando: false,
      historico: [url],
      idxHist: 0,
      largura: Math.max(320, Math.min(2560, Number(corpo.largura) || 1280)),
      altura: Math.max(320, Math.min(1600, Number(corpo.altura) || 800)),
      dpr: 1,
      modo_controle: 'observar',
      aguardando_ajuda: null,
      selecaoTexto: 'Seleção de teste do navegador remoto',
      sseClientes: new Set(),
      entradas: [],
      uploads: [],
      seq: 0,
    };
    mundo.navAbas.set(id, ab);
    mundo.navPerfisLigados.set(`${eu.pessoa}|${areaId}|${perfil}`, true);
    json(res, 200, { ok: true, aba: resumoAbaNav(ab) });
  });

  rota('DELETE', '/api/v1/areas/([^/]+)/navegador/abas/([^/]+)', (req, res, eu, [areaId, abaId]) => {
    const ab = abaNavDe(res, eu, areaId, abaId);
    if (!ab) return;
    for (const r of ab.sseClientes) r.destroy();
    ab.sseClientes.clear();
    mundo.navAbas.delete(abaId);
    json(res, 200, { ok: true });
  });

  rota('POST', '/api/v1/areas/([^/]+)/navegador/abas/([^/]+)/ativar', (req, res, eu, [areaId, abaId]) => {
    const ab = abaNavDe(res, eu, areaId, abaId);
    if (!ab) return;
    for (const x of abasNavDoPerfil(eu.pessoa, areaId, ab.perfil)) x.ativa = x.aba_id === abaId;
    json(res, 200, { ok: true });
  });

  rota('POST', '/api/v1/areas/([^/]+)/navegador/abas/([^/]+)/navegar', (req, res, eu, [areaId, abaId], corpo) => {
    const ab = abaNavDe(res, eu, areaId, abaId);
    if (!ab) return;
    const url = validarUrlNav(corpo.url);
    if (!url) return erro(res, 400, 'navegador.url_recusada', 'URL recusada pela guarda de rede (R12/D6).');
    ab.historico = ab.historico.slice(0, ab.idxHist + 1);
    ab.historico.push(url);
    ab.idxHist = ab.historico.length - 1;
    ab.url = url;
    ab.titulo = url === 'about:blank' ? 'Nova guia' : new URL(url).hostname;
    emitirNavSse(ab, 'estado', resumoAbaNav(ab));
    emitirNavSse(ab, 'quadro', { seq: ++ab.seq, formato: 'jpeg', largura: ab.largura, altura: ab.altura, dados_b64: JPEG_1X1_B64, ts: Date.now() });
    json(res, 200, { ok: true, url: ab.url });
  });

  rota('POST', '/api/v1/areas/([^/]+)/navegador/abas/([^/]+)/voltar', (req, res, eu, [areaId, abaId]) => {
    const ab = abaNavDe(res, eu, areaId, abaId);
    if (!ab) return;
    const mudou = ab.idxHist > 0;
    if (mudou) {
      ab.idxHist--;
      ab.url = ab.historico[ab.idxHist];
      ab.titulo = ab.url === 'about:blank' ? 'Nova guia' : new URL(ab.url).hostname;
      emitirNavSse(ab, 'estado', resumoAbaNav(ab));
    }
    json(res, 200, { ok: true, mudou });
  });

  rota('POST', '/api/v1/areas/([^/]+)/navegador/abas/([^/]+)/avancar', (req, res, eu, [areaId, abaId]) => {
    const ab = abaNavDe(res, eu, areaId, abaId);
    if (!ab) return;
    const mudou = ab.idxHist < ab.historico.length - 1;
    if (mudou) {
      ab.idxHist++;
      ab.url = ab.historico[ab.idxHist];
      ab.titulo = ab.url === 'about:blank' ? 'Nova guia' : new URL(ab.url).hostname;
      emitirNavSse(ab, 'estado', resumoAbaNav(ab));
    }
    json(res, 200, { ok: true, mudou });
  });

  rota('POST', '/api/v1/areas/([^/]+)/navegador/abas/([^/]+)/recarregar', (req, res, eu, [areaId, abaId]) => {
    const ab = abaNavDe(res, eu, areaId, abaId);
    if (!ab) return;
    emitirNavSse(ab, 'quadro', { seq: ++ab.seq, formato: 'jpeg', largura: ab.largura, altura: ab.altura, dados_b64: JPEG_1X1_B64, ts: Date.now() });
    json(res, 200, { ok: true });
  });

  rota('POST', '/api/v1/areas/([^/]+)/navegador/abas/([^/]+)/redimensionar', (req, res, eu, [areaId, abaId], corpo) => {
    const ab = abaNavDe(res, eu, areaId, abaId);
    if (!ab) return;
    ab.largura = Math.max(320, Math.min(2560, Math.round(Number(corpo.largura) || ab.largura)));
    ab.altura = Math.max(320, Math.min(1600, Math.round(Number(corpo.altura) || ab.altura)));
    ab.dpr = Math.max(1, Math.min(2, Number(corpo.dpr) || 1));
    json(res, 200, { ok: true, largura: ab.largura, altura: ab.altura, dpr: ab.dpr });
  });

  rota('POST', '/api/v1/areas/([^/]+)/navegador/abas/([^/]+)/modo', (req, res, eu, [areaId, abaId], corpo) => {
    const ab = abaNavDe(res, eu, areaId, abaId);
    if (!ab) return;
    const modo = corpo.modo === 'assumir' ? 'assumir' : 'observar';
    ab.modo_controle = modo;
    emitirNavSse(ab, 'estado', resumoAbaNav(ab));
    json(res, 200, { ok: true, modo });
  });

  rota('GET', '/api/v1/areas/([^/]+)/navegador/abas/([^/]+)/fluxo', (req, res, eu, [areaId, abaId]) => {
    const ab = abaNavDe(res, eu, areaId, abaId);
    if (!ab) return;
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-store',
      Connection: 'keep-alive',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
    });
    res.write(': conectado\n\n');
    const regSse = { res, idSessao: eu.idSessao || null, sessao: null };
    clientesSSE.add(regSse);
    ab.sseClientes.add(res);
    res.write(`event: estado\ndata: ${JSON.stringify(resumoAbaNav(ab))}\n\n`);
    res.write(`event: abas\ndata: ${JSON.stringify({ abas: abasNavDoPerfil(eu.pessoa, areaId, ab.perfil).map(resumoAbaNav) })}\n\n`);
    res.write(`event: quadro\ndata: ${JSON.stringify({ seq: ++ab.seq, formato: 'jpeg', largura: ab.largura, altura: ab.altura, dados_b64: JPEG_1X1_B64, ts: Date.now() })}\n\n`);
    req.on('close', () => {
      clientesSSE.delete(regSse);
      ab.sseClientes.delete(res);
    });
  }, { sse: true });

  rota('POST', '/api/v1/areas/([^/]+)/navegador/abas/([^/]+)/entrada', (req, res, eu, [areaId, abaId], corpo) => {
    const ab = abaNavDe(res, eu, areaId, abaId);
    if (!ab) return;
    if (ab.modo_controle !== 'assumir') {
      return erro(res, 403, 'navegador.somente_observacao', 'Ative o modo Assumir para enviar comandos à página.');
    }
    const evs = Array.isArray(corpo.eventos) ? corpo.eventos : [];
    if (!evs.length || evs.length > 32) return erro(res, 400, 'pedido.campo_invalido', 'Envie entre 1 e 32 eventos por lote.');
    for (const ev of evs) {
      if (ev && ev.tipo === 'colar' && Buffer.byteLength(String(ev.texto || '')) > 64 * 1024) {
        return erro(res, 413, 'pedido.grande_demais', 'Texto para colar excede 64 KiB.');
      }
    }
    ab.entradas.push(...evs.map((ev) => (ev && ev.tipo === 'colar' ? { tipo: 'colar', tamanho: String(ev.texto || '').length } : ev)));
    json(res, 200, { ok: true, aceitos: evs.length });
  });

  rota('POST', '/api/v1/areas/([^/]+)/navegador/abas/([^/]+)/copiar', (req, res, eu, [areaId, abaId]) => {
    const ab = abaNavDe(res, eu, areaId, abaId);
    if (!ab) return;
    json(res, 200, { ok: true, texto: ab.selecaoTexto || '' });
  });

  rota('POST', '/api/v1/areas/([^/]+)/navegador/abas/([^/]+)/captura', (req, res, eu, [areaId, abaId], corpo) => {
    const ab = abaNavDe(res, eu, areaId, abaId);
    if (!ab) return;
    const fmt = corpo.formato === 'jpeg' ? 'jpeg' : 'png';
    const mime = fmt === 'jpeg' ? 'image/jpeg' : 'image/png';
    const b64 = fmt === 'jpeg' ? JPEG_1X1_B64 : PNG_1X1_B64;
    if (corpo.salvar_na_area && typeof corpo.salvar_na_area.caminho === 'string') {
      const cam = validarCaminhoRel(corpo.salvar_na_area.caminho);
      if (!cam || ehOcultoGit(cam)) return erro(res, 400, 'pedido.campo_invalido', 'Caminho inválido.');
      if (ehTrancado(cam)) return erro(res, 403, 'arquivos.trancado', 'Não é permitido salvar captura em caminho trancado (PS-A6/PS-A7).');
      const mapa = mundo.arquivosPorArea.get(areaId);
      const buf = Buffer.from(b64, 'base64');
      if (mapa) {
        mapa.set(cam, { tipo: 'arquivo', caminho: cam, nome: cam.split('/').pop(), mime, bytes: buf, tamanho: buf.length, modificado_em: new Date().toISOString(), etag: `"cap-${randomBytes(4).toString('hex')}"` });
      }
      return json(res, 200, { ok: true, mime, caminho_salvo: cam });
    }
    json(res, 200, { ok: true, mime, dados_b64: b64 });
  });

  rota('POST', '/api/v1/areas/([^/]+)/navegador/abas/([^/]+)/upload', (req, res, eu, [areaId, abaId], corpo) => {
    const ab = abaNavDe(res, eu, areaId, abaId);
    if (!ab) return;
    if (!corpo.pedido_id) return erro(res, 400, 'pedido.campo_invalido', 'Falta pedido_id.');
    if (corpo.origem === 'area') {
      const cam = validarCaminhoRel(corpo.caminho);
      if (!cam || ehOcultoGit(cam)) return erro(res, 400, 'pedido.campo_invalido', 'Caminho inválido.');
      if (ehTrancado(cam)) return erro(res, 403, 'arquivos.trancado', 'Arquivo trancado não pode ser enviado ao navegador (PS-N4).');
      ab.uploads.push({ pedido_id: corpo.pedido_id, origem: 'area', caminho: cam });
      return json(res, 200, { ok: true });
    }
    if (corpo.origem === 'aparelho') {
      const tam = Buffer.from(String(corpo.dados_b64 || ''), 'base64').length;
      if (tam > 50 * MIB) return erro(res, 413, 'pedido.grande_demais', 'Arquivo excede 50 MiB.');
      ab.uploads.push({ pedido_id: corpo.pedido_id, origem: 'aparelho', nome: String(corpo.nome || 'arquivo'), tamanho: tam });
      return json(res, 200, { ok: true });
    }
    erro(res, 400, 'pedido.campo_invalido', 'origem inválida.');
  }, { limite: 68 * MIB });

  rota('POST', '/api/v1/areas/([^/]+)/navegador/encerrar', (req, res, eu, [areaId], corpo) => {
    if (!exigirPessoaArea(res, eu, areaId)) return;
    const perfil = String(corpo.perfil || 'padrao');
    for (const ab of abasNavDoPerfil(eu.pessoa, areaId, perfil)) {
      for (const r of ab.sseClientes) r.destroy();
      mundo.navAbas.delete(ab.aba_id);
    }
    mundo.navPerfisLigados.delete(`${eu.pessoa}|${areaId}|${perfil}`);
    json(res, 200, { ok: true });
  });

  // ---------- Rotas Onda 3: Terminal Interativo (/api/v1/areas/{area}/terminal/*) ----------
  const termDe = (res, eu, areaId, id) => {
    if (!exigirPessoaArea(res, eu, areaId)) return null;
    const ts = mundo.termSessoes.get(id);
    if (!ts || ts.area !== areaId) {
      erro(res, 404, 'terminal.nao_encontrado', 'Sessão de terminal não encontrada.');
      return null;
    }
    if (ts.pessoa !== eu.pessoa) {
      erro(res, 403, 'acesso.dono', 'Somente o dono da sessão de terminal pode operá-la (S-23).');
      return null;
    }
    return ts;
  };

  const emitirTermSaida = (ts, dados) => {
    const seq = ++ts.seq;
    const item = { seq, dados };
    ts.historico.push(item);
    if (ts.historico.length > 500) ts.historico.shift();
    const bloco = `id: ${seq}\nevent: saida\ndata: ${JSON.stringify(item)}\n\n`;
    for (const r of [...ts.sseClientes]) {
      try { r.write(bloco); } catch { ts.sseClientes.delete(r); }
    }
  };

  const emitirTermFim = (ts, codigo_saida = 0) => {
    ts.ativo = false;
    const bloco = `event: fim\ndata: ${JSON.stringify({ codigo_saida })}\n\n`;
    for (const r of [...ts.sseClientes]) {
      try { r.write(bloco); r.end(); } catch { /* ignora */ }
    }
    ts.sseClientes.clear();
  };

  rota('GET', '/api/v1/areas/([^/]+)/terminal/sessoes', (req, res, eu, [areaId]) => {
    if (!exigirPessoaArea(res, eu, areaId)) return;
    const sessoes = [...mundo.termSessoes.values()]
      .filter((t) => t.pessoa === eu.pessoa && t.area === areaId)
      .map(({ id, titulo, cols, rows, criado_em, ativo, ocioso_s }) => ({ id, titulo, cols, rows, criado_em, ativo, ocioso_s }));
    json(res, 200, { ok: true, sessoes, teto: 8 });
  });

  rota('POST', '/api/v1/areas/([^/]+)/terminal/sessoes', (req, res, eu, [areaId], corpo) => {
    if (!exigirPessoaArea(res, eu, areaId)) return;
    const vivos = [...mundo.termSessoes.values()].filter((t) => t.pessoa === eu.pessoa && t.ativo).length;
    if (vivos >= 8) return erro(res, 429, 'terminal.teto', 'Limite de 8 terminais vivos por pessoa atingido.');
    const id = `term-${mundo.termSeq++}`;
    const cols = Math.max(20, Math.min(300, Math.round(Number(corpo.cols) || 80)));
    const rows = Math.max(5, Math.min(120, Math.round(Number(corpo.rows) || 24)));
    const ts = {
      id,
      pessoa: eu.pessoa,
      area: areaId,
      titulo: String(corpo.titulo || `Terminal · ${areaId}`),
      cols,
      rows,
      criado_em: new Date().toISOString(),
      ativo: true,
      ocioso_s: 0,
      seq: 0,
      historico: [],
      sseClientes: new Set(),
      entradas: [],
    };
    mundo.termSessoes.set(id, ts);
    emitirTermSaida(ts, `\u001b[1;32mnucleo@${areaId}\u001b[0m:~$ `);
    json(res, 200, { ok: true, sessao: { id: ts.id, titulo: ts.titulo, cols: ts.cols, rows: ts.rows, criado_em: ts.criado_em, ativo: true, ocioso_s: 0 } });
  });

  rota('GET', '/api/v1/areas/([^/]+)/terminal/sessoes/([^/]+)/fluxo', (req, res, eu, [areaId, id]) => {
    const ts = termDe(res, eu, areaId, id);
    if (!ts) return;
    res.writeHead(200, {
      'Content-Type': 'text/event-stream; charset=utf-8',
      'Cache-Control': 'no-store',
      Connection: 'keep-alive',
      'X-Content-Type-Options': 'nosniff',
      'Content-Security-Policy': "default-src 'none'; frame-ancestors 'none'",
    });
    res.write(': conectado\n\n');
    const regSse = { res, idSessao: eu.idSessao || null, sessao: null };
    clientesSSE.add(regSse);
    ts.sseClientes.add(res);
    const lastId = Number(req.headers['last-event-id'] || 0) || 0;
    for (const it of ts.historico) {
      if (it.seq > lastId) res.write(`id: ${it.seq}\nevent: saida\ndata: ${JSON.stringify(it)}\n\n`);
    }
    if (!ts.ativo) {
      res.write(`event: fim\ndata: ${JSON.stringify({ codigo_saida: 0 })}\n\n`);
      res.end();
      clientesSSE.delete(regSse);
      ts.sseClientes.delete(res);
      return;
    }
    req.on('close', () => {
      clientesSSE.delete(regSse);
      ts.sseClientes.delete(res);
    });
  }, { sse: true });

  rota('POST', '/api/v1/areas/([^/]+)/terminal/sessoes/([^/]+)/entrada', (req, res, eu, [areaId, id], corpo) => {
    const ts = termDe(res, eu, areaId, id);
    if (!ts) return;
    const dados = typeof corpo.dados === 'string' ? corpo.dados : '';
    if (Buffer.byteLength(dados) > 16 * 1024) return erro(res, 413, 'pedido.grande_demais', 'Entrada excede 16 KiB.');
    ts.entradas.push(dados.length);
    if (dados === '\u0003') {
      emitirTermSaida(ts, `^C\n\u001b[1;32mnucleo@${ts.area}\u001b[0m:~$ `);
    } else if (dados === '\u0004' || dados.trim() === 'exit') {
      emitirTermSaida(ts, 'logout\n');
      emitirTermFim(ts, 0);
    } else if (dados.trim() === 'm73') {
      emitirTermSaida(ts, `m73\nAlerta oculto: abc\u202Edef\n\u001b[1;32mnucleo@${ts.area}\u001b[0m:~$ `);
    } else {
      const limpo = dados.replace(/\r$/, '');
      emitirTermSaida(ts, `${limpo}\n\u001b[36m[ok]\u001b[0m ${limpo}\n\u001b[1;32mnucleo@${ts.area}\u001b[0m:~$ `);
    }
    json(res, 200, { ok: true });
  });

  rota('POST', '/api/v1/areas/([^/]+)/terminal/sessoes/([^/]+)/redimensionar', (req, res, eu, [areaId, id], corpo) => {
    const ts = termDe(res, eu, areaId, id);
    if (!ts) return;
    ts.cols = Math.max(20, Math.min(300, Math.round(Number(corpo.cols) || ts.cols)));
    ts.rows = Math.max(5, Math.min(120, Math.round(Number(corpo.rows) || ts.rows)));
    json(res, 200, { ok: true, cols: ts.cols, rows: ts.rows });
  });

  rota('POST', '/api/v1/areas/([^/]+)/terminal/sessoes/([^/]+)/fechar', (req, res, eu, [areaId, id]) => {
    const ts = termDe(res, eu, areaId, id);
    if (!ts) return;
    emitirTermFim(ts, 0);
    json(res, 200, { ok: true });
  });

  // ---------- Rotas Onda 3: Apps Palco + Ponte Rascunho & Telas (CM-20.5, CM-22.4..22.6) ----------
  rota('GET', '/api/v1/apps/telas', (req, res, eu) => {
    const agora = Date.now();
    const telas = [];
    for (const t of mundo.telasApp.values()) {
      if (t.pessoa !== eu.pessoa) continue;
      if (agora - Date.parse(t.atualizado_em) > 30 * 60 * 1000) continue;
      telas.push({
        app_slug: t.app_slug,
        app_nome: t.app_nome,
        titulo: t.titulo ? String(t.titulo).slice(0, 120) : null,
        detalhe: t.detalhe ? String(t.detalhe).slice(0, 140) : null,
        atualizado_em: t.atualizado_em,
      });
    }
    json(res, 200, { ok: true, telas });
  });

  rota('POST', '/api/v1/apps/([^/]+)/bilhete', (req, res, eu, [slug], corpo) => {
    const app = mundo.apps.find((a) => a.slug === slug);
    if (!app) return erro(res, 404, 'app.nao_encontrado', 'App não encontrado.');
    const destino_url = app.url_isolada || app.url || '';
    let origem_app = '';
    try { origem_app = new URL(destino_url).origin; } catch { origem_app = ''; }
    const bilhete = randomBytes(32).toString('base64url');
    const expira_em = new Date(Date.now() + 45000).toISOString();
    mundo.bilhetesApp.set(bilhete, {
      bilhete,
      pessoa: eu.pessoa,
      app: slug,
      modo_embutido: corpo.modo_embutido === true,
      destino_url,
      origem_app,
      expira_em,
      usado: false,
    });
    json(res, 200, { ok: true, bilhete, destino_url, origem_app, expira_em });
  });

  rota('POST', '/api/v1/conversas/rascunhos/([^/]+)/abrir', (req, res, eu, [id], corpo) => {
    const r = mundo.rascunhosApp.get(id);
    const invalido = !r
      || r.pessoa !== eu.pessoa
      || r.usado
      || Date.now() > Date.parse(r.expira_em)
      || (corpo.origem_app && r.origem_app && corpo.origem_app !== r.origem_app);
    if (invalido) {
      // CM-22.4: outra pessoa, vencido, usado ou origem divergente → mesmo 404 sem oráculo
      return erro(res, 404, 'rascunho.indisponivel', 'Rascunho não encontrado.');
    }
    r.usado = true;
    json(res, 200, {
      ok: true,
      app_slug: r.app_slug,
      app_nome: r.app_nome,
      texto: r.texto,
      origem_entrada: 'compartilhar',
    });
  });

  // Servidores (servidores_rotas.rs `painel`): a aba padrão de Conexões lê o painel. O simulado não
  // tem servidores SSH; os nós vêm como o Rust os monta, com `ultimo_estado` só para dono/autorizados.
  rota('GET', '/api/v1/servidores/painel', (req, res, eu) => {
    const u = new URL(req.url, 'http://x');
    const busca = (u.searchParams.get('busca') || '').toLowerCase();
    const categoria = u.searchParams.get('categoria') || 'todos';
    const nos = categoria === 'ssh' ? [] : [...mundo.nos.values()]
      .filter((n) => visivelNo(n, eu) && (!busca || `${n.no} ${n.maquina}`.toLowerCase().includes(busca)))
      .map((n) => {
        const pode = donoOuAut(n, eu);
        return {
          no: n.no, maquina: n.maquina, usuario: n.usuario ?? null, dono: n.dono, estado: n.estado ?? null,
          estado_conexao: n.estado_conexao, ultimo_sinal_em: n.ultimo_sinal_em ?? null,
          ultimo_estado: pode ? n.ultimo_estado ?? null : null, telemetria: null, pode_operar: pode,
          tem_ajudante_rede: false, sessoes_ativas: 0, sessoes_lista: [], rtt_ms: null,
        };
      });
    const on = nos.filter((n) => n.estado_conexao === 'conectado').length;
    json(res, 200, {
      ok: true,
      capacidades: { servidor_no_ponte: false, tunel_tcp_loopback: false },
      nos,
      servidores_ssh: [],
      totais: { total: nos.length, online: on, degradados: 0, offline: nos.length - on, chave_alterada: 0, terminais_ativos: 0, sessoes_ativas: 0 },
    });
  });
  rota('GET', '/api/v1/nos', (req, res, eu) => {
    // api-v1 (No): `autorizados` vai ao dono e ao administrador (quem gere a
    // lista, S-21); usuário comum autorizado em nó alheio não recebe a lista.
    // `ultimo_estado` só para dono/autorizados; administrador fora da lista
    // recebe null (S-22).
    const nos = [...mundo.nos.values()].filter((n) => visivelNo(n, eu)).map((n) => {
      const item = {
        no: n.no, maquina: n.maquina, nome: n.nome ?? null, dono: n.dono, estado_conexao: n.estado_conexao,
        versao_motor: n.versao_motor ?? null, ultimo_sinal_em: n.ultimo_sinal_em ?? null,
        ultimo_estado: donoOuAut(n, eu) ? n.ultimo_estado ?? null : null,
      };
      if (veAutorizados(n, eu)) item.autorizados = [...n.autorizados];
      return item;
    });
    json(res, 200, { ok: true, nos });
  });
  const noVisivel = (res, eu, id) => {
    const n = mundo.nos.get(id);
    if (!n || !visivelNo(n, eu)) {
      erro(res, 404, 'recurso.no_nao_encontrado', 'Nó não encontrado.');
      return null;
    }
    return n;
  };
  rota('GET', '/api/v1/nos/([^/]+)/estado', (req, res, eu, [id]) => {
    const n = noVisivel(res, eu, id);
    if (!n) return;
    if (!donoOuAut(n, eu)) return erro(res, 403, 'acesso.negado', 'Só o dono ou pessoas autorizadas consultam este nó.');
    if (!noConectado(res, n)) return;
    comResultado(res, n.ultimo_estado);
  });
  rota('POST', '/api/v1/nos/([^/]+)/sondar', (req, res, eu, [id], corpo) => {
    const n = noVisivel(res, eu, id);
    if (!n) return;
    if (!donoOuAut(n, eu)) return erro(res, 403, 'acesso.negado', 'Só o dono ou pessoas autorizadas sondam agentes neste nó.');
    if (!noConectado(res, n)) return;
    const ag = (n.ultimo_estado.agentes || []).find((a) => a.agente === corpo.agente);
    if (!ag) return erro(res, 400, 'agente.desconhecido', 'Agente desconhecido para o motor.');
    comResultado(res, { agente: ag.agente, instalado: ag.instalado, versao: ag.versao, versao_conhecida: ag.versao_conhecida, anuncio: anuncioDe(ag.agente) || anuncioPadrao(ag.agente), tipos_credencial: ['chave_api'], modos_conhecidos: [{ classe: 'pergunta_sempre', id: 'default' }, { classe: 'aceita_edicoes', id: 'acceptEdits' }, { classe: 'planejamento', id: 'plan' }] });
  });
  // Leo: nome de exibição (dono ou administrador); null ou vazio volta ao hostname.
  rota('PATCH', '/api/v1/nos/([^/]+)', (req, res, eu, [id], corpo) => {
    const n = noVisivel(res, eu, id);
    if (!n) return;
    if (n.dono !== eu.pessoa && eu.papel !== 'administrador') return erro(res, 403, 'acesso.negado', 'Só o dono da máquina ou administrador muda o nome dela.');
    const v = typeof corpo.nome === 'string' ? corpo.nome.trim() : corpo.nome;
    // eslint-disable-next-line no-control-regex
    const vale = v === null || (typeof v === 'string' && [...v].length <= 40 && !/[\u0000-\u001f\u007f-\u009f\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/u.test(v));
    if (!vale) return erro(res, 400, 'pedido.campo_invalido', 'nome: até 40 caracteres, sem controle nem invisível, ou null.', false, { detalhes: { campo: 'nome' } });
    n.nome = v || null;
    json(res, 200, { ok: true, no: n.no, nome: n.nome, maquina: n.maquina });
  });
  rota('PUT', '/api/v1/nos/([^/]+)/autorizados', (req, res, eu, [id], corpo) => {
    const n = noVisivel(res, eu, id);
    if (!n) return;
    if (n.dono !== eu.pessoa && eu.papel !== 'administrador') return erro(res, 403, 'acesso.negado', 'Só o dono do nó ou administrador altera autorizados.');
    // WIRE-1b-b2: usuário do SO fixado no pareamento é de outro dono → 403 mesmo para administrador.
    if (n.usuario_so_de_outro) return erro(res, 403, 'no.isolamento_usuario_so', 'O usuário do SO deste nó é de outro dono.');
    if (!Array.isArray(corpo.autorizados) || !corpo.autorizados.every((p) => typeof p === 'string' && /^[A-Za-z0-9._:@-]{1,128}$/.test(p))) return erro(res, 400, 'pedido.campo_invalido', 'Lista de autorizados inválida.', false, { detalhes: { campo: 'autorizados' } });
    n.autorizados = [...new Set(corpo.autorizados)];
    json(res, 200, { ok: true, autorizados: n.autorizados });
  });
  rota('POST', '/api/v1/nos/pareamento', (req, res, eu) => {
    const c = mundo.gerarCodigo(eu.pessoa);
    // api-v1 (CodigoPareamento): { ok, codigo, expira_em, endereco, comando }
    json(res, 200, { ok: true, codigo: c.codigo, expira_em: c.expira_em, endereco: req.headers.host, comando: `motor parear ${req.headers.host} ${c.codigo}` });
  });
  rota('GET', '/api/v1/nos/pareamentos', (req, res, eu) => {
    const lista = [...mundo.pareamentos.values()].filter((t) => t.criador === eu.pessoa || eu.papel === 'administrador').map((t) => ({ id: t.id, maquina: t.maquina, usuario: t.usuario, impressao_digital: t.impressao_digital, expira_em: t.expira_em }));
    json(res, 200, { ok: true, pareamentos: lista });
  });
  const tentativaDe = (res, eu, id) => {
    const t = mundo.pareamentos.get(id);
    if (!t || (t.criador !== eu.pessoa && eu.papel !== 'administrador')) {
      erro(res, 404, 'pareamento.nao_encontrado', 'Tentativa de pareamento não encontrada.');
      return null;
    }
    return t;
  };
  rota('POST', '/api/v1/nos/pareamentos/([^/]+)/confirmar', (req, res, eu, [id], corpo) => {
    const t = tentativaDe(res, eu, id);
    if (!t) return;
    if (typeof corpo.impressao_digital !== 'string') return erro(res, 400, 'pedido.campo_invalido', 'Falta a impressão digital.', false, { detalhes: { campo: 'impressao_digital' } });
    const no = mundo.confirmar(t, corpo.impressao_digital);
    if (!no) return erro(res, 409, 'pareamento.impressao_divergente', 'A impressão digital não confere com a da tentativa.');
    json(res, 200, { ok: true, no });
  });
  rota('POST', '/api/v1/nos/pareamentos/([^/]+)/recusar', (req, res, eu, [id]) => {
    const t = tentativaDe(res, eu, id);
    if (!t) return;
    mundo.recusar(t);
    json(res, 200, { ok: true });
  });
  rota('POST', '/api/v1/nos/([^/]+)/revogar', (req, res, eu, [id]) => {
    const n = noVisivel(res, eu, id);
    if (!n) return;
    if (n.dono !== eu.pessoa && eu.papel !== 'administrador') return erro(res, 403, 'acesso.negado', 'Só o dono do nó ou administrador revoga.');
    const estavaConectado = n.estado_conexao === 'conectado';
    mundo.mudarConexao(n.no, 'revogado');
    json(res, 200, { ok: true, no: n.no, estado: 'revogado', conexao_derrubada: estavaConectado });
  });

  rota('GET', '/api/v1/sessoes', async (req, res, eu) => {
    const u = new URL(req.url, 'http://x');
    const f = Object.fromEntries(['no', 'estado', 'agente', 'pasta', 'area'].map((k) => [k, u.searchParams.get(k)]));
    const areaAlvo = f.area || 'trabalho';
    await esperarAtrasoArea(areaAlvo);
    let limite = Number(u.searchParams.get('limite') || 50);
    if (!Number.isInteger(limite) || limite < 1 || limite > 200) return erro(res, 400, 'pedido.campo_invalido', 'limite deve ficar entre 1 e 200.', false, { detalhes: { campo: 'limite' } });
    const lista = [...mundo.sessoes.values()]
      .filter((s) => s.dono === eu.pessoa && (s.area || 'trabalho') === areaAlvo)
      .filter((s) => (!f.no || s.no === f.no) && (!f.estado || f.estado.split(',').includes(s.estado)) && (!f.agente || s.agente === f.agente) && (!f.pasta || s.pasta === f.pasta))
      .sort((a, b) => Date.parse(b.ultima_atividade) - Date.parse(a.ultima_atividade))
      .slice(0, limite)
      .map((s) => mundo.projecaoSessao(s));
    json(res, 200, { ok: true, sessoes: lista, proximo_cursor: null });
  });
  rota('POST', '/api/v1/sessoes', (req, res, eu, _, corpo) => {
    for (const k of ['no', 'agente', 'perfil', 'pasta']) if (typeof corpo[k] !== 'string' || !corpo[k]) return erro(res, 400, 'contrato.campo_invalido', `Campo ${k} ausente ou inválido.`, false, { detalhes: { campo: k } });
    if (!corpo.modo || typeof corpo.modo !== 'object' || (!corpo.modo.classe && !corpo.modo.id)) return erro(res, 400, 'contrato.campo_invalido', 'Sem modo de permissão a abertura é recusada (M-19).', false, { detalhes: { campo: 'modo' } });
    if (corpo.servidores_ferramentas !== undefined) return erro(res, 403, 'ferramentas.endereco_invalido', 'Servidor de ferramentas fora da lista branca (S-25).', false, { detalhes: { campo: 'servidores_ferramentas' } });
    const n = mundo.nos.get(corpo.no);
    if (!n || !visivelNo(n, eu)) return erro(res, 404, 'recurso.no_nao_encontrado', 'Nó não encontrado.');
    if (!donoOuAut(n, eu)) return erro(res, 403, 'acesso.negado', 'Você não é dono nem está autorizado neste nó (S-22).');
    if (!noConectado(res, n)) return;
    const pol = n.ultimo_estado.politica;
    if (!pol.pastas_permitidas.some((p) => corpo.pasta === p || corpo.pasta.startsWith(p + '/'))) return erro(res, 403, 'politica.pasta_nao_permitida', 'A pasta não está entre as permitidas pela política local.', false, { regra: 'pastas_permitidas' });
    if (corpo.modo.classe && !pol.modos_permitidos.includes(corpo.modo.classe)) return erro(res, 403, 'politica.modo_nao_permitido', 'O modo de permissão não é permitido pela política local.', false, { regra: 'modos_permitidos' });
    let sessaoMae = null;
    if (corpo.sessao_mae !== undefined && corpo.sessao_mae !== null) {
      if (typeof corpo.sessao_mae !== 'string' || !RE_ID.test(corpo.sessao_mae)) return erro(res, 400, 'pedido.invalido', 'sessao_mae inválido.');
      const mae = mundo.sessoes.get(corpo.sessao_mae);
      if (!mae) return erro(res, 404, 'recurso.nao_encontrado', 'Sessão mãe desconhecida.');
      if (mae.dono !== eu.pessoa) return erro(res, 403, 'acesso.proibido', 'Só o dono da sessão mãe pode vincular filha.');
      sessaoMae = mae.sessao;
    }
    if (corpo.delegacao && typeof corpo.delegacao === 'object') {
      for (const k of ['estado', 'parecer', 'superada']) {
        if (corpo.delegacao[k] !== undefined && corpo.delegacao[k] !== null) {
          return erro(res, 400, 'pedido.invalido', `delegacao.${k} não pode ser definido na abertura da sessão.`);
        }
      }
    }
    // C-B3: `area` do corpo (autorizada) ou a ativa; a sessão nasce rotulada e volta na lista da área.
    const areaSessao = typeof corpo.area === 'string' && corpo.area ? corpo.area : areaAtivaDe(eu);
    if (!areaAutorizada(areaSessao)) return erro(res, 403, 'acesso.proibido', 'Sem permissão para esta área.');
    const s = mundo.criarSessao({ no: n.no, dono: eu.pessoa, agente: corpo.agente, perfil: corpo.perfil, pasta: corpo.pasta, modo: corpo.modo, modelo: corpo.modelo, esforco: corpo.esforco, sessao_mae: sessaoMae, delegacao: corpo.delegacao, area: areaSessao });
    // api-v1: { ok, sessao: <id>, resultado: <resultado de sessao.abrir> }
    const r = { sessao: s.sessao, anuncio: s.anuncio, modo: s.modo, modelo: s.modelo, esforco: s.esforco, config_imposta: s.config_imposta };
    if (corpo.primeiro_pedido && typeof corpo.primeiro_pedido.texto === 'string') {
      if (corpo.primeiro_pedido.origem && corpo.primeiro_pedido.origem !== 'pessoa') return erro(res, 403, 'acesso.origem', 'Pessoa só envia com origem pessoa.');
      r.primeiro_pedido = mundo.enviar(s, corpo.primeiro_pedido.texto, corpo.primeiro_pedido.anexos, 'pessoa');
    }
    comResultado(res, r, { sessao: s.sessao });
  }, { limite: 16 * MIB });
  rota('GET', '/api/v1/sessoes/([^/]+)', (req, res, eu, [id]) => {
    const s = sessaoDe(res, eu, id);
    if (s) json(res, 200, { ok: true, sessao: mundo.detalheSessao(s) }); // api-v1 (Sessao)
  });
  // conta da conversa: a tela lê ao abrir a conversa (estado durável da verificação da conta). A
  // troca (PUT) e o diálogo ficam no simulado N3a (n3a-servidor.mjs), que responde antes deste
  rota('GET', '/api/v1/sessoes/([^/]+)/conta', (req, res, eu, [id]) => {
    const s = sessaoDe(res, eu, id);
    if (s) json(res, 200, mundo.contaDaSessao(s));
  });
  rota('GET', '/api/v1/sessoes/([^/]+)/eventos', (req, res, eu, [id]) => {
    const s = sessaoDe(res, eu, id);
    if (!s) return;
    const u = new URL(req.url, 'http://x');
    const desde = Number(u.searchParams.get('desde_evento') || 0);
    const limite = Number(u.searchParams.get('limite') || 200);
    if (!Number.isInteger(desde) || desde < 0) return erro(res, 400, 'pedido.campo_invalido', 'desde_evento inválido.', false, { detalhes: { campo: 'desde_evento' } });
    if (!Number.isInteger(limite) || limite < 1 || limite > 5000) return erro(res, 400, 'pedido.campo_invalido', 'limite deve ficar entre 1 e 5000.', false, { detalhes: { campo: 'limite' } });
    const todos = mundo.eventos.filter((e) => e.sessao === s.sessao && e.evento_id > desde);
    const eventos = todos.slice(0, limite);
    const r = { ok: true, eventos, mais: todos.length > limite, ultimo_evento_id: s.ultimo_evento_id };
    const sd = u.searchParams.get('saida_de');
    if (sd) {
      const saida = mundo.saidas.get(sd);
      r.saida = saida ? { chamada: sd, texto: saida.texto, total_bytes: saida.total_bytes } : { chamada: sd, texto: '', total_bytes: 0 };
    }
    json(res, 200, r);
  });
  rota('GET', '/api/v1/sessoes/([^/]+)/fluxo', (req, res, eu, [id]) => {
    const s = sessaoDe(res, eu, id);
    if (s) abrirSSE(req, res, eu, s.sessao);
  }, { sse: true });
  rota('GET', '/api/v1/fluxo', (req, res, eu) => {
    // M-1 / C-B4: `?area=` autoriza a área e o fluxo só leva eventos de sessão dela.
    const areaPedida = new URL(req.url, 'http://x').searchParams.get('area');
    if (areaPedida && !areaAutorizada(areaPedida)) return erro(res, 403, 'acesso.proibido', 'Sem permissão para esta área.');
    abrirSSE(req, res, eu, null, areaPedida || null);
  }, { sse: true });
  rota('POST', '/api/v1/sessoes/([^/]+)/mensagens', (req, res, eu, [id], corpo) => {
    const s = sessaoDe(res, eu, id);
    if (!s) return;
    if (typeof corpo.texto !== 'string') return erro(res, 400, 'contrato.campo_invalido', 'Falta o texto.', false, { detalhes: { campo: 'texto' } });
    if (Buffer.byteLength(corpo.texto) > 200000) return erro(res, 413, 'pedido.texto_grande_demais', 'O texto passa de 200.000 bytes.');
    if (corpo.origem && corpo.origem !== 'pessoa') return erro(res, 403, 'acesso.origem', 'Pessoa só envia com origem pessoa (S-8).');
    if (s.estado === 'fechada') return erro(res, 409, 'sessao.fechada', 'A sessão está fechada.');
    const n = mundo.nos.get(s.no);
    if (!noConectado(res, n)) return;
    mundo.mensagensExtras.push({
      sessao: id,
      texto: corpo.texto,
      origem_entrada: corpo.origem_entrada || 'app',
      contexto_tela: corpo.contexto_tela || null,
      hora: Date.now(),
    });
    comResultado(res, mundo.enviar(s, corpo.texto, corpo.anexos, 'pessoa'));
  }, { limite: 16 * MIB });
  rota('POST', '/api/v1/sessoes/([^/]+)/parar', (req, res, eu, [id]) => {
    const s = sessaoDe(res, eu, id);
    if (s && noConectado(res, mundo.nos.get(s.no))) comResultado(res, mundo.parar(s));
  });
  rota('PATCH', '/api/v1/sessoes/([^/]+)', (req, res, eu, [id], corpo) => {
    const s = sessaoDe(res, eu, id);
    if (!s || !noConectado(res, mundo.nos.get(s.no))) return;
    if (!corpo.modo && corpo.modelo === undefined && corpo.esforco === undefined) return erro(res, 400, 'contrato.campo_invalido', 'Nada para alterar.');
    const info = { quem_mudou: 'servidor' };
    if (corpo.modo) {
      const m = s.anuncio.modos.find((x) => (corpo.modo.id && x.id === corpo.modo.id) || (!corpo.modo.id && x.classe === corpo.modo.classe));
      if (!m) return erro(res, 400, 'agente.modo_indisponivel', 'O agente não oferece o modo pedido.');
      const pol = mundo.nos.get(s.no).ultimo_estado.politica;
      if (!pol.modos_permitidos.includes(m.classe)) return erro(res, 403, 'politica.modo_nao_permitido', 'O modo de permissão não é permitido pela política local.', false, { regra: 'modos_permitidos' });
      info.modo = { classe: m.classe, id: m.id };
    }
    for (const [campo, cat] of [['modelo', 'model'], ['esforco', 'thought_level']]) {
      if (corpo[campo] === undefined) continue;
      const op = s.anuncio.opcoes.find((o) => o.categoria === cat);
      if (!op.valores.some((v) => v.valor === corpo[campo])) return erro(res, 400, 'agente.opcao_indisponivel', 'O agente não oferece o modelo ou o esforço pedido.', false, { detalhes: { recurso: campo, valor: corpo[campo] } });
      info[campo] = corpo[campo];
    }
    mundo.publicar(s, 'sessao.info', info);
    comResultado(res, { modo: s.modo, modelo: s.modelo, esforco: s.esforco });
  });
  rota('POST', '/api/v1/sessoes/([^/]+)/fechar', (req, res, eu, [id]) => {
    const s = sessaoDe(res, eu, id);
    if (s && noConectado(res, mundo.nos.get(s.no))) comResultado(res, mundo.fechar(s));
  });
  rota('GET', '/api/v1/sessoes/([^/]+)/fila', (req, res, eu, [id]) => {
    const s = sessaoDe(res, eu, id);
    if (s) json(res, 200, { ok: true, parada: s.fila.parada, motivo_espera: s.fila.parada && s.fila.itens.length ? 'parada' : undefined, itens: s.fila.itens });
  });
  rota('PATCH', '/api/v1/sessoes/([^/]+)/fila/([^/]+)', (req, res, eu, [id, item], corpo) => {
    const s = sessaoDe(res, eu, id);
    if (!s || !noConectado(res, mundo.nos.get(s.no))) return;
    const it = s.fila.itens.find((x) => x.item === item);
    if (!it) return erro(res, 404, 'fila.item_nao_encontrado', 'Item não está na fila.');
    if (typeof corpo.texto !== 'string') return erro(res, 400, 'contrato.campo_invalido', 'Falta o texto.');
    it.texto = corpo.texto;
    mundo.publicarFila(s);
    comResultado(res, { item: { ...it } });
  });
  rota('DELETE', '/api/v1/sessoes/([^/]+)/fila/([^/]+)', (req, res, eu, [id, item]) => {
    const s = sessaoDe(res, eu, id);
    if (!s || !noConectado(res, mundo.nos.get(s.no))) return;
    const i = s.fila.itens.findIndex((x) => x.item === item);
    if (i < 0) return erro(res, 404, 'fila.item_nao_encontrado', 'Item não está na fila.');
    s.fila.itens.splice(i, 1);
    mundo.publicarFila(s);
    comResultado(res, { tirado: item });
  });
  rota('POST', '/api/v1/sessoes/([^/]+)/fila/soltar', (req, res, eu, [id]) => {
    const s = sessaoDe(res, eu, id);
    if (s && noConectado(res, mundo.nos.get(s.no))) comResultado(res, mundo.soltar(s));
  });
  rota('POST', '/api/v1/sessoes/([^/]+)/fila/([^/]+)/promover', (req, res, eu, [id, item]) => {
    const s = sessaoDe(res, eu, id);
    if (!s || !noConectado(res, mundo.nos.get(s.no))) return;
    const i = s.fila.itens.findIndex((x) => x.item === item);
    if (i < 0) return erro(res, 404, 'fila.item_nao_encontrado', 'Item não está na fila.');
    const [it] = s.fila.itens.splice(i, 1);
    if (!s.turno && !s.fila.parada) {
      mundo.publicarFila(s);
      const turno = mundo.iniciarTurno(s, { texto: it.texto, anexos: it.anexos, origem: it.origem, item: it.item });
      return comResultado(res, { situacao: 'entregue_agora', item, turno, prioridade: 'entrar_ja' });
    }
    s.fila.itens.unshift({ ...it, prioridade: 'furar_fila' });
    mundo.publicarFila(s);
    comResultado(res, { situacao: 'na_fila', item, posicao: 1, prioridade: 'furar_fila', fallback_de: 'entrar_ja' });
  });
  rota('GET', '/api/v1/permissoes', (req, res, eu) => {
    // C-B4: `?area=` autoriza a área e filtra pelas sessões dela.
    const areaPedida = new URL(req.url, 'http://x').searchParams.get('area');
    if (areaPedida && !areaAutorizada(areaPedida)) return erro(res, 403, 'acesso.proibido', 'Sem permissão para esta área.');
    const lista = mundo.pendentesDe(null).filter((p) => {
      const s = mundo.sessoes.get(p.sessao);
      return s && s.dono === eu.pessoa && (!areaPedida || (s.area || 'trabalho') === areaPedida);
    }).sort((a, b) => Date.parse(a.vence_em) - Date.parse(b.vence_em));
    json(res, 200, { ok: true, permissoes: lista });
  });
  rota('POST', '/api/v1/permissoes/([^/]+)/responder', (req, res, eu, [pedido], corpo) => {
    if (eu.tipo_ator !== 'pessoa') return erro(res, 403, 'acesso.negado', 'Só pessoa responde permissão (S-8).');
    if (typeof corpo.resumo !== 'string' || !/^hmac-sha256:[A-Za-z0-9_-]{43}$/.test(corpo.resumo)) return erro(res, 400, 'contrato.campo_invalido', 'Falta o resumo do pedido.', false, { detalhes: { campo: 'resumo' } });
    const r = mundo.permissoes.get(pedido);
    if (r) {
      const s = mundo.sessoes.get(r.p.sessao);
      if (!s || s.dono !== eu.pessoa) return erro(res, 403, 'acesso.negado', 'Só quem abriu a sessão responde.');
    }
    // `quem` do corpo é ignorado: vem da autenticação (S-24)
    json(res, 200, { ok: true, ...mundo.responder(eu.pessoa, eu.nome, pedido, corpo) });
  });

  function anuncioDe(agente) {
    for (const s of mundo.sessoes.values()) if (s.agente === agente) return s.anuncio;
    return undefined;
  }

  // ---------- Rotas de controle do simulador (_sim) ----------
  async function controle(req, res, caminho) {
    const corpo = req.method === 'POST' ? JSON.parse((await lerCorpo(req, 4 * MIB)) || '{}') : {};
    const s = corpo.sessao ? mundo.sessoes.get(corpo.sessao) : null;
    const ok = (extra = {}) => json(res, 200, { ok: true, ...extra });
    switch (caminho) {
      case '/_sim/reiniciar':
        for (const c of clientesSSE) c.res.destroy();
        mundo.reiniciar(corpo.cenario || 'padrao');
        lojaIdeias.reiniciar();
        falhas.length = 0;
        atrasosArea.clear();
        registro.length = 0;
        idem.clear();
        tentativasLogin.clear();
        return ok();
      case '/_sim/atraso-area':
        if (corpo.area) {
          if (Number(corpo.ms) > 0) atrasosArea.set(String(corpo.area), Number(corpo.ms));
          else atrasosArea.delete(String(corpo.area));
        } else {
          atrasosArea.clear();
        }
        return ok();
      case '/_sim/conflito-arquivo': {
        const mapa = mundo.arquivosPorArea.get(String(corpo.area || 'trabalho'));
        const it = mapa && mapa.get(String(corpo.caminho || ''));
        if (!it) return erro(res, 404, 'sim', 'arquivo não encontrado');
        const novoTxt = String(corpo.conteudo ?? `${it.conteudo || ''}\n// alterado externamente no disco`);
        it.conteudo = novoTxt;
        it.bytes = Buffer.from(novoTxt, 'utf8');
        it.tamanho = it.bytes.length;
        it.modificado_em = new Date().toISOString();
        it.etag = `"sim-ext-${randomBytes(6).toString('hex')}"`;
        return ok({ etag: it.etag });
      }
      case '/_sim/credenciais':
        // { pessoa: "bia" | "caio" } devolve credenciais de usuária comum ou conta so_apps; padrão: ana (administrador)
        if (corpo.pessoa === 'bia') return ok({ pessoa: 'bia', senha: senhaBia, token: tokenBia });
        if (corpo.pessoa === 'caio') return ok({ pessoa: 'caio', senha: senhaCaio, token: tokenCaio });
        return ok({ pessoa: 'ana', senha: senhaAna, token: tokenAna });
      case '/_sim/ideia-propor':
        return ok(lojaIdeias.proporBrainstorming({
          pessoa: corpo.pessoa || 'ana',
          area: corpo.area || 'trabalho',
          esfera: corpo.esfera || 'empresa',
          rodadaId: corpo.rodada_id || null,
          itens: Array.isArray(corpo.itens) ? corpo.itens : [],
        }));
      case '/_sim/area-estado': {
        const reg = mundo.areas.get(String(corpo.area || 'trabalho'));
        if (!reg) return erro(res, 404, 'sim', 'área não encontrada');
        if (typeof corpo.somente_leitura === 'boolean') reg.somente_leitura = corpo.somente_leitura;
        if (typeof corpo.arquivada === 'boolean') reg.arquivada = corpo.arquivada;
        return ok({ area: resumoSessao(reg) });
      }
      case '/_sim/registro':
        return ok({ registro });
      case '/_sim/falha':
        falhas.push({ vezes: 1, ...corpo, re: new RegExp(corpo.rota || '.*') });
        return ok();
      case '/_sim/limpar-falhas':
        falhas.length = 0;
        return ok();
      case '/_sim/evento':
        if (!s && corpo.sessao) return erro(res, 404, 'sim', 'sessão');
        // global: true → evento sem sessão visível a quem está logado (ex.: agenda.evento no /api/v1/fluxo)
        return ok({ evento: mundo.publicar(s, corpo.nome, corpo.dados || {}, { turno: corpo.turno, sinais_texto: corpo.sinais_texto, mascarado: corpo.mascarado, no: corpo.no, visivelPara: !s && corpo.global === true ? () => true : undefined }) });
      case '/_sim/aviso-conta':
        // { sessao, dados: { verificacao_pendente, conta_id?, perfil?, provedor?, host_verificacao? }, calado? }: aviso
        // efêmero no fluxo global; o estado durável fica na conta (GET /api/v1/sessoes/{s}/conta), não no retrato.
        // `calado: true` muda só o estado durável (o aviso que se perdeu numa queda do fluxo)
        if (!s) return erro(res, 404, 'sim', 'sessão');
        return ok({ aviso: mundo.avisarContaEstado(s, corpo.dados || {}, { calado: corpo.calado === true }) });
      case '/_sim/cortar-sse':
        for (const c of clientesSSE) if (!corpo.sessao || c.sessao === corpo.sessao) c.res.destroy();
        return ok();
      case '/_sim/reconectar-sse':
        for (const c of clientesSSE) {
          if (corpo.sessao && c.sessao !== corpo.sessao) continue;
          c.res.write(`event: reconectar\ndata: ${JSON.stringify({ ultimo_evento_id: c.ultimo })}\n\n`);
          c.res.end();
        }
        return ok();
      case '/_sim/sem-efeito':
        mundo.forcarSemEfeito = corpo.motivo;
        return ok();
      case '/_sim/politica': {
        const n = mundo.nos.get(corpo.no || 'no-estacao');
        Object.assign(n.ultimo_estado.politica, corpo.politica || {});
        return ok();
      }
      case '/_sim/conexao':
        mundo.mudarConexao(corpo.no, corpo.estado_conexao);
        return ok();
      case '/_sim/tentativa': {
        const codigo = corpo.codigo || [...mundo.codigos.keys()].pop();
        const t = codigo && mundo.tentativa(codigo, corpo.maquina, corpo.usuario);
        if (!t) return erro(res, 409, 'sim', 'código inválido ou já com tentativa pendente');
        return ok({ id: t.id, impressao_digital: t.impressao_digital });
      }
      case '/_sim/permissao': {
        if (!s) return erro(res, 404, 'sim', 'sessão');
        if (!s.turno) {
          const turno = `t-${randomBytes(4).toString('hex')}`;
          s.turno = { turno, inicio: Date.now() };
          mundo.publicar(s, 'turno.inicio', { turno, origem: 'pessoa', pedido: { texto: 'Pedido com permissão', origem: 'pessoa' } }, { turno });
          mundo.mudarEstado(s, 'rodando');
        }
        const r = mundo.pedirPermissao(s, s.turno.turno, corpo.opcoes || {});
        return ok({ pedido: r.p.pedido, resumo: r.p.resumo, turno: r.p.turno });
      }
      case '/_sim/cenario':
        return cenario(corpo, s, ok, res);
      case '/_sim/nav-evento': {
        const ab = corpo.aba_id ? mundo.navAbas.get(corpo.aba_id) : [...mundo.navAbas.values()].at(-1);
        if (!ab) return erro(res, 404, 'sim', 'nenhuma aba de navegador ativa');
        if (corpo.evento === 'estado' && corpo.dados) Object.assign(ab, corpo.dados);
        emitirNavSse(ab, String(corpo.evento || 'estado'), corpo.dados || resumoAbaNav(ab));
        return ok({ aba_id: ab.aba_id });
      }
      case '/_sim/rascunho': {
        const id = String(corpo.id || `rasc-${randomBytes(16).toString('hex')}`);
        const reg = {
          id,
          pessoa: String(corpo.pessoa || 'ana'),
          app_slug: String(corpo.app_slug || 'achados'),
          app_nome: String(corpo.app_nome || 'Achados'),
          origem_app: String(corpo.origem_app || ''),
          texto: String(corpo.texto || ''),
          expira_em: new Date(Date.now() + Number(corpo.ttl_ms ?? 600000)).toISOString(),
          usado: corpo.usado === true,
        };
        mundo.rascunhosApp.set(id, reg);
        return ok({ id, url: `/conversas/nova#rascunho=${id}` });
      }
      case '/_sim/tela-app': {
        const pessoa = String(corpo.pessoa || 'ana');
        const app_slug = String(corpo.app_slug || 'achados');
        const reg = {
          pessoa,
          app_slug,
          app_nome: String(corpo.app_nome || 'Achados'),
          titulo: corpo.titulo !== undefined ? String(corpo.titulo) : null,
          detalhe: corpo.detalhe !== undefined ? String(corpo.detalhe) : null,
          atualizado_em: new Date(Date.now() - Number(corpo.idade_ms || 0)).toISOString(),
        };
        mundo.telasApp.set(`${pessoa}|${app_slug}`, reg);
        return ok({ tela: reg });
      }
      case '/_sim/mensagens-extras':
        return ok({ mensagens: mundo.mensagensExtras });
      default:
        return erro(res, 404, 'sim', 'rota de simulação desconhecida');
    }
  }

  function cenario(corpo, s, ok, res) {
    const precisa = () => {
      if (!s) {
        erro(res, 404, 'sim', 'sessão');
        return false;
      }
      return true;
    };
    switch (corpo.nome) {
      case 'historico2000': {
        const sl = mundo.criarSessao({ no: 'no-estacao', dono: corpo.pessoa || 'ana', agente: 'claude', perfil: 'pessoal', pasta: '/home/ana/projetos/longa', modo: { classe: 'pergunta_sempre' }, titulo: 'Sessão longa' });
        mundo.historico(sl, (corpo.total || 2000) - 3);
        return ok({ sessao: sl.sessao, eventos: mundo.eventos.filter((e) => e.sessao === sl.sessao).length });
      }
      case 'rajada': {
        if (!precisa()) return;
        const total = corpo.total || 100;
        const corte = corpo.corte_em || Math.floor(total / 2);
        const turno = `t-raj-${randomBytes(3).toString('hex')}`;
        let i = 0;
        const passo = () => {
          i++;
          mundo.publicar(s, 'mensagem.pedaco', { de: 'agente', texto: `[${String(i).padStart(3, '0')}]`, mensagem: turno }, { turno });
          if (i === corte) for (const c of clientesSSE) if (c.sessao === s.sessao) c.res.destroy();
          if (i < total) setTimeout(passo, corpo.intervalo_ms || 15);
        };
        setTimeout(passo, 10);
        return ok({ turno });
      }
      case 'excecoes': {
        if (!precisa()) return;
        const t = `t-exc-${randomBytes(3).toString('hex')}`;
        mundo.publicar(s, 'limite', { perfil: 'pessoal', tipo: 'janela_de_uso', janela: '5h', volta_em: new Date(Date.now() + 3600e3).toISOString() }, { turno: t });
        mundo.mudarEstado(s, 'parada_no_limite');
        mundo.publicar(s, 'troca', { de: { perfil: 'pessoal', modelo: 'modelo-a' }, para: { perfil: 'reserva', modelo: 'modelo-b' }, motivo: 'limite do perfil' });
        mundo.publicar(s, 'conta.estado', { perfil: 'pessoal', autenticado: false, falta_login: true });
        mundo.publicar(s, 'aviso', { tipo: 'compactacao', de: 'motor', texto: 'O contexto foi compactado.' });
        mundo.publicar(s, 'lacuna', { seq_anterior: 10, de_hora: new Date(Date.now() - 60e3).toISOString(), ate_hora: new Date().toISOString(), pedacos: 42, bytes: 5120 });
        mundo.publicar(s, 'erro', { codigo: 'sessao.interrompida_por_reinicio', mensagem: 'O motor reiniciou com um turno aberto; o turno ficou interrompido.', pode_repetir: true });
        mundo.publicar(s, 'evento.do.futuro', { qualquer: { coisa: [1, 2, 3] } });
        return ok();
      }
      case 'saida_longa': {
        if (!precisa()) return;
        const ch = `c-saida-${randomBytes(3).toString('hex')}`;
        const texto = Array.from({ length: 2000 }, (_, i) => `linha ${i + 1} da saída completa`).join('\n');
        mundo.saidas.set(ch, { texto, total_bytes: Buffer.byteLength(texto) });
        mundo.publicar(s, 'ferramenta', { chamada: ch, nome: 'Bash', tipo: 'executar', titulo: 'make tudo', estado: 'concluida', conteudo: [{ tipo: 'saida_comando', cauda: texto.split('\n').slice(-5).join('\n'), total_bytes: Buffer.byteLength(texto), completa: false }] });
        return ok({ chamada: ch });
      }
      case 'binario': {
        if (!precisa()) return;
        mundo.publicar(s, 'ferramenta', { chamada: `c-bin-${randomBytes(3).toString('hex')}`, nome: 'Edit', tipo: 'editar', titulo: 'Atualizar logo.png', estado: 'concluida', conteudo: [{ tipo: 'mudanca', mudanca: { caminho: `${s.pasta}/logo.png`, tipo: 'binario', tamanho_antigo: 20480, tamanho_novo: 24576, resumida: false } }] });
        mundo.publicar(s, 'ferramenta', { chamada: `c-res-${randomBytes(3).toString('hex')}`, nome: 'Edit', tipo: 'editar', titulo: 'Gerar dados.csv', estado: 'concluida', conteudo: [{ tipo: 'mudanca', mudanca: { caminho: `${s.pasta}/dados.csv`, tipo: 'texto', resumida: true, linhas_postas: 90000, linhas_tiradas: 12, trechos: [{ antigo_inicio: 1, antigo_linhas: 1, novo_inicio: 1, novo_linhas: 2, linhas: [{ op: 'tirada', texto: 'a,b', antiga: 1 }, { op: 'posta', texto: 'a,b,c', nova: 1 }, { op: 'posta', texto: '1,2,3', nova: 2 }] }] } }] });
        return ok();
      }
      case 'abrir-sessao-teste': {
        const nova = mundo.criarSessao({ no: 'no-estacao', dono: corpo.pessoa || 'ana', agente: 'claude', perfil: 'pessoal', pasta: '/home/ana/projetos/teste', modo: { classe: 'pergunta_sempre' }, titulo: corpo.titulo || 'Sessão de teste' });
        return ok({ sessao: nova.sessao });
      }
      case 'orq_duvida': {
        const d = orqArea(corpo.area || 'trabalho');
        d.duvidas = [
          // DuvidaDados (regras/fluxo.rs): `opcoes` em texto JSON, `area_trabalho`, horas em ms.
          { id: 'd-trab-1', pergunta: 'Aprovar novo teto de orçamento do painel?', opcoes: '["Aprovar","Ajustar"]', estado: 'aberta', area_trabalho: corpo.area || 'trabalho', criado_em: Date.now() },
        ];
        return ok({ total: d.duvidas.length });
      }
      case 'multi_agente': {
        const dono = corpo.pessoa || 'ana';
        const base = { no: 'no-estacao', dono, agente: 'claude', perfil: 'pessoal', pasta: '/home/ana/projetos/portal', modo: { classe: 'pergunta_sempre' } };
        const mae = mundo.criarSessao({ ...base, sessao: 's-eq-mae', titulo: 'Refatorar fluxo multi-agente', delegacao: { tipo: 'repasse', papel: 'principal', slug: 'coordenador', nome: 'Coordenador' } });
        mundo.mudarEstado(mae, 'rodando');
        const f1 = mundo.criarSessao({ ...base, sessao: 's-eq-front', titulo: 'Interface dos avatares', sessao_mae: mae.sessao, delegacao: { tipo: 'repasse', papel: 'delegado', slug: 'frontend', nome: 'Frontend', assunto: 'Painel e cartões' } });
        mundo.mudarEstado(f1, 'rodando');
        const f1n2 = mundo.criarSessao({ ...base, sessao: 's-eq-sub2', titulo: 'Contraste AA dos chips', sessao_mae: f1.sessao, delegacao: { tipo: 'subchat', papel: 'subchat', slug: 'curador', nome: 'Curador', assunto: 'Auditoria de contraste' } });
        mundo.mudarEstado(f1n2, 'rodando');
        const f2 = mundo.criarSessao({ ...base, sessao: 's-eq-rev', titulo: 'Revisão de segurança', sessao_mae: mae.sessao, delegacao: { tipo: 'revisao', papel: 'revisor', slug: 'revisor', nome: 'Revisor', assunto: 'Checar isolamento S-23' } });
        mundo.mudarEstado(f2, 'esperando_permissao');
        const f3 = mundo.criarSessao({ ...base, sessao: 's-eq-fila', titulo: 'Ajustar build release', sessao_mae: mae.sessao, delegacao: { tipo: 'repasse', papel: 'delegado', slug: 'infra', nome: 'Infra', assunto: 'Aguardando vaga na fila' } });
        f3.fila = { parada: false, itens: [{ id: 'it-fila-1', texto: 'Aguardando vaga na fila' }] };
        const f4 = mundo.criarSessao({ ...base, sessao: 's-eq-parou', titulo: 'Gerar capturas móveis', sessao_mae: mae.sessao, delegacao: { tipo: 'repasse', papel: 'delegado', slug: 'midia', nome: 'Mídia', assunto: 'Limite atingido' } });
        mundo.mudarEstado(f4, 'parada_no_limite');
        const f5Ant = mundo.criarSessao({ ...base, sessao: 's-eq-pesq-ant', titulo: 'Levantamento inicial', sessao_mae: mae.sessao, delegacao: { tipo: 'consulta', papel: 'delegado', slug: 'pesquisa', nome: 'Pesquisa', assunto: 'Levantamento de referências' } });
        f5Ant.criada_em = '2026-11-28T09:00:00.000Z';
        f5Ant.ultima_atividade = '2026-11-28T09:01:00.000Z';
        mundo.mudarEstado(f5Ant, 'erro');
        f5Ant.ultima_atividade = '2026-11-28T09:01:00.000Z';
        const f5Ok = mundo.criarSessao({ ...base, sessao: 's-eq-pesq-ok', titulo: 'Levantamento concluído', sessao_mae: mae.sessao, delegacao: { tipo: 'consulta', papel: 'delegado', slug: 'pesquisa', nome: 'Pesquisa', assunto: 'Levantamento de referências' } });
        mundo.mudarEstado(f5Ok, 'fechada');
        const f6 = mundo.criarSessao({ ...base, sessao: 's-eq-erro', titulo: 'Validar integração externa', sessao_mae: mae.sessao, delegacao: { tipo: 'repasse', papel: 'delegado', slug: 'operador', nome: 'Operador', assunto: 'Falha no conector' } });
        mundo.mudarEstado(f6, 'erro');
        const f7 = mundo.criarSessao({ ...base, sessao: 's-eq-ok', titulo: 'Revisão aprovada', sessao_mae: mae.sessao, delegacao: { tipo: 'revisao', papel: 'revisor', slug: 'dev', nome: 'Dev', assunto: 'Schema e testes', parecer: 'aprovado' } });
        mundo.mudarEstado(f7, 'fechada');
        const encerrada = mundo.criarSessao({ ...base, sessao: 's-eq-fechada', titulo: 'Entrega concluída multi-agente', delegacao: { tipo: 'repasse', papel: 'principal', slug: 'release', nome: 'Release' } });
        const fc1 = mundo.criarSessao({ ...base, sessao: 's-eq-fc1', titulo: 'Validação concluída', sessao_mae: encerrada.sessao, delegacao: { tipo: 'revisao', papel: 'revisor', slug: 'revisor', nome: 'Revisor', parecer: 'aprovado' } });
        mundo.mudarEstado(fc1, 'fechada');
        mundo.mudarEstado(encerrada, 'fechada');
        return ok({ mae: mae.sessao, filha: f1.sessao, fila: f3.sessao, encerrada: encerrada.sessao });
      }
      default:
        return erro(res, 404, 'sim', 'cenário desconhecido');
    }
  }

  function limiteLogin(chave, ip) {
    const janela = 15 * 60 * 1000;
    const t = Date.now();
    for (const k of [chave, `ip:${ip}`]) {
      const l = (tentativasLogin.get(k) || []).filter((x) => t - x < janela);
      tentativasLogin.set(k, l);
    }
    if (tentativasLogin.size > 10000) tentativasLogin.clear(); // cardinalidade limitada
    return (tentativasLogin.get(chave).length >= 5) || (tentativasLogin.get(`ip:${ip}`).length >= 30);
  }

  async function api(req, res, caminho) {
    const metodo = req.method;
    const mutacao = !['GET', 'HEAD', 'OPTIONS'].includes(metodo);
    const ip = req.socket.remoteAddress || '';

    if (caminho === '/api/v1/publico/aparencia' && metodo === 'GET') {
      const { paleta, matiz, versao } = aparenciaAtual();
      return json(res, 200, { ok: true, paleta, matiz, versao }, { 'Cache-Control': 'no-cache', ETag: `"ap-${versao}"` });
    }

    if (caminho === '/api/v1/sessao-web/entrar' && metodo === 'POST') {
      const o = req.headers.origin;
      if (!o || !origemPermitida(o)) return erro(res, 403, 'acesso.origem', 'Origem não permitida.');
      let corpo;
      try {
        corpo = JSON.parse((await lerCorpo(req, 16 * 1024)) || '{}');
      } catch (e) {
        return e.grande ? erro(res, 413, 'pedido.grande_demais', 'Corpo grande demais.') : erro(res, 400, 'pedido.json_invalido', 'JSON inválido.');
      }
      const pessoa = String(corpo.pessoa || '');
      const chave = `${pessoa}|${ip}`;
      if (limiteLogin(chave, ip)) return erro(res, 429, 'acesso.muitas_tentativas', 'Muitas tentativas de entrada. Aguarde.', true, {}, { 'Retry-After': '900' });
      const conta = contas.get(pessoa);
      const senha = String(corpo.senha || '');
      const esperado = Buffer.from((conta && conta.senha) || 'x'.repeat(senha.length || 1));
      const dado = Buffer.from(senha);
      const confere = esperado.length === dado.length && timingSafeEqual(esperado, dado) && !!conta;
      if (!confere) {
        tentativasLogin.get(chave).push(Date.now());
        tentativasLogin.get(`ip:${ip}`).push(Date.now());
        return erro(res, 401, 'acesso.credencial_invalida', 'Pessoa ou senha incorretas.');
      }
      const idS = randomBytes(32).toString('base64url');
      sessoesWeb.set(resumo(idS), { pessoa, revogada: false });
      const p = mundo.pessoas.get(pessoa);
      return json(res, 200, { ok: true, pessoa, nome: p.nome, papel: p.papel, versao_ativos: versao }, { 'Set-Cookie': `portal_sessao=${idS}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${14 * 86400}` });
    }

    const r = rotas.find((x) => x.metodo === metodo && x.re.test(caminho));
    if (!r) {
      if (rotas.some((x) => x.re.test(caminho))) return erro(res, 405, 'pedido.metodo', 'Método não permitido.');
      return erro(res, 404, 'rota.inexistente', 'Rota não encontrada.');
    }
    const eu = autenticar(req);
    if (!eu) return erro(res, 401, 'acesso.requerido', 'Acesso requerido.');
    const recusa = (mutacao || r.opc.sse) ? conferirOrigem(req, eu, !!r.opc.sse) : null;
    if (recusa) return erro(res, 403, 'acesso.origem', recusa);

    let corpo = {};
    if (mutacao) {
      try {
        const bruto = await lerCorpo(req, r.opc.limite || 2 * MIB);
        corpo = bruto ? JSON.parse(bruto) : {};
        if (!corpo || typeof corpo !== 'object' || Array.isArray(corpo)) throw new Error('obj');
      } catch (e) {
        if (e.grande) return erro(res, 413, 'pedido.grande_demais', 'O corpo passa do limite aceito.');
        return erro(res, 400, 'pedido.json_invalido', 'Corpo JSON inválido.');
      }
    }
    const chave = req.headers['idempotency-key'];
    registro.push({ metodo, caminho, idempotency_key: chave || null, corpo: mutacao ? corpo : null, autorizacao: req.headers.authorization ? 'bearer' : eu.modo, origem: req.headers.origin || null, last_event_id: req.headers['last-event-id'] || null, hora: Date.now() });
    if (registro.length > 5000) registro.splice(0, 1000);
    if (chave !== undefined && !RE_CHAVE.test(chave)) return erro(res, 400, 'contrato.campo_invalido', 'Idempotency-Key inválida (16 a 128 caracteres em [A-Za-z0-9._:-]).', false, { detalhes: { campo: 'Idempotency-Key' } });

    // falhas injetadas pelos testes
    const f = falhas.find((x) => (!x.metodo || x.metodo === metodo) && x.re.test(caminho) && x.vezes > 0);
    let aceitar202 = false;
    if (f) {
      f.vezes--;
      if (f.rede) {
        req.socket.destroy();
        return;
      }
      if (f.status === 202) aceitar202 = true;
      else return erro(res, f.status, f.codigo || `sim.${f.status}`, f.mensagem || 'Falha simulada.', f.pode_repetir === true, f.regra ? { regra: f.regra } : {}, f.status === 429 ? { 'Retry-After': '30' } : {});
    }

    const params = r.re.exec(caminho).slice(1).map((x) => decodeURIComponent(x));
    if (mutacao && chave) {
      const k = `${eu.pessoa}|${metodo} ${caminho}|${chave}`;
      const hash = createHash('sha256').update(JSON.stringify(corpo)).digest('hex');
      const ant = idem.get(k);
      if (ant) {
        if (ant.hash !== hash) return erro(res, 409, 'contrato.conflito_idempotencia', 'A mesma chave de idempotência já foi usada com outro conteúdo.');
        if (ant.resposta) return json(res, ant.resposta.status, { ...ant.resposta.corpo, repetida: true });
        return json(res, 202, { ok: true, em_andamento: true, chave });
      }
      const reg = { hash, resposta: null };
      idem.set(k, reg);
      const origEnd = res.end.bind(res);
      const origHead = res.writeHead.bind(res);
      let status = 200;
      res.writeHead = (st, ...resto) => {
        status = st;
        return origHead(st, ...resto);
      };
      res.end = (dados) => {
        try {
          if (status < 500 && status !== 202) reg.resposta = { status, corpo: JSON.parse(String(dados)) };
          else idem.delete(k);
        } catch {
          idem.delete(k);
        }
        return origEnd(dados);
      };
    }
    if (aceitar202) {
      // S-31: o nó aceitou e o comando segue; a resposta HTTP sai como 202
      const real = { writeHead() { return this; }, end() {}, write() {} };
      await r.fn(req, real, eu, params, corpo);
      return json(res, 202, { ok: true, em_andamento: true, chave: chave || `srv-${randomBytes(8).toString('hex')}` });
    }
    return r.fn(req, res, eu, params, corpo);
  }

  const servidor = http.createServer(async (req, res) => {
    let caminho;
    try {
      caminho = decodeURIComponent(new URL(req.url, 'http://x').pathname);
    } catch {
      res.writeHead(400);
      res.end();
      return;
    }
    try {
      if (caminho.startsWith('/_sim/')) return await controle(req, res, caminho);
      if (caminho.startsWith('/api/')) {
        if (!caminho.startsWith('/api/v1/') && !caminho.startsWith('/api/orq/')) return erro(res, 404, 'rota.inexistente', 'Rota não encontrada.');
        return await api(req, res, caminho);
      }
      if (caminho === '/saude') return json(res, 200, { ok: true });
      if (req.method !== 'GET' && req.method !== 'HEAD') {
        res.writeHead(405, CABECALHOS_PAGINA);
        res.end();
        return;
      }
      const mv = /^\/ativos\/v([0-9a-f]{12})\/(.+)$/.exec(caminho);
      if (mv) {
        // Igual a web.rs (`rota_service_worker`): só o service worker, pela rota com
        // versão e comparado já decodificado, leva `Service-Worker-Allowed: /` (registra escopo `/`
        // morando em /ativos/<versao>/js/lazy/); nenhum outro ativo amplia escopo. Vale no 200 e no 304.
        // `caminho` já chega decodificado uma vez (acima), como o `decodificar_estrito` do Rust.
        const extras = mv[2] === CAMINHO_SERVICE_WORKER ? { 'Service-Worker-Allowed': '/' } : {};
        return servirArquivo(req, res, `ativos/${mv[2]}`, mv[1] === versao ? 'public, max-age=31536000, immutable' : 'no-cache', extras);
      }
      if (caminho.startsWith('/ativos/')) return servirArquivo(req, res, caminho.slice(1), 'no-cache');
      if (caminho === '/manifest.webmanifest') return servirArquivo(req, res, 'manifest.webmanifest', 'no-cache');
      if (caminho === '/' || (/text\/html/.test(req.headers.accept || '') && !caminho.startsWith('/pareamento'))) return servirArquivo(req, res, 'index.html', 'no-cache');
      res.writeHead(404, { ...CABECALHOS_PAGINA, 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('não encontrado');
    } catch (e) {
      if (!res.headersSent) erro(res, 500, 'sim.interno', String(e && e.message));
      else res.end();
    }
  });

  return {
    servidor,
    mundo,
    versao,
    credenciais: { pessoa: 'ana', senha: senhaAna, token: tokenAna },
    credenciaisCaio: { pessoa: 'caio', senha: senhaCaio, token: tokenCaio },
    lojaIdeias,
    escutar(porta = 0, host = '127.0.0.1') {
      return new Promise((ok) => {
        servidor.listen(porta, host, () => {
          const p = servidor.address().port;
          origens = [`http://127.0.0.1:${p}`, `http://localhost:${p}`, ...(opcoes.origens || [])];
          ok(`http://${host}:${p}`);
        });
      });
    },
    fechar() {
      for (const c of clientesSSE) c.res.destroy();
      for (const s of mundo.sessoes.values()) mundo.cancelarTimers(s);
      for (const p of mundo.permissoes.values()) clearTimeout(p.timerVence);
      return new Promise((ok) => servidor.close(() => ok()));
    },
  };
}

/**
 * 2º servidor loopback simulando host cross-origin de App isolado (CM-20.5 / CM-22.1 / CM-22.4..22.6 / CTM-42 / CTM-43).
 * Implementa /_nucleo/embutir (d1-d4), /_nucleo/entrar (d5), página de erro 401 sem WWW-Authenticate (nucleo:sem_sessao),
 * /_nucleo/ponte/* e uma página interativa para provar postMessage, COOP target=_blank e revogação.
 */
export function criarServidorAppCrossOrigin(opcoes = {}) {
  let origemPortal = String(opcoes.origemPortal || '');
  let origemPropria = '';
  let modo = opcoes.modo || 'ok'; // 'ok' | 'sem_sessao' | 'timeout' | 'fora_palco'
  let publicado = opcoes.publicado === true;
  const sessoesApp = new Map(); // token -> { pessoa, embutida }
  let mundoRef = opcoes.mundo || null;
  const slug = String(opcoes.slug || 'achados');
  const nomeApp = String(opcoes.nome || 'Achados');
  const mensagensRecebidas = [];

  const lerTexto = (req) => new Promise((ok) => {
    const p = [];
    req.on('data', (c) => p.push(c));
    req.on('end', () => ok(Buffer.concat(p).toString('utf8')));
  });

  const lerCookieApp = (req) => {
    const bruto = req.headers.cookie || '';
    for (const part of bruto.split(';')) {
      const i = part.indexOf('=');
      if (i > 0 && part.slice(0, i).trim() === `app_${slug}`) return part.slice(i + 1).trim();
    }
    return null;
  };

  const srv = http.createServer(async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const p = u.pathname;
    const permitirMoldura = !publicado && modo !== 'fora_palco';
    const cabFrame = permitirMoldura && origemPortal
      ? { 'Content-Security-Policy': `frame-ancestors ${origemPortal}` }
      : { 'Content-Security-Policy': "frame-ancestors 'none'", 'X-Frame-Options': 'DENY' };
    const cabIsol = {
      'Cross-Origin-Resource-Policy': 'same-origin',
      'Cross-Origin-Opener-Policy': 'same-origin',
      'X-Content-Type-Options': 'nosniff',
      'Cache-Control': 'no-store',
    };

    // d1: página mínima /_nucleo/embutir
    if (req.method === 'GET' && p === '/_nucleo/embutir') {
      if (!permitirMoldura) {
        res.writeHead(403, { ...cabIsol, ...cabFrame, 'Content-Type': 'text/plain; charset=utf-8' });
        res.end('proibido emoldurar');
        return;
      }
      const html = `<!doctype html><meta charset="utf-8"><title>Embutir</title><body><script>
const ORIGEM_PORTAL = ${JSON.stringify(origemPortal)};
const MODO = ${JSON.stringify(modo)};
window.addEventListener('message', async (ev) => {
  if (ev.origin !== ORIGEM_PORTAL || ev.source !== window.parent) return;
  const d = ev.data;
  if (!d || d.tipo !== 'nucleo:bilhete' || !d.bilhete) return;
  if (MODO === 'timeout') return;
  const form = document.createElement('form');
  form.method = 'POST';
  form.action = '/_nucleo/entrar';
  const inp = document.createElement('input');
  inp.type = 'hidden';
  inp.name = 'bilhete';
  inp.value = d.bilhete;
  form.appendChild(inp);
  document.body.appendChild(form);
  form.submit();
});
if (MODO !== 'timeout') {
  window.parent.postMessage({ tipo: 'nucleo:pronto' }, ORIGEM_PORTAL);
}
</script></body>`;
      res.writeHead(200, {
        ...cabIsol,
        'Content-Type': 'text/html; charset=utf-8',
        'Referrer-Policy': 'same-origin',
        'Content-Security-Policy': `default-src 'none'; script-src 'unsafe-inline'; form-action 'self'; base-uri 'none'; frame-ancestors ${origemPortal}`,
      });
      res.end(html);
      return;
    }

    // d5: POST /_nucleo/entrar
    if (req.method === 'POST' && p === '/_nucleo/entrar') {
      const origin = req.headers.origin || '';
      if (origin !== origemPropria && origin !== origemPortal) {
        res.writeHead(403, { ...cabIsol, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, erro: { codigo: 'acesso.origem' } }));
        return;
      }
      const bruto = await lerTexto(req);
      let bilhete = '';
      if ((req.headers['content-type'] || '').includes('application/json')) {
        try { bilhete = JSON.parse(bruto).bilhete || ''; } catch { bilhete = ''; }
      } else {
        bilhete = new URLSearchParams(bruto).get('bilhete') || '';
      }
      const reg = mundoRef ? mundoRef.bilhetesApp.get(bilhete) : { pessoa: 'ana', modo_embutido: true, usado: false };
      if (!bilhete || !reg || reg.usado) {
        res.writeHead(401, { ...cabIsol, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, erro: { codigo: 'bilhete.invalido' } }));
        return;
      }
      reg.usado = true;
      if (modo === 'sem_sessao') {
        // Simula navegador que recusou o cookie particionado após 303
        res.writeHead(303, { ...cabIsol, Location: `/${slug}` });
        res.end();
        return;
      }
      const tok = randomBytes(24).toString('base64url');
      sessoesApp.set(tok, { pessoa: reg.pessoa || 'ana', embutida: !!reg.modo_embutido });
      res.writeHead(303, {
        ...cabIsol,
        'Set-Cookie': `app_${slug}=${tok}; HttpOnly; Path=/; SameSite=Lax`,
        Location: `/${slug}`,
      });
      res.end();
      return;
    }

    // Ponte /_nucleo/ponte/* (CM-22.4)
    if (p.startsWith('/_nucleo/ponte/')) {
      if (publicado) {
        res.writeHead(404, { ...cabIsol, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false }));
        return;
      }
      const sfs = req.headers['sec-fetch-site'] || '';
      const orig = req.headers.origin || '';
      if (sfs && sfs !== 'same-origin') {
        res.writeHead(403, { ...cabIsol, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, erro: { codigo: 'acesso.origem' } }));
        return;
      }
      if (!sfs && orig && orig !== origemPropria) {
        res.writeHead(403, { ...cabIsol, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false, erro: { codigo: 'acesso.origem' } }));
        return;
      }
      const tok = lerCookieApp(req);
      const ses = tok && sessoesApp.get(tok);
      if (!ses) {
        res.writeHead(401, { ...cabIsol, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: false }));
        return;
      }
      const corpo = JSON.parse((await lerTexto(req)) || '{}');
      if (req.method === 'POST' && p === '/_nucleo/ponte/rascunho' && mundoRef) {
        const id = `rasc-${randomBytes(16).toString('hex')}`;
        mundoRef.rascunhosApp.set(id, {
          id,
          pessoa: ses.pessoa,
          app_slug: slug,
          app_nome: nomeApp,
          origem_app: origemPropria,
          texto: String(corpo.texto || '').slice(0, 16384),
          expira_em: new Date(Date.now() + 600000).toISOString(),
          usado: false,
        });
        res.writeHead(200, { ...cabIsol, 'Content-Type': 'application/json' });
        res.end(JSON.stringify({ ok: true, id, url: `${origemPortal}/conversas/nova#rascunho=${id}` }));
        return;
      }
      if (req.method === 'POST' && p === '/_nucleo/ponte/tela' && mundoRef) {
        mundoRef.telasApp.set(`${ses.pessoa}|${slug}`, {
          pessoa: ses.pessoa,
          app_slug: slug,
          app_nome: nomeApp,
          titulo: corpo.titulo ? String(corpo.titulo).slice(0, 120) : null,
          detalhe: corpo.detalhe ? String(corpo.detalhe).slice(0, 140) : null,
          atualizado_em: new Date().toISOString(),
        });
        res.writeHead(204, cabIsol);
        res.end();
        return;
      }
      res.writeHead(404, { ...cabIsol, 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false }));
      return;
    }

    // Página destino para testar target="_blank" com COOP: same-origin (CTM-43)
    if (req.method === 'GET' && p === '/externa-coop') {
      res.writeHead(200, { ...cabIsol, 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<!doctype html><meta charset="utf-8"><title>Destino COOP</title><body><h1 id="coop-ok">Nova Aba COOP OK</h1><div id="opener-estado"></div><script>document.getElementById("opener-estado").textContent = window.opener === null ? "opener:null" : "opener:set";</script></body>');
      return;
    }

    // Rota principal do app (ex.: /achados)
    const tok = lerCookieApp(req);
    const ses = tok && sessoesApp.get(tok);
    if (!ses) {
      const ehIframeNav = (req.method === 'GET' || req.method === 'HEAD')
        && req.headers['sec-fetch-dest'] === 'iframe'
        && req.headers['sec-fetch-mode'] === 'navigate'
        && permitirMoldura;
      if (ehIframeNav) {
        // CM-20.5 / CM-21: página em modo de erro 401 sem WWW-Authenticate enviando nucleo:sem_sessao
        res.writeHead(401, {
          ...cabIsol,
          'Content-Type': 'text/html; charset=utf-8',
          'Referrer-Policy': 'no-referrer',
          'Content-Security-Policy': `default-src 'none'; script-src 'unsafe-inline'; form-action 'none'; base-uri 'none'; frame-ancestors ${origemPortal}`,
        });
        res.end(`<!doctype html><meta charset="utf-8"><script>window.parent.postMessage({ tipo: 'nucleo:sem_sessao' }, ${JSON.stringify(origemPortal)});</script>`);
        return;
      }
      res.writeHead(401, { ...cabIsol, ...cabFrame, 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ ok: false, erro: { codigo: 'app.sem_sessao' } }));
      return;
    }

    // Página autenticada do app com controles de teste para CTM-42 / CTM-43
    const htmlApp = `<!doctype html><meta charset="utf-8"><title>${nomeApp} Isolado</title><body>
<h1 id="app-titulo">${nomeApp} Isolado Ativo</h1>
<div id="tema-atual">tema:desconhecido</div>
<div id="resp-desconhecido">resp:0</div>
<button id="bt-tela" type="button">Enviar tela</button>
<button id="bt-rasc" type="button">Enviar rascunho</button>
<button id="bt-altura" type="button">Enviar altura 9999</button>
<button id="bt-desconhecido" type="button">Enviar tipo invalido</button>
<a id="link-blank" href="${origemPropria}/externa-coop" target="_blank">Abrir nova aba COOP</a>
<script>
const ORIGEM_PORTAL = ${JSON.stringify(origemPortal)};
let respostas = 0;
window.addEventListener('message', (ev) => {
  if (ev.origin !== ORIGEM_PORTAL) return;
  if (ev.data && ev.data.tipo === 'nucleo:tema') {
    document.getElementById('tema-atual').textContent = 'tema:' + ev.data.tema;
  } else {
    respostas++;
    document.getElementById('resp-desconhecido').textContent = 'resp:' + respostas;
  }
});
document.getElementById('bt-tela').onclick = () => {
  window.parent.postMessage({
    tipo: 'nucleo:tela',
    titulo: 'Oferta \\u202E' + 'X'.repeat(150),
    detalhe: 'Painel › ' + 'Y'.repeat(160),
  }, ORIGEM_PORTAL);
};
document.getElementById('bt-rasc').onclick = async () => {
  const r = await fetch('/_nucleo/ponte/rascunho', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ texto: 'Analisar oferta especial\\u202E #123' }),
  });
  const j = await r.json();
  window.parent.postMessage({ tipo: 'nucleo:rascunho', id: j.id, auto_enviar: true }, ORIGEM_PORTAL);
};
document.getElementById('bt-altura').onclick = () => {
  window.parent.postMessage({ tipo: 'nucleo:altura', px: 9999 }, ORIGEM_PORTAL);
};
document.getElementById('bt-desconhecido').onclick = () => {
  window.parent.postMessage({ tipo: 'app:executar_comando', cmd: 'rm -rf /' }, ORIGEM_PORTAL);
};
</script></body>`;
    res.writeHead(200, { ...cabIsol, ...cabFrame, 'Content-Type': 'text/html; charset=utf-8' });
    res.end(htmlApp);
  });

  return {
    servidor: srv,
    mensagensRecebidas,
    definirOrigemPortal(o) { origemPortal = String(o || ''); },
    definirMundo(m) { mundoRef = m; },
    definirModo(m) { modo = m; },
    definirPublicado(v) { publicado = !!v; },
    revogarSessoes(pessoa) {
      for (const [k, v] of sessoesApp) if (!pessoa || v.pessoa === pessoa) sessoesApp.delete(k);
    },
    sessoesAtivas() { return sessoesApp.size; },
    escutar(porta = 0, host = '127.0.0.1') {
      return new Promise((ok) => {
        srv.listen(porta, host, () => {
          origemPropria = `http://${host}:${srv.address().port}`;
          ok(origemPropria);
        });
      });
    },
    fechar() {
      return new Promise((ok) => srv.close(() => ok()));
    },
  };
}

// Execução direta pela linha de comando
if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const args = process.argv.slice(2);
  const arg = (n) => {
    const i = args.indexOf(n);
    return i >= 0 ? args[i + 1] : undefined;
  };
  const porta = Number(arg('--porta') ?? process.env.PORT ?? 0);
  const host = arg('--host') || '127.0.0.1';
  const sim = criarServidor({ pasta: arg('--pasta'), origens: arg('--origem') ? [arg('--origem')] : [] });
  sim.escutar(porta, host).then((url) => {
    process.stdout.write(JSON.stringify({ pronto: true, url, versao_ativos: sim.versao, ...sim.credenciais }) + '\n');
  });
  const sair = () => sim.fechar().then(() => process.exit(0));
  process.on('SIGTERM', sair);
  process.on('SIGINT', sair);
}
