// Auditoria automatizada de responsividade (360×800, 390×844, 768×1024, 1440×900)
// nos temas claro e escuro, percorrendo todas as áreas do CorpPane contra:
// - servidor local em cima de crates/servico/web/ (com mocks /api/v1/* e /api/orq/*)
// - ou URL real quando process.env.CORPPANE_AUDIT_URL estiver definida.
//
// Nunca quebra a carga do módulo se `playwright` não existir em node_modules:
// marca os testes com t.skip('Playwright indisponível neste ambiente').

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync, statSync, realpathSync } from 'node:fs';
import { join, resolve, sep, extname, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

import { criarServidorN3a } from './n3a-servidor.mjs';
import { MundoN4, ehRotaN4 } from './n4t-mundo.mjs';

const AQUI = dirname(fileURLToPath(import.meta.url));
const RAIZ_WEB = realpathSync(resolve(AQUI, '..', 'crates', 'servico', 'web'));
const RAIZ_ATIVOS = join(RAIZ_WEB, 'ativos');

const MIMES_ESTATICOS = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
  '.png': 'image/png',
  '.json': 'application/json; charset=utf-8',
  '.webmanifest': 'application/manifest+json',
};

const TELAS = [
  { nome: 'celular-compacto', width: 360, height: 800, isMobile: true, hasTouch: true },
  { nome: 'celular-padrao', width: 390, height: 844, isMobile: true, hasTouch: true },
  { nome: 'tablet', width: 768, height: 1024, isMobile: false, hasTouch: true },
  { nome: 'desktop', width: 1440, height: 900, isMobile: false, hasTouch: false },
];

const TEMAS = ['claro', 'escuro'];

// Rotas SPA exatas suportadas por rotaAtual() em crates/servico/web/ativos/js/main.js
// cobrindo todas as áreas do portal.
const ROTAS_AUDITORIA = [
  { path: '/caixa', vistaEsperada: 'caixa' },
  { path: '/ideias', vistaEsperada: 'ideias' },
  { path: '/por-ti', vistaEsperada: 'porti' },
  { path: '/subir', vistaEsperada: 'subir', checarSubir: true },
  { path: '/subir/no-ar', vistaEsperada: 'subir' },
  { path: '/subir/como-sobe', vistaEsperada: 'subir' },
  { path: '/equipe', vistaEsperada: 'equipe' },
  { path: '/equipe/modelos', vistaEsperada: 'equipe' },
  { path: '/agenda', vistaEsperada: 'agenda' },
  { path: '/conversas', vistaEsperada: 'conversas' },
  { path: '/conhecimento', vistaEsperada: 'conhecimento' },
  { path: '/arquivos', vistaEsperada: 'arquivos' },
  { path: '/apps', vistaEsperada: 'apps', checarApps: true },
  { path: '/conexoes/servidores', vistaEsperada: 'conexoes' },
  { path: '/conexoes/computadores', vistaEsperada: 'conexoes' },
  { path: '/conexoes/proxies', vistaEsperada: 'conexoes' },
  { path: '/config/trabalho', vistaEsperada: 'config' },
  { path: '/config/agentes', vistaEsperada: 'config' },
  { path: '/config/voz', vistaEsperada: 'config' },
  { path: '/config/empresa', vistaEsperada: 'config' },
  { path: '/config/rede', vistaEsperada: 'config' },
  { path: '/config/instalacao', vistaEsperada: 'config' },
  { path: '/config/atualizacoes', vistaEsperada: 'config' },
  { path: '/config/avisos', vistaEsperada: 'config' },
  { path: '/config/aparencia', vistaEsperada: 'config' },
];

const APPS_AUDIT = [
  { slug: 'achados', nome: 'Achados', descricao: 'Curadoria de achados e cupons.', origem: 'local', modo_abertura: 'aba_isolada', url_isolada: 'https://apps.nucleo.teste/achados', estado: 'no_ar', autor: 'ana', papeis: ['admin', 'operador'] },
  { slug: 'bot', nome: 'Bot do Afiliado', descricao: 'Automação de links e grupos.', origem: 'local', modo_abertura: 'janela_externa', url: 'https://apps.nucleo.teste/bot', estado: 'no_ar', autor: 'ana', papeis: ['admin'] },
  { slug: 'painel', nome: 'Painel Operacional', descricao: 'Indicadores e rotinas operacionais.', origem: 'local', modo_abertura: 'janela_externa', url: 'https://apps.nucleo.teste/painel', estado: 'no_ar', autor: 'ana', papeis: ['admin'] },
  { slug: 'nota', nome: 'Nota Fiscal', descricao: 'Emissão e fila de notas fiscais.', origem: 'local', modo_abertura: 'janela_externa', url: 'https://apps.nucleo.teste/nota', estado: 'no_ar', autor: 'ana', papeis: ['admin'] },
  { slug: 'piloto', nome: 'Piloto Social', descricao: 'Agendamento e métricas sociais.', origem: 'local', modo_abertura: 'janela_externa', url: 'https://apps.nucleo.teste/piloto', estado: 'no_ar', autor: 'ana', papeis: ['admin'] },
  { slug: 'rastreio', nome: 'Rastreio Express', descricao: 'Acompanhamento de entregas.', origem: 'local', modo_abertura: 'janela_externa', url: 'https://apps.nucleo.teste/rastreio', estado: 'no_ar', autor: 'ana', papeis: ['admin'] },
  // Apps propositalmente sem ícone em disco para validar fallback de atalho e 0 <img> quebrada
  { slug: 'caixa', nome: 'Caixa Rápido', descricao: 'Conciliação e lançamentos.', origem: 'local', modo_abertura: 'janela_externa', url: 'https://apps.nucleo.teste/caixa', estado: 'no_ar', autor: 'ana', papeis: ['admin'] },
  { slug: 'email', nome: 'Correio Interno', descricao: 'Caixa de mensagens da equipe.', origem: 'local', modo_abertura: 'janela_externa', url: 'https://apps.nucleo.teste/email', estado: 'no_ar', autor: 'ana', papeis: ['admin'] },
  { slug: 'central', nome: 'Central de Rotinas', descricao: 'Visão consolidada de agendamentos.', origem: 'local', modo_abertura: 'janela_externa', url: 'https://apps.nucleo.teste/central', estado: 'no_ar', autor: 'ana', papeis: ['admin'] },
  { slug: 'securo', nome: 'Cofre Securo', descricao: 'Gestão de acessos internos.', origem: 'local', modo_abertura: 'janela_externa', url: 'https://apps.nucleo.teste/securo', estado: 'no_ar', autor: 'ana', papeis: ['admin'] },
  { slug: 'wiki-pub', nome: 'Base Pública', descricao: 'Documentação de referência.', origem: 'local', modo_abertura: 'janela_externa', url: 'https://apps.nucleo.teste/wiki', estado: 'publicando', autor: 'ana', papeis: ['admin'] },
  { slug: 'agenda-pub', nome: 'Calendário Time', descricao: 'Marcos e entregas do time.', origem: 'local', modo_abertura: 'janela_externa', url: 'https://apps.nucleo.teste/calendario', estado: 'parado', motivo: 'Manutenção programada', autor: 'ana', papeis: ['admin'] },
];

const APPS_COM_ICONE = new Set(['achados', 'bot', 'painel', 'nota', 'piloto', 'rastreio']);
const SVG_ICONE_APP = '<svg xmlns="http://www.w3.org/2000/svg" width="28" height="28" viewBox="0 0 24 24" fill="none" stroke="#2563eb" stroke-width="2"><rect x="3" y="3" width="18" height="18" rx="4"/><path d="M8 12h8M12 8v8"/></svg>';

async function carregarChromium() {
  const mod = await import('playwright').catch(() => null);
  if (mod?.chromium) return mod.chromium;
  if (mod?.default?.chromium) return mod.default.chromium;
  try {
    const req = createRequire(import.meta.url);
    const m = req('playwright');
    if (m?.chromium) return m.chromium;
  } catch { /* sem playwright no ambiente */ }
  return null;
}

const esperar = (ms) => new Promise((r) => setTimeout(r, ms));

function lerCorpoJson(req) {
  return new Promise((ok) => {
    const chunks = [];
    req.on('data', (c) => chunks.push(c));
    req.on('end', () => {
      const txt = Buffer.concat(chunks).toString('utf8');
      if (!txt) return ok({});
      try { ok(JSON.parse(txt)); } catch { ok({}); }
    });
    req.on('error', () => ok({}));
  });
}

function responderJson(res, status, obj, extraHeaders = {}) {
  const body = Buffer.from(JSON.stringify(obj));
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
    ...extraHeaders,
  });
  res.end(body);
}

function criarServidorAuditoria() {
  const sim = criarServidorN3a();
  const baseReq = sim.servidor.listeners('request')[0];
  sim.servidor.removeAllListeners('request');

  const mundoN4 = new MundoN4({ credencialId: 'cred-audit-resp', rpId: 'localhost' });
  sim.mundo.apps = APPS_AUDIT.map((a) => ({ ...a }));
  sim.mundo.appsFixados = ['achados', 'bot', 'painel', 'nota', 'piloto', 'caixa'];

  const orqTrabalho = sim.mundo.orqPorArea.get('trabalho');
  if (orqTrabalho) {
    orqTrabalho.funcionarios = [
      { id: 1, slug: 'chefe', nome: 'Chefe', cargo: 'Coordenação geral', setor_id: 'front', startup_id: 'nerd', harness: 'claude', modelo: 'opus-4', esforco: 'high', ativo: true, estado_ao_vivo: 'rodando', conversa_atual: 's-eq-mae', etag: 'f1' },
      { id: 2, slug: 'front-ui', nome: 'Frontend & UI', cargo: 'Interfaces e responsividade', setor_id: 'front', startup_id: 'nerd', harness: 'antigravity', modelo: 'gemini-3-pro', esforco: 'medium', ativo: true, estado_ao_vivo: 'rodando', conversa_atual: 's-eq-front', etag: 'f2' },
      { id: 3, slug: 'dev-infra', nome: 'Dev Infra', cargo: 'Backend Rust e segurança', setor_id: 'infra', startup_id: 'nerd', harness: 'codex', modelo: 'gpt-5.4', esforco: 'high', ativo: true, estado_ao_vivo: 'livre', etag: 'f3' },
    ];
    orqTrabalho.benchmarks = [
      { modelo: 'claude-opus-4', nome: 'Claude Opus 4', provedor: 'claude', score: 94.2, eficiencia: 81.5, preco_in: 15, preco_out: 75, fonte: 'kaggle+artificial_analysis' },
      { modelo: 'gpt-5.4', nome: 'GPT-5.4', provedor: 'codex', score: 93.8, eficiencia: 85.0, preco_in: 10, preco_out: 30, fonte: 'artificial_analysis_v2' },
      { modelo: 'gemini-3-pro', nome: 'Gemini 3 Pro', provedor: 'antigravity', score: 91.4, eficiencia: 89.2, preco_in: 3.5, preco_out: 10.5, fonte: 'kaggle_benchmarks' },
    ];
    orqTrabalho.config = { perfil_benchmark: 'desempenho', troca_no_limite: true };
  }

  sim.servidor.on('request', async (req, res) => {
    const u = new URL(req.url, 'http://127.0.0.1');
    const c = u.pathname;
    const m = (req.method || 'GET').toUpperCase();

    // Estáticos locais com MIME garantido (incluindo .png e .woff2) de crates/servico/web/ativos/
    if ((m === 'GET' || m === 'HEAD') && c.startsWith('/ativos/')) {
      const rel = c.replace(/^\/ativos\/(?:v[0-9a-f]{12}\/)?/, '');
      const alvo = resolve(RAIZ_ATIVOS, '.' + sep + decodeURIComponent(rel));
      if (alvo.startsWith(RAIZ_ATIVOS + sep)) {
        try {
          if (statSync(alvo).isFile()) {
            const ext = extname(alvo).toLowerCase();
            if (ext === '.png') {
              const buf = readFileSync(alvo);
              res.writeHead(200, {
                'Content-Type': MIMES_ESTATICOS['.png'],
                'Content-Length': buf.length,
                'Cache-Control': 'no-cache',
                'X-Content-Type-Options': 'nosniff',
              });
              res.end(m === 'HEAD' ? undefined : buf);
              return;
            }
          }
        } catch { /* deixa seguir para baseReq (404 ou versionado) */ }
      }
    }

    // Apps + ícones SVG com fallback 404 para apps sem ícone
    if (m === 'GET' && c === '/api/v1/apps') {
      return responderJson(res, 200, {
        ok: true,
        apps: sim.mundo.apps,
        fixados: sim.mundo.appsFixados,
        origens_permitidas: ['https://apps.nucleo.teste'],
      });
    }
    const mIcone = /^\/api\/v1\/apps\/([^/]+)\/icone$/.exec(c);
    if (m === 'GET' && mIcone) {
      const slug = decodeURIComponent(mIcone[1]);
      if (APPS_COM_ICONE.has(slug)) {
        const buf = Buffer.from(SVG_ICONE_APP, 'utf8');
        res.writeHead(200, {
          'Content-Type': 'image/svg+xml; charset=utf-8',
          'Content-Length': buf.length,
          'Cache-Control': 'no-store',
          'X-Content-Type-Options': 'nosniff',
        });
        res.end(buf);
        return;
      }
      return responderJson(res, 404, { ok: false, erro: { codigo: 'recurso.nao_encontrado', mensagem: 'Ícone não encontrado.' } });
    }

    // Subir: sem declaração + política + entregas
    if (m === 'GET' && c === '/api/v1/subir/sem-declaracao') {
      return responderJson(res, 200, {
        ok: true,
        itens: [
          {
            conversa_id: 's-sem-decl-1',
            titulo: 'Ajuste responsivo na faixa de entrega sem ramo declarado para testar cabeçalho sem sobreposição',
            pedido: 'Revisar alinhamento dos botões e confirmar branch antes da promoção.',
          },
        ],
      });
    }
    if (m === 'GET' && c === '/api/v1/subir/politica') {
      return responderJson(res, 200, {
        ok: true,
        modo_automatico: 'desligada',
        revisao_cruzada: 'sempre',
        agente_release: true,
        fiscal: true,
        sem_janela: false,
        etag: 'pol-1',
      });
    }
    if (m === 'PUT' && c === '/api/v1/subir/politica') {
      const corpo = await lerCorpoJson(req);
      return responderJson(res, 200, { ok: true, ...corpo, etag: 'pol-2' });
    }

    // Proxies, Computadores, Servidores e Métricas 7d
    if (m === 'GET' && c === '/api/v1/conexoes/proxies') {
      return responderJson(res, 200, {
        ok: true,
        proxies: [
          {
            id: 'px_1', slug: 'saida-br', nome: 'Saída SP', protocolo: 'socks5h',
            host: '198.51.100.10', porta: 1080, usuario: 'ops', tem_auth: true, tem_senha: true,
            origem: 'vps', regiao: 'São Paulo', pais: 'BR', habilitado: true, permitir_agentes: true,
            padrao: true, estado: 'conectado', ultimo_ip_saida: '198.51.100.10', ultima_latencia_ms: 24,
            ultimo_erro: null, total_usos: 18, ultima_sonda_em: Math.floor(Date.now() / 1000) - 30,
          },
          {
            id: 'px_2', slug: 'saida-us', nome: 'Saída Virgínia', protocolo: 'http',
            host: '203.0.113.20', porta: 3128, tem_auth: false, tem_senha: false,
            origem: 'vps', regiao: 'Ashburn', pais: 'US', habilitado: true, permitir_agentes: true,
            padrao: false, estado: 'degradado', ultimo_ip_saida: '203.0.113.20', ultima_latencia_ms: 145,
            ultimo_erro: 'Timeout intermitente no upstream', total_usos: 4, ultima_sonda_em: Math.floor(Date.now() / 1000) - 90,
          },
        ],
        resumo: { total: 2, conectados: 1, degradados: 1, indisponiveis: 0, desligados: 0, liberados_agentes: 2, tuneis_ativos: 1, total_usos: 22 },
        provedores: [
          {
            id: 'pxp_1', provedor: 'proxy_seller', provedor_rotulo: 'Proxy-Seller',
            nome: 'Proxy-Seller Brasil', chave_cofre_id: 'chv_ps1', chave_cofre_nome: 'PROXY_SELLER_BR',
            chave_cofre_sufixo: '…5xHJ', protocolo_padrao: 'socks5h', tipos: ['isp', 'ipv4'],
            permitir_agentes_padrao: true, desligar_ausentes: true, habilitado: true,
            ultima_sync_em: Math.floor(Date.now() / 1000) - 60, ultima_sync_ok: true, ultima_sync_total: 20, ultimo_erro: null,
          },
        ],
        warp: { habilitado: true, estado: 'conectado', bind: 'socks5h://127.0.0.1:40100', ip_saida: '198.51.100.99' },
        nos_proxy: [{ no_id: 'no-pc', nome: 'PC Trabalho', online: true }],
        tuneis_ativos: [{ tunel_id: 'pxt_01', proxy_slug: 'saida-br', proxy_url: 'http://127.0.0.1:41234', conversa_id: 12, expira_em: Math.floor(Date.now() / 1000) + 1800 }],
        usos_recentes: [{ id: 1, proxy_slug: 'saida-br', acao: 'sonda', destino_host: 'api.exemplo.invalid', latencia_ms: 24, ok: true, em: Math.floor(Date.now() / 1000) - 30 }],
      });
    }
    if (m === 'GET' && (c === '/api/orq/desktop/aba' || c === '/api/v1/computadores')) {
      const agoraMs = Date.now();
      return responderJson(res, 200, {
        ok: true,
        nos: [
          {
            no_id: 'pc-estacao-1', nome: 'Estação Principal', so: 'Windows 11', arquitetura: 'x86_64',
            estado: 'ativo', ultimo_visto_em: agoraMs - 4000, versao: '0.18.0',
            capacidades: { cpusLogicos: 16, cpuUsoPct: 22, ramTotalMb: 32768, ramLivreMb: 18432, discoLivreGb: 420.5, docker: true, dockerContainers: 3, chrome: true, chromeAbas: 5, ponte: { ativa: true, rodandoPesadas: 0, maxPesadas: 1, rodandoLeves: 1, maxLeves: 4 } },
          },
        ],
        tarefas: [
          { id: 'dt-1', no_id: 'pc-estacao-1', titulo: 'Sincronizar repositório local', tipo: 'git_sync', estado: 'concluida', criado_em: agoraMs - 120000, concluido_em: agoraMs - 90000 },
        ],
        resumo: { total: 1, online: 1, tarefas_ativas: 0 },
      });
    }
    if (m === 'GET' && c === '/api/v1/servidores/painel') {
      return responderJson(res, 200, {
        ok: true,
        servidores: [
          {
            id: 'srv-1', nome: 'Base Produção', apelido: 'prod-01', host: '198.51.100.50', porta: 22,
            usuario_remoto: 'deploy', ambiente: 'producao', transporte: 'direto', estado_conexao: 'online',
            nivel_permissao: 'operar_com_aprovacao', ultima_latencia_ms: 19, etag: 'srv-e1',
          },
        ],
        totais: { total: 1, online: 1, degradados: 0, offline: 0, chave_alterada: 0 },
        cofres: [{ id: 'cf-time', nome: 'Cofre Time', escopo: 'time' }],
        chaves: [{ id: 'ch-1', nome: 'chave-deploy', cofre_id: 'cf-time', escopo: 'time', sufixo_mascarado: '••••9f2a' }],
      });
    }
    if (m === 'GET' && /^\/api\/v1\/nos\/[^/]+\/metricas$/.test(c)) {
      const agoraMs = Date.now();
      const pontos = Array.from({ length: 14 }, (_, i) => ({
        em: agoraMs - (13 - i) * 12 * 3600 * 1000,
        cpu_pct: 18 + (i % 5) * 6,
        ram_pct: 48 + (i % 4) * 3,
        disco_pct: 41,
        rede_bps: 12000 + i * 1500,
      }));
      return responderJson(res, 200, { ok: true, pontos });
    }

    // Rotas adicionais solicitadas para cobertura integral /api/v1/*
    if (m === 'GET' && c === '/api/v1/equipe/agentes') {
      return responderJson(res, 200, { ok: true, agentes: [{ slug: 'claude', nome: 'Claude', ativo: true }, { slug: 'codex', nome: 'Codex', ativo: true }] });
    }
    if (m === 'GET' && c === '/api/v1/equipe/modelos') {
      return responderJson(res, 200, { ok: true, benchmarks: orqTrabalho?.benchmarks || [], config: orqTrabalho?.config || {} });
    }
    if (m === 'GET' && c === '/api/v1/equipe/escritorio') {
      return responderJson(res, 200, { ok: true, ativos: orqTrabalho?.funcionarios || [] });
    }
    if (m === 'GET' && c === '/api/v1/auth/nivel3/estado') {
      return responderJson(res, 200, { ok: true, ativo: true, metodo: 'passkey', passkeys: 1 });
    }
    if (m === 'GET' && c === '/api/v1/auth/preferencias') {
      return responderJson(res, 200, { ok: true, ocultar_emails: false, texto_chat: 'm' });
    }
    if (m === 'GET' && c === '/api/v1/eu') {
      return responderJson(res, 200, { ok: true, autenticado: true, pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo', area_ativa: 'trabalho' });
    }
    if (m === 'GET' && c === '/api/v1/estado') {
      return responderJson(res, 200, { ok: true, entregas: orqTrabalho?.entregas || [], funcionarios: orqTrabalho?.funcionarios || [] });
    }
    if (m === 'GET' && c === '/api/v1/caixa') {
      return responderJson(res, 200, { ok: true, sessoes: [...sim.mundo.sessoes.values()] });
    }
    if (m === 'GET' && c === '/api/v1/duvidas') {
      return responderJson(res, 200, { ok: true, duvidas: [] });
    }
    if (m === 'GET' && c === '/api/v1/subir') {
      return responderJson(res, 200, { ok: true, entregas: orqTrabalho?.entregas || [] });
    }
    if (m === 'GET' && c === '/api/v1/subir/no-ar') {
      return responderJson(res, 200, { ok: true, entregas: (orqTrabalho?.entregas || []).filter((e) => e.estado === 'no_ar') });
    }
    if (m === 'GET' && c === '/api/v1/equipe') {
      return responderJson(res, 200, { ok: true, funcionarios: orqTrabalho?.funcionarios || [], setores: orqTrabalho?.setores || [], projetos: orqTrabalho?.startups || [] });
    }
    if (m === 'GET' && c === '/api/v1/agenda') {
      return responderJson(res, 200, { ok: true, tarefas: orqTrabalho?.tarefas || [], agendados: orqTrabalho?.agendados || [], rotinas: orqTrabalho?.rotinas || [] });
    }
    if (m === 'GET' && c === '/api/v1/conversas') {
      return responderJson(res, 200, { ok: true, sessoes: [...sim.mundo.sessoes.values()] });
    }
    if (m === 'GET' && c === '/api/v1/drive') {
      return responderJson(res, 200, { ok: true, pastas: orqTrabalho?.drive_pastas || [], arquivos: orqTrabalho?.drive || [] });
    }
    if (m === 'GET' && c === '/api/v1/arquivos') {
      return responderJson(res, 200, { ok: true, itens: [{ nome: 'README.md', tipo: 'arquivo', tamanho: 1024 }] });
    }
    if (m === 'GET' && c === '/api/v1/navegador/estado') {
      return responderJson(res, 200, { ok: true, disponivel: true, abas: [] });
    }
    if (m === 'GET' && c === '/api/v1/config/maquinas') {
      return responderJson(res, 200, { ok: true, maquinas: [{ id: 'no-estacao', nome: 'VPS', online: true }] });
    }
    if (m === 'GET' && c === '/api/v1/config/backup') {
      return responderJson(res, 200, { ok: true, configurado: false, endpoint_url: '', bucket: '', horario_cron: '0 4 * * *' });
    }
    if (m === 'GET' && c === '/api/v1/avisos') {
      return responderJson(res, 200, { ok: true, itens: [] });
    }

    // Encaminha rotas N4 (/api/v1/config/*, /api/v1/rede/*, /api/v1/agentes/limites, /api/v1/conexoes/*, etc.)
    const ehAparenciaOuVoz = c === '/api/v1/config/voz' || c === '/api/v1/config/aparencia' || c === '/api/v1/publico/aparencia';
    if (ehAparenciaOuVoz || ehRotaN4(c, m)) {
      const corpo = m === 'GET' || m === 'HEAD' ? {} : await lerCorpoJson(req);
      const r = mundoN4.responderN4({ metodo: m, caminho: c, busca: u.search || '', corpo });
      if (r && r.status !== undefined) {
        return responderJson(res, r.status, r.json ?? {}, r.headers || {});
      }
    }

    return baseReq(req, res);
  });

  return sim;
}

let chromium = null;
let browser = null;
let sim = null;
let baseUrl = '';
let usarUrlExterna = false;

before(async () => {
  chromium = await carregarChromium();
  if (!chromium) return;

  if (process.env.CORPPANE_AUDIT_URL) {
    usarUrlExterna = true;
    baseUrl = String(process.env.CORPPANE_AUDIT_URL).replace(/\/+$/, '');
  } else {
    sim = criarServidorAuditoria();
    baseUrl = await sim.escutar(0, '127.0.0.1');
    await fetch(`${baseUrl}/_sim/cenario`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ nome: 'multi_agente' }),
    });
  }

  const launchOpts = { headless: true };
  if (process.env.PLAYWRIGHT_CHROME_PATH) launchOpts.executablePath = process.env.PLAYWRIGHT_CHROME_PATH;
  browser = await chromium.launch(launchOpts);
});

after(async () => {
  if (browser) await browser.close().catch(() => {});
  if (sim) await sim.fechar().catch(() => {});
});

async function autenticar(page, urlInicial) {
  await page.goto(urlInicial, { waitUntil: 'domcontentloaded' });
  await page.waitForFunction(
    () => {
      const casca = document.getElementById('casca');
      const acesso = document.getElementById('acesso');
      return (casca && !casca.hidden) || (acesso && !acesso.hidden);
    },
    null,
    { timeout: 15000 },
  );

  const precisaLogin = await page.evaluate(() => {
    const acesso = document.getElementById('acesso');
    return Boolean(acesso && !acesso.hidden);
  });
  if (!precisaLogin) return;

  if (!usarUrlExterna && sim) {
    await page.locator('#acesso input[name="pessoa"]').fill(sim.credenciais.pessoa);
    await page.locator('#acesso input[name="senha"]').fill(sim.credenciais.senha);
    await page.locator('#acesso button[type="submit"]').first().click();
  } else if (process.env.CORPPANE_AUDIT_USER && process.env.CORPPANE_AUDIT_PASS) {
    await page.locator('#acesso input[name="pessoa"]').fill(process.env.CORPPANE_AUDIT_USER);
    await page.locator('#acesso input[name="senha"]').fill(process.env.CORPPANE_AUDIT_PASS);
    await page.locator('#acesso button[type="submit"]').first().click();
  } else if (process.env.CORPPANE_AUDIT_TOKEN) {
    const details = page.locator('#acesso details');
    if (await details.count()) await details.locator('summary').click();
    await page.locator('#acesso input[name="token"]').fill(process.env.CORPPANE_AUDIT_TOKEN);
    await page.locator('#acesso form[aria-label="Entrar com token"] button[type="submit"]').click();
  } else {
    throw new Error('CORPPANE_AUDIT_URL exigiu login, mas CORPPANE_AUDIT_USER/PASS ou CORPPANE_AUDIT_TOKEN não foram informados.');
  }

  await page.locator('#casca:not([hidden])').waitFor({ state: 'visible', timeout: 15000 });
}

async function auditarTela(page, rota, tela, tema) {
  await page.evaluate((caminho) => {
    if (location.pathname !== caminho) {
      history.pushState(null, '', caminho);
      window.dispatchEvent(new PopStateEvent('popstate'));
    }
  }, rota.path);

  await esperar(280);
  await page.waitForFunction(
    ({ esperada, checarSubir, checarApps }) => {
      const raiz = document.querySelector(`#vista-${esperada}`);
      if (!raiz || raiz.hidden) return false;
      if (raiz.querySelector('.esqueleto[aria-busy="true"]')) return false;
      if (checarSubir && !raiz.querySelector('.n3b-sem-decl .n3b-link-conv')) return false;
      if (checarApps && raiz.querySelectorAll('img.n4t-app-ic[hidden]').length > 0) return false;
      return true;
    },
    { esperada: rota.vistaEsperada, checarSubir: !!rota.checarSubir, checarApps: !!rota.checarApps },
    { timeout: 8000 },
  ).catch(() => {});
  await page.evaluate(() => document.fonts?.ready?.catch(() => {}));
  await esperar(120);

  return page.evaluate(({ rotaCfg, telaCfg, temaAtual }) => {
    const doc = document.documentElement;
    const sw = doc.scrollWidth;
    const iw = window.innerWidth;
    const temaDom = doc.getAttribute('data-tema');

    // Elemento culpado por eventual overflow horizontal
    let culpadoOverflow = null;
    if (sw > iw + 2) {
      const fora = [...document.querySelectorAll('body *')].filter((el) => {
        if (!el.checkVisibility || !el.checkVisibility({ checkOpacity: true, checkVisibilityCSS: true })) return false;
        return el.getBoundingClientRect().right > iw + 2;
      });
      const maisFundo = fora.filter((el) => !fora.some((x) => x !== el && el.contains(x)));
      culpadoOverflow = maisFundo.slice(0, 3).map((el) => `${el.tagName.toLowerCase()}#${el.id}.${String(el.className || '').trim().split(/\s+/).join('.')}→${Math.round(el.getBoundingClientRect().right)}`).join('; ');
    }

    // SVGs de UI estourados (> 120×120 fora de gráficos/ilustrações legítimas)
    const svgsEstourados = [];
    for (const svg of document.querySelectorAll('svg')) {
      if (svg.closest('[hidden]')) continue;
      if (svg.classList.contains('n3b-grafo') || svg.hasAttribute('data-grafico')) continue;
      const r = svg.getBoundingClientRect();
      if (r.width > 120 && r.height > 120) {
        svgsEstourados.push(`${svg.getAttribute('class') || svg.tagName}(${Math.round(r.width)}x${Math.round(r.height)})`);
      }
    }

    // Imagens visíveis quebradas
    const imgsQuebradas = [];
    for (const img of document.querySelectorAll('img')) {
      if (img.offsetParent !== null && !img.hidden && img.complete && img.naturalWidth === 0) {
        imgsQuebradas.push(img.getAttribute('src') || img.className || 'img');
      }
    }

    // Rail desktop: atalhos .rail-app-item visíveis e estilizados
    let railApps = null;
    if (telaCfg.width >= 1024) {
      const itens = [...document.querySelectorAll('#rail-apps-lista .rail-app-item')];
      railApps = itens.map((el) => {
        const r = el.getBoundingClientRect();
        const cs = getComputedStyle(el);
        const ic = el.querySelector('.appic');
        const icBg = ic ? getComputedStyle(ic).backgroundColor : '';
        return {
          slug: el.getAttribute('data-app-slug'),
          visivel: el.offsetParent !== null && cs.display !== 'none' && cs.visibility !== 'hidden' && r.width > 0 && r.height > 0,
          icBg,
        };
      });
    }

    // Tela /subir (Sem entrega declarada): .n3b-link-conv sem fundo cinza nativo e sem colisão com título
    let subirLinks = null;
    if (rotaCfg.checarSubir) {
      const sec = document.querySelector('#vista-subir .n3b-sem-decl');
      const cards = sec ? [...sec.querySelectorAll('.n3b-cartao-cab')] : [];
      subirLinks = cards.map((cab) => {
        const tit = cab.querySelector('strong, h3, .n3b-tit');
        const bt = cab.querySelector('.n3b-link-conv');
        if (!tit || !bt) return { ok: false, motivo: 'cabecalho incompleto' };
        const rt = tit.getBoundingClientRect();
        const rb = bt.getBoundingClientRect();
        const bg = getComputedStyle(bt).backgroundColor;
        const colide = !(rb.right <= rt.left + 1 || rt.right <= rb.left + 1 || rb.bottom <= rt.top + 1 || rt.bottom <= rb.top + 1);
        return { ok: true, bg, colide, rt: { l: rt.left, r: rt.right, t: rt.top, b: rt.bottom }, rb: { l: rb.left, r: rb.right, t: rb.top, b: rb.bottom } };
      });
    }

    // Tela /apps: validar cartões e fallback sem <img> quebrada
    let appsInfo = null;
    if (rotaCfg.checarApps) {
      appsInfo = {
        cards: document.querySelectorAll('#vista-apps .n4t-app').length,
        fallbacks: document.querySelectorAll('#vista-apps span.n4t-app-ic:not([hidden])').length,
        iconesImg: document.querySelectorAll('#vista-apps img.n4t-app-ic:not([hidden])').length,
      };
    }

    return {
      rota: rotaCfg.path,
      tela: telaCfg.nome,
      temaEsperado: temaAtual,
      temaDom,
      sw,
      iw,
      culpadoOverflow,
      svgsEstourados,
      imgsQuebradas,
      railApps,
      subirLinks,
      appsInfo,
    };
  }, { rotaCfg: rota, telaCfg: tela, temaAtual: tema });
}

describe('Responsividade e varredura de todas as áreas do CorpPane', () => {
  for (const tema of TEMAS) {
    for (const tela of TELAS) {
      test(`${tela.nome} (${tela.width}×${tela.height}) · tema ${tema}: todas as rotas sem overflow, erros ou ícones quebrados`, async (t) => {
        if (!chromium) {
          t.skip('Playwright indisponível neste ambiente');
          return;
        }
        assert.ok(browser, 'Chromium deve estar iniciado');

        const ctx = await browser.newContext({
          viewport: { width: tela.width, height: tela.height },
          colorScheme: tema === 'escuro' ? 'dark' : 'light',
          isMobile: tela.isMobile,
          hasTouch: tela.hasTouch,
        });

        const page = await ctx.newPage();
        const pageErrors = [];
        const consoleErrors = [];
        const cspViolations = [];
        const httpInesperados = [];
        let icones404Vistos = 0;

        await ctx.addInitScript((tm) => {
          try {
            localStorage.setItem('portal.tema', tm);
            localStorage.setItem('nucleo.rail', 'aberta');
          } catch { /* ok */ }
        }, tema);

        await ctx.exposeBinding('__registrarCspAudit', (_src, info) => {
          cspViolations.push(info);
        });
        await ctx.addInitScript(() => {
          document.addEventListener('securitypolicyviolation', (ev) => {
            try {
              window.__registrarCspAudit({ diretiva: ev.violatedDirective, bloqueado: ev.blockedURI });
            } catch { /* ok */ }
          }, true);
        });

        page.on('pageerror', (err) => pageErrors.push(err.message));
        page.on('response', (res) => {
          const st = res.status();
          if (st < 400) return;
          const u = new URL(res.url()).pathname;
          if (st === 401 && u === '/api/v1/sessao-web/atual') return;
          if (st === 404 && u === '/favicon.ico') return;
          if (st === 404 && /^\/api\/v1\/apps\/[^/]+\/icone$/.test(u)) {
            icones404Vistos += 1;
            return;
          }
          httpInesperados.push(`${st} ${u}`);
        });
        page.on('console', (msg) => {
          if (msg.type() !== 'error') return;
          const texto = msg.text();
          if (/status of 401/.test(texto)) return;
          if (/status of 404/.test(texto) && httpInesperados.length === 0) return;
          consoleErrors.push(texto);
        });

        try {
          await autenticar(page, `${baseUrl}/caixa`);

          for (const rota of ROTAS_AUDITORIA) {
            const res = await auditarTela(page, rota, tela, tema);
            const ctxMsg = `[${tema} ${tela.width}×${tela.height} ${rota.path}]`;

            assert.equal(res.temaDom, tema, `${ctxMsg} data-tema deve ser ${tema}`);
            assert.ok(
              res.sw <= res.iw + 2,
              `${ctxMsg} overflow horizontal: scrollWidth=${res.sw} > innerWidth+2=${res.iw + 2} (${res.culpadoOverflow || 'sem elemento'})`,
            );
            assert.deepEqual(res.svgsEstourados, [], `${ctxMsg} SVGs estourados: ${res.svgsEstourados.join(', ')}`);
            assert.deepEqual(res.imgsQuebradas, [], `${ctxMsg} <img> visíveis quebradas: ${res.imgsQuebradas.join(', ')}`);

            if (tela.width >= 1024 && res.railApps) {
              assert.ok(res.railApps.length > 0, `${ctxMsg} desktop deve exibir itens .rail-app-item na barra lateral`);
              for (const it of res.railApps) {
                assert.equal(it.visivel, true, `${ctxMsg} .rail-app-item(${it.slug}) deve estar visível no desktop`);
                assert.ok(it.icBg && it.icBg !== 'rgba(0, 0, 0, 0)', `${ctxMsg} .rail-app-item(${it.slug}) deve ter .appic estilizado (${it.icBg})`);
              }
            }

            if (rota.checarSubir && res.subirLinks) {
              assert.ok(res.subirLinks.length > 0, `${ctxMsg} deve renderizar Sem entrega declarada`);
              for (const lk of res.subirLinks) {
                assert.equal(lk.ok, true, `${ctxMsg} cabeçalho inválido: ${lk.motivo || ''}`);
                assert.notEqual(lk.bg, 'rgb(239, 239, 239)', `${ctxMsg} .n3b-link-conv não pode ter fundo cinza nativo`);
                assert.notEqual(lk.bg, 'rgb(192, 192, 192)', `${ctxMsg} .n3b-link-conv não pode ter fundo cinza nativo`);
                assert.equal(lk.colide, false, `${ctxMsg} .n3b-link-conv colidiu com título em .n3b-cartao-cab`);
              }
            }

            if (rota.checarApps && res.appsInfo && !usarUrlExterna) {
              assert.ok(res.appsInfo.cards >= 12, `${ctxMsg} deveria listar os 12 apps (${res.appsInfo.cards})`);
              assert.ok(res.appsInfo.fallbacks >= 6, `${ctxMsg} deveria manter fallback para apps sem ícone (${res.appsInfo.fallbacks})`);
              assert.ok(res.appsInfo.iconesImg >= 6, `${ctxMsg} deveria renderizar SVG para apps com ícone (${res.appsInfo.iconesImg})`);
            }
          }

          assert.deepEqual(cspViolations, [], `[${tema} ${tela.nome}] violações CSP: ${JSON.stringify(cspViolations)}`);
          assert.deepEqual(httpInesperados, [], `[${tema} ${tela.nome}] respostas HTTP >= 400 inesperadas: ${httpInesperados.join(', ')}`);
          assert.deepEqual(pageErrors, [], `[${tema} ${tela.nome}] pageerror: ${pageErrors.join(' | ')}`);
          assert.deepEqual(consoleErrors, [], `[${tema} ${tela.nome}] console.error: ${consoleErrors.join(' | ')}`);
          if (!usarUrlExterna) {
            assert.ok(icones404Vistos >= 1, `[${tema} ${tela.nome}] deveria exercitar 404 esperado em /api/v1/apps/{slug}/icone`);
          }
        } finally {
          await ctx.close();
        }
      });
    }
  }
});
