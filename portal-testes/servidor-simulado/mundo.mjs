// Mundo do servidor simulado: pessoas, nós, sessões, eventos (S-41), projeção
// (S-35), fila (M-21..M-23), permissões (S-24) e agente falso determinístico.
// Node 22 puro, sem dependências.

import { createHmac, randomBytes, createHash, timingSafeEqual } from 'node:crypto';
import { deflateSync } from 'node:zlib';

const WEBM_DEMO_B64 = 'GkXfo59ChoEBQveBAULygQRC84EIQoKEd2VibUKHgQJChYECGFOAZwH/////////EU2bdKtNu4tTq4QVSalmU6yBoU27i1OrhBZUrmtTrIHNTbuMU6uEElTDZ1OsggET7AEAAAAAAABoAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAVSalmpyrXsYMPQkBNgI1MYXZmNjAuMTYuMTAwV0GNTGF2ZjYwLjE2LjEwMBZUrmvBrgEAAAAAAAA414EBc8WI1FYaeSwXYnicgQAitZyDdW5kiIEAhoVWX1ZQOIOBASPjg4QF9eEA4ImwgUC6gTCagQISVMNn2HNzoGPAgGfImkWjh0VOQ09ERVJEh41MYXZmNjAuMTYuMTAwc3OyY8CLY8WI1FYaeSwXYnhnyKFFo4dFTkNPREVSRIeUTGF2YzYwLjMxLjEwMiBsaWJ2cHgfQ7Z1QI7ngQCjwYEAAICQAwCdASpAADAAAEcIhYWIhYSIAgICdaoD+AP6Agc7eeLPMx5eAP755wP/wstbNMGf+Fmf/itYdZxf+JxAo5aBAGQA0QEAARAQABgAGFgv9AAIjAAAo5aBAMgA0QEAARAQABgAGFgv9AAIjAAAo5aBASwA0QEAARAQABgAGFgv9AAIjAAA';

const CRC_TABELA = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
    t[n] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = CRC_TABELA[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

function blocoPng(tipo, dados) {
  const cab = Buffer.alloc(8);
  cab.writeUInt32BE(dados.length, 0);
  cab.write(tipo, 4, 4, 'ascii');
  const fim = Buffer.alloc(4);
  fim.writeUInt32BE(crc32(Buffer.concat([cab.subarray(4), dados])), 0);
  return Buffer.concat([cab, dados, fim]);
}

export function gerarPngMinimo(w = 64, h = 48, r = 37, g = 99, b = 235) {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8; // 8-bit
  ihdr[9] = 2; // RGB
  const linhaTam = 1 + w * 3;
  const cru = Buffer.alloc(linhaTam * h);
  for (let y = 0; y < h; y++) {
    const off = y * linhaTam;
    cru[off] = 0;
    for (let x = 0; x < w; x++) {
      cru[off + 1 + x * 3] = r;
      cru[off + 1 + x * 3 + 1] = g;
      cru[off + 1 + x * 3 + 2] = b;
    }
  }
  const idat = deflateSync(cru);
  return Buffer.concat([
    Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]),
    blocoPng('IHDR', ihdr),
    blocoPng('IDAT', idat),
    blocoPng('IEND', Buffer.alloc(0)),
  ]);
}

export function gerarWavMinimo(duracaoS = 0.25, taxa = 8000) {
  const amostras = Math.floor(duracaoS * taxa);
  const buf = Buffer.alloc(44 + amostras);
  buf.write('RIFF', 0, 'ascii');
  buf.writeUInt32LE(36 + amostras, 4);
  buf.write('WAVE', 8, 'ascii');
  buf.write('fmt ', 12, 'ascii');
  buf.writeUInt32LE(16, 16);
  buf.writeUInt16LE(1, 20); // PCM
  buf.writeUInt16LE(1, 22); // mono
  buf.writeUInt32LE(taxa, 24);
  buf.writeUInt32LE(taxa, 28);
  buf.writeUInt16LE(1, 32);
  buf.writeUInt16LE(8, 34);
  buf.write('data', 36, 'ascii');
  buf.writeUInt32LE(amostras, 40);
  for (let i = 0; i < amostras; i++) {
    buf[44 + i] = 128 + Math.round(48 * Math.sin((2 * Math.PI * 440 * i) / taxa));
  }
  return buf;
}

const PNG_LOGO = gerarPngMinimo(64, 48, 37, 99, 235);
const PNG_BANNER_CLI = gerarPngMinimo(80, 40, 45, 138, 78);
const PNG_PDF_PAGINAS = [
  gerarPngMinimo(160, 220, 245, 244, 240),
  gerarPngMinimo(160, 220, 232, 240, 254),
  gerarPngMinimo(160, 220, 231, 244, 235),
];
const WAV_ALERTA = gerarWavMinimo();
const WEBM_DEMO = Buffer.from(WEBM_DEMO_B64, 'base64');
const PDF_MINIMO = Buffer.from('%PDF-1.4\n1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 200 200] >> endobj\n%%EOF\n', 'utf8');
const ZIP_MINIMO = Buffer.from([0x50, 0x4b, 0x05, 0x06, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);

export function fixturesArquivosPadrao() {
  const agoraIso = new Date().toISOString();
  const linhasApp = Array.from({ length: 70 }, (_, i) => `export const linha_${i + 1} = ${i + 1}; // código de prova`).join('\n');
  const linhasCsv = [
    'id,cliente,formula,valor',
    '1,Ana,"=CMD|\'/C calc\'!A0",120.50',
    '2,Bia,+1+1,89.90',
    '3,Carlos,-2+3,45.00',
    '4,Duda,@SUM(1,1),310.00',
    ...Array.from({ length: 246 }, (_, i) => `${i + 5},Item ${i + 5},normal,${(i + 5) * 10}.00`),
  ].join('\n');

  const mdGuia = [
    '---',
    'titulo: Guia da Onda 2',
    'autor: Equipe Núcleo',
    'versao: 2',
    '---',
    '',
    '# Guia de Arquivos da VPS',
    '',
    'Texto inicial com **negrito**, _itálico_ e `código inline`.',
    '',
    '## Segurança e HTML cru',
    '',
    '<script>window.__mdXss = 1;</script><img src=x onerror="window.__mdXss = 2">',
    '',
    '- [x] Parser DOM puro sem innerHTML',
    '- [ ] Revisão de integração final',
    '',
    '> Citação de arquitetura segura.',
    '',
    '## Links e Imagens',
    '',
    'Link interno: [Abrir app.js](../src/app.js#L42-L58)',
    '',
    'Link externo: [Documentação segura](https://nucleo.exemplo.invalid/guia)',
    '',
    'Link proibido: [Não clica](javascript:window.__mdXss=3)',
    '',
    '![Logo da área](../midia/logo.png)',
    '',
    '![Pixel externo bloqueado](https://externo.exemplo.invalid/pixel.png)',
    '',
    '## Tabela GFM e Código',
    '',
    '| Recurso | Limite | Estado |',
    '| :--- | :---: | ---: |',
    '| Markdown | 2 MiB | Ativo |',
    '| PDF | 200 MiB | Raster |',
    '',
    '```js',
    'const secreto\u200B = "teste-m73";',
    'export const ok = true;',
    '```',
  ].join('\n');

  const htmlHostil = [
    '<!doctype html>',
    '<html><head>',
    '<meta charset="utf-8">',
    '<meta http-equiv="refresh" content="0;url=https://externo.exemplo.invalid/refresh">',
    '<link rel="dns-prefetch" href="https://externo.exemplo.invalid">',
    '<style>body { font-family: sans-serif; color: #221c11; padding: 16px; } h1 { color: #045c40; }</style>',
    '</head><body onload="window.__htmlOnload = 1; try { top.__htmlOnload = 1; } catch {}">',
    '<h1>Prévia Estática Segura</h1>',
    '<p>Conteúdo HTML renderizado sem scripts.</p>',
    '<script>window.__htmlXss = 1; try { top.__htmlXss = 1; } catch {}</script>',
    '<form action="https://externo.exemplo.invalid/form"><button type="submit">Enviar</button></form>',
    '<a id="link-topo" target="_top" href="https://externo.exemplo.invalid/topo">Sair do iframe</a>',
    '<img src="https://externo.exemplo.invalid/beacon.png" alt="Externo">',
    '</body></html>',
  ].join('\n');

  const svgHostil = '<svg xmlns="http://www.w3.org/2000/svg" width="96" height="48" viewBox="0 0 96 48"><script>try{top.__svgXss=1}catch{}</script><rect width="96" height="48" rx="8" fill="#2563eb"/><text x="16" y="29" fill="#ffffff" font-size="14">SVG OK</text></svg>';

  const itemArq = (caminho, extra = {}) => {
    const nome = caminho.split('/').pop();
    const buf = extra.bytes || Buffer.from(String(extra.conteudo ?? ''), 'utf8');
    return {
      caminho,
      nome,
      tipo: extra.tipo || 'arquivo',
      mime: extra.mime || 'text/plain; charset=utf-8',
      conteudo: extra.conteudo !== undefined ? String(extra.conteudo) : (extra.bytes ? null : ''),
      bytes: buf,
      tamanho: extra.trancado ? null : (extra.tipo === 'pasta' ? null : buf.length),
      modificado_em: extra.trancado ? null : agoraIso,
      etag: `"sim-${createHash('sha256').update(buf).digest('hex').slice(0, 16)}"`,
      trancado: !!extra.trancado,
      destino_interno: extra.destino_interno ?? null,
      somente_leitura: !!extra.somente_leitura,
      execucao_automatica: !!extra.execucao_automatica,
      paginas: extra.paginas || null,
      pdfPaginas: extra.pdfPaginas || null,
      versoes: extra.versoes || [],
    };
  };

  const trabalho = new Map();
  const addT = (it) => trabalho.set(it.caminho, it);
  for (const dir of ['docs', 'src', 'midia', 'dados', '.secrets', '.claude']) {
    addT(itemArq(dir, { tipo: 'pasta', trancado: dir === '.secrets' }));
  }
  addT(itemArq('docs/guia.md', {
    mime: 'text/markdown; charset=utf-8',
    conteudo: mdGuia,
    versoes: [
      { sha: 'a1b2c3d4e5f6001', autor: 'Ana', data: agoraIso, mensagem: 'Adiciona seção de segurança Markdown', diff: '@@ -1,2 +1,4 @@\n # Guia\n+## Segurança e HTML cru\n+Parser DOM puro' },
      { sha: '998877665544332', autor: 'Ana', data: agoraIso, mensagem: 'Cria guia inicial', diff: '@@ -0,0 +1,2 @@\n+# Guia de Arquivos da VPS' },
    ],
  }));
  const mdAuditoria = [
    '# Alerta do Afiliado — varredura externa (2026-11-12)',
    '',
    '| Item | Valor |',
    '|---|---|',
    '| Modo | leitura + sonda não destrutiva + escrita aditiva em device descartável (nenhum `DELETE`) |',
    '| Resultado | **26 achados: 0 críticos, 0 altos, 4 médios, 11 baixos, 11 informativos** |',
    '| Relatório completo | [guia](guia.md) · evidências em `../../scans/2026-11-12-alertado/probe/` |',
    '',
    'Pedido era achar falha no site. Caixa-preta, sem credencial de dono: o painel exige Telegram',
    'vinculado e a conta de teste nasceu sem Telegram, então o painel ficou fora e o app do seguidor foi',
    'coberto no lugar. Nenhum crítico.',
    '',
    '## Resumo',
    '',
    '| ID | Sev. | Categoria | Título | Onde | Status |',
    '|---|---|---|---|---|---|',
    '| ALT-001 | media | 8 - Auth e sessão | Identidade do seguidor é `X-Device-Id` auto-afirmado e o UUID vaza em claro no link mágico | `GET /api/app/:slug/migration-token`, `mt=` do e-mail, cookie `appmt` | aberto |',
    '| ALT-002 | media | 6 - Infra e cabeçalhos | Subpáginas HTML sem `X-Frame-Options` e sem `frame-ancestors` | `public/_headers` · vivo: `GET /docs/filtros` | aberto |',
    '| ALT-003 | baixa | 9 - Limites e borda | `OPTIONS` do `/api/painel/*` responde 401 (preflight quebrado) | `OPTIONS /api/painel/config` | aberto |',
    '',
    '## Achados',
    '',
    '### ALT-001 — UUID do device vaza em claro no link mágico',
    '',
    '- **onde:** `GET /api/app/:slug/migration-token` e cookie `appmt`',
    '',
    '### ALT-006 — OPTIONS no `/api/painel/*` responde 401 (preflight quebrado)',
    '',
    '- **onde:** `OPTIONS /api/painel/config`',
    '',
    '### ALT-012 — SPF em `~all` e DMARC do `lojaexemplo.com` em `p=quarantine`',
    '',
    '- **status:** aberto',
  ].join('\n');
  addT(itemArq('docs/auditoria-exemplo.md', {
    mime: 'text/markdown; charset=utf-8',
    conteudo: mdAuditoria,
    somente_leitura: true,
  }));
  addT(itemArq('docs/previa-hostil.html', { mime: 'text/html; charset=utf-8', conteudo: htmlHostil }));
  addT(itemArq('docs/manual.pdf', { mime: 'application/pdf', bytes: PDF_MINIMO, paginas: 3, pdfPaginas: PNG_PDF_PAGINAS }));
  addT(itemArq('docs/atalho-guia.md', { tipo: 'link', destino_interno: 'docs/guia.md' }));
  addT(itemArq('docs/atalho-fora', { tipo: 'link', destino_interno: null }));
  addT(itemArq('src/app.js', {
    mime: 'text/javascript; charset=utf-8',
    conteudo: linhasApp,
    versoes: [
      {
        sha: 'f001ba234567890',
        autor: 'Ana',
        data: agoraIso,
        mensagem: 'Ajusta exportações da linha 42',
        proveniencia: {
          origem: 'turno',
          agente: 'claude',
          modelo: 'claude-opus-4-6',
          funcionario: 'front-ui',
          funcionario_nome: 'Especialista Frontend & UI',
          sessao_id: 's-login',
          conversa_titulo: 'Revisar o módulo de login',
          conversa_estado: 'ativa',
          entrega_id: 1646,
          branch: 'feat/corppane-leitores-codigo-20261209',
          contexto: 'Corrigir a exportação da linha 42 sem quebrar os consumidores do módulo.',
          resumo: 'Ajustou o valor exportado na linha 42 mantendo compatibilidade.',
          fonte: 'trailer',
          precisao: 'exata',
        },
        mudanca: {
          caminho: 'src/app.js',
          tipo: 'texto',
          linhas_postas: 2,
          linhas_tiradas: 1,
          trechos: [{ antigo_inicio: 41, antigo_linhas: 2, novo_inicio: 41, novo_linhas: 3, linhas: [{ op: 'contexto', antiga: 41, nova: 41, texto: 'export const linha_41 = 41;' }, { op: 'tirada', antiga: 42, texto: 'export const linha_42 = 0;' }, { op: 'posta', nova: 42, texto: 'export const linha_42 = 42; // código de prova' }] }],
        },
      },
      {
        sha: 'c0ffee123456789',
        autor: 'Ana',
        data: agoraIso,
        mensagem: 'Commit inicial de src/app.js',
        diff: '@@ -0,0 +1,2 @@\n+export const linha_1 = 1;\n+export const linha_2 = 2;\n',
      },
    ],
  }));
  addT(itemArq('src/nota-bidi\u202Etxt.log', { mime: 'text/plain; charset=utf-8', conteudo: 'Linha segura\nLinha com\u202Ebidi oculto\n' }));
  addT(itemArq('midia/demo.webm', { mime: 'video/webm', bytes: WEBM_DEMO }));
  addT(itemArq('midia/logo.png', { mime: 'image/png', bytes: PNG_LOGO }));
  addT(itemArq('midia/diagrama.svg', { mime: 'image/svg+xml', conteudo: svgHostil, bytes: Buffer.from(svgHostil, 'utf8') }));
  addT(itemArq('midia/alerta.wav', { mime: 'audio/wav', bytes: WAV_ALERTA }));
  addT(itemArq('dados/vendas.csv', { mime: 'text/csv; charset=utf-8', conteudo: linhasCsv }));
  addT(itemArq('dados/backup.zip', { mime: 'application/zip', bytes: ZIP_MINIMO }));
  addT(itemArq('.env', { mime: 'text/plain', conteudo: 'SEGREDO_TOP=nao-pode-vazar', trancado: true }));
  addT(itemArq('.secrets/chaves.env', { mime: 'text/plain', conteudo: 'API_KEY=segredo-trancado', trancado: true }));
  addT(itemArq('.claude/settings.json', { mime: 'application/json', conteudo: '{\n  "hooks": []\n}\n', execucao_automatica: true }));

  const clientes = new Map();
  const addC = (it) => clientes.set(it.caminho, it);
  for (const dir of ['docs', 'src', 'midia']) addC(itemArq(dir, { tipo: 'pasta' }));
  addC(itemArq('docs/contrato-clientes.md', { mime: 'text/markdown; charset=utf-8', conteudo: '# Contrato Exclusivo Clientes\n\nConteúdo restrito à área Clientes.\n' }));
  addC(itemArq('src/cliente.txt', { mime: 'text/plain; charset=utf-8', conteudo: 'Arquivo exclusivo da área Clientes.\n' }));
  addC(itemArq('midia/banner.png', { mime: 'image/png', bytes: PNG_BANNER_CLI }));

  return new Map([['trabalho', trabalho], ['clientes', clientes]]);
}

export const ESTADOS_SESSAO = ['rodando', 'livre', 'esperando_permissao', 'dormindo', 'parada_no_limite', 'erro', 'fechada'];
const EVENTOS_GLOBAIS = new Set(['sessao.aberta', 'sessao.estado', 'sessao.info', 'permissao.pedida', 'permissao.encerrada', 'equipe.atualizada']);
export const TIPOS_OPCAO = ['permitir_uma_vez', 'permitir_sempre', 'negar_uma_vez', 'negar_sempre'];

const TIPOS_DELEGACAO_ESTRUTURAL = new Set(['repasse', 'consulta', 'subchat', 'revisao']);
const ESTADOS_EQUIPE = new Set(['trabalhando', 'enfileirado', 'esperando', 'concluido', 'erro', 'parou']);
const PRIORIDADE_EQUIPE = { trabalhando: 0, erro: 1, esperando: 2, enfileirado: 3, parou: 4, concluido: 5 };

function equipeVazia() {
  return {
    mae: null,
    delegados: [],
    resumo: { total: 0, trabalhando: 0, enfileirados: 0, esperando: 0, concluidos: 0, parados: 0, erros: 0 },
  };
}

function resumoPastaCurto(p) {
  return String(p || '').replace(/[\\/]+$/, '').split(/[\\/]/).pop() || '';
}

function tituloSessaoSim(s) {
  return (s.titulo && String(s.titulo).trim()) || resumoPastaCurto(s.pasta) || s.sessao;
}

function papelPadraoSim(tipo) {
  if (tipo === 'revisao') return 'revisor';
  if (tipo === 'subchat') return 'subchat';
  return 'delegado';
}

const agora = () => new Date().toISOString();
/** Hora em ms desde a época, deslocada em minutos (formato das rotas /api/orq/* do backend). */
const ms = (min = 0) => Date.now() + Math.round(min * 60000);
/** EntregaDados como o backend manda (regras/fluxo.rs), com os campos que a tela lê. */
const entrega = (id, estado, extra = {}) => ({
  id, email: 'ana@exemplo.invalid', conversa_id: 1, produto: '', repo: '', branch: '', sha: `${id}abcdef0`, muda: '', alvo: '', testes: '',
  migracao: '', estado, estado_de: 'agente', resultado: '', criado_em: ms(-120), atualizado_em: ms(-10), aprovada_em: null, mandada_em: null,
  fim_em: null, lote: null, auto_sha: '', revisao_estado: '', revisao_resumo: '', revisor_id: null, sobe: 'release', aprovada_via: '', risco: '',
  revisao_base: '', revisao_achados: '', ...extra,
});
const id = (prefixo) => `${prefixo}-${randomBytes(6).toString('hex')}`;
const b64url = (buf) => Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

export function anuncioPadrao(agente = 'claude') {
  return {
    agente: { id: agente, nome: agente === 'claude' ? 'Claude' : 'Agente falso', versao: agente === 'claude' ? '2.1.0' : '0.9.0' },
    protocolo: 1,
    capacidades: {},
    modos: [
      { id: 'default', nome: 'Pergunta sempre', classe: 'pergunta_sempre' },
      { id: 'acceptEdits', nome: 'Aceita edições', classe: 'aceita_edicoes' },
      { id: 'plan', nome: 'Planejamento', classe: 'planejamento' },
    ],
    opcoes: [
      { id: 'model', categoria: 'model', atual: 'modelo-a', valores: [{ valor: 'modelo-a', nome: 'Modelo A' }, { valor: 'modelo-b', nome: 'Modelo B' }] },
      { id: 'effort', categoria: 'thought_level', atual: 'medio', valores: [{ valor: 'baixo', nome: 'Baixo' }, { valor: 'medio', nome: 'Médio' }, { valor: 'alto', nome: 'Alto' }] },
    ],
    modo_inicial: 'automatico',
  };
}

function noEstadoPadrao(extra = {}) {
  return {
    motor: '1.4.0',
    contrato: [1],
    sessoes_abertas: 3,
    sessoes_rodando: 0,
    sessoes_acordadas: 1,
    memoria_bytes: 268435456,
    politica: {
      valida: true,
      pastas_permitidas: ['/home/ana/projetos', '/srv/trabalho'],
      agentes_permitidos: ['claude', 'falso'],
      modos_permitidos: ['pergunta_sempre', 'aceita_edicoes', 'planejamento'],
      teto_sessoes_acordadas: 4,
      permitir_sempre_proibido: false,
      regras_permissao: 0,
    },
    agentes: [
      { agente: 'claude', instalado: true, versao: '2.1.0', versao_conhecida: true },
      { agente: 'falso', instalado: true, versao: '0.9.0', versao_conhecida: true },
    ],
    perfis: [
      { nome: 'pessoal', agente: 'claude', tipo: 'chave_api', estado: 'pronto' },
      { nome: 'teste', agente: 'falso', tipo: 'chave_api', estado: 'pronto' },
    ],
    limites: { por_sessao: true, no: true },
    sistema: { nome: 'linux', suportado: true },
    config_imposta: { ativa: false },
    credenciais: { guarda: 'arquivo', secret_service: 'ausente', desvio_m66: false },
    ...extra,
  };
}

export class Mundo {
  constructor() {
    this.ouvintes = new Set(); // fn(env) chamados a cada evento publicado
    this.reiniciar();
  }

  reiniciar(cenario = 'padrao') {
    for (const s of this.sessoes ? this.sessoes.values() : []) this.cancelarTimers(s);
    for (const p of this.permissoes ? this.permissoes.values() : []) clearTimeout(p.timerVence);
    this.pessoas = new Map([
      ['ana', { pessoa: 'ana', nome: 'Ana', papel: 'administrador', escopo_acesso: 'completo' }],
      ['bia', { pessoa: 'bia', nome: 'Bia', papel: 'usuario', escopo_acesso: 'completo' }],
      ['caio', { pessoa: 'caio', nome: 'Caio', papel: 'usuario', escopo_acesso: 'so_apps' }],
    ]);
    this.eventos = []; // envelopes S-41 (com evento_id)
    this.proximoId = 1;
    this.seq = new Map();
    this.sessoes = new Map();
    // contas de agente em verificação pendente (o `estado_conta` durável; o aviso é efêmero)
    this.contasEmVerificacao = new Set();
    this.permissoes = new Map(); // pedido → { p (S-35), turno, sessao, aberta, ... }
    this.saidas = new Map(); // chamada → { texto, total_bytes }
    this.pareamentos = new Map(); // id → tentativa
    this.codigos = new Map(); // codigo → { criador, expira_em, usado }
    this.forcarSemEfeito = null;
    this.chaveResumo = randomBytes(32);
    this.nos = new Map();
    this.areas = new Map([
      ['trabalho', { id: 'trabalho', nome: 'Trabalho', cor: 'ambar', pasta: '/srv/exemplo/areas/trabalho', arquivada: false, pendencias: 0, etag: 'v1' }],
      ['clientes', { id: 'clientes', nome: 'Clientes', cor: 'azul', pasta: '/srv/exemplo/areas/clientes', arquivada: false, pendencias: 2, etag: 'v1' }],
    ]);
    this.arquivosPorArea = fixturesArquivosPadrao();
    this.areaAtivaPorPessoa = new Map([['ana', 'trabalho'], ['bia', 'trabalho']]);
    this.apps = [
      { slug: 'achados', nome: 'Achados', descricao: 'Curadoria de achados e cupons.', origem: 'local', modo_abertura: 'aba_isolada', url_isolada: 'https://apps.nucleo.teste/achados' },
      { slug: 'caixa-web', nome: 'Caixa', descricao: 'Painel financeiro interno.', origem: 'local', modo_abertura: 'janela_externa', url: 'https://apps.nucleo.teste/caixa' },
      { slug: 'radar-comunidade', nome: 'Radar Comunidade', descricao: 'App revisado da comunidade.', origem: 'comunidade', modo_abertura: 'janela_externa', url: 'https://apps.nucleo.teste/radar' },
    ];
    this.appsFixados = ['achados', 'caixa-web'];
    // Onda 3: Navegador interno, Terminal interativo e Ponte de Apps (CM-20.5 / CM-22.4..22.6)
    this.navAbas = new Map();
    this.navPerfisLigados = new Map(); // `${pessoa}|${area}|${perfil}` -> true
    this.navSeq = 1;
    this.termSessoes = new Map();
    this.termSeq = 1;
    this.bilhetesApp = new Map();
    this.rascunhosApp = new Map();
    this.telasApp = new Map(); // `${pessoa}|${app_slug}` -> { ... }
    this.mensagensExtras = [];
    this.aparenciaEmpresa = { paleta: 'grade', matiz: 268, atualizado_em: 0 }; // versao: calculada como no c3_aparencia.rs
    this.lembretesPorSessao = new Map(); // sessao -> [lembrete no formato de sessoes_lembretes.rs (id inteiro, quando_ms, origem…)]
    this.lembreteSeq = 1;
    this.orqPorArea = new Map([
      ['trabalho', {
        duvidas: [],
        avisos: [],
        // EntregaDados (regras/fluxo.rs): `estado` pronta | falhou | aprovada | subindo | no_ar | retirada, `lote`, horas em ms.
        entregas: [
          entrega(801, 'pronta', { produto: 'orquestrador-nucleo', branch: 'feat/nucleo-onda1-casca-abas-web', muda: 'Casca + Abas + Mobile', revisao_estado: 'aprovado' }),
          entrega(802, 'falhou', { produto: 'painel', branch: 'fix/painel-cache', resultado: 'preflight reprovou o orçamento de banco' }),
          entrega(803, 'aprovada', { produto: 'orquestrador-nucleo', branch: 'feat/nucleo-agenda', lote: 42 }),
          entrega(804, 'subindo', { produto: 'orquestrador-nucleo', branch: 'feat/nucleo-areas', lote: 42 }),
          entrega(805, 'no_ar', { produto: 'bot', branch: 'fix/bot-vitrine', fim_em: ms(-90) }),
          entrega(806, 'retirada', { produto: 'lp', branch: 'feat/lp-artigo', fim_em: ms(-300) }),
        ],
        lotes: [],
        regras_subida: [
          { produto: 'orquestrador-nucleo', modo: 'release', descricao: 'Branch isolado -> revisão cross-model -> aprovação -> subida supervisionada.' },
        ],
        funcionarios: [
          { apelido: 'chefe', nome: 'Chefe', cargo: 'Coordenação geral', setor: 'Direção', agente: 'claude', modelo: 'opus-4', rodando: true },
          { apelido: 'front-ui', nome: 'Frontend & UI', cargo: 'Interfaces e design system', setor: 'Frontend & UI', agente: 'antigravity', modelo: 'gemini-3-pro', rodando: true },
          { apelido: 'dev-infra', nome: 'Dev Infra', cargo: 'Backend Rust e segurança', setor: 'Infra', agente: 'codex', modelo: 'gpt-5', rodando: false },
        ],
        startups: [{ id: 'nerd', nome: 'Empresa Exemplo' }],
        setores: [{ id: 'front', nome: 'Frontend & UI' }, { id: 'infra', nome: 'Infra' }],
        memorias: [
          { id: 1, titulo: 'Paleta Old School', tipo: 'regra', escopo: 'global', conteudo: '38 tokens em claro e escuro.' },
        ],
        // Agenda: formato do backend real (feat/nucleo-agenda-gatilhos-20261129, 707935c):
        // ids inteiros, horas em ms desde a época e os nomes de campo do Rust.
        tarefas: [
          { id: 'concluir-onda-1', titulo: 'Concluir Onda 1 Frontend', status: 'fazendo', prioridade: 2, owner: 'front-ui', criada: ms(-180), atualizada: ms(-5) },
        ],
        agendados: [
          { id: 1, texto: 'Revisar fila de entregas pendentes', quando: ms(95), repetir: 1440, origem: 'tela', de_agente: false, estado: 'agendado', area_trabalho: 'trabalho', vezes: 3, ultimo_em: ms(-1345), evento: '', dias_semana: '', criado_em: ms(-5000), atualizado_em: ms(-60) },
        ],
        rotinas: [
          { id: 11, slug: 'vigia-saude', nome: 'vigia-saude', descricao: 'Monitora saúde dos produtos', grupo: 'saude', modo: 'agente', cron: '*/15 * * * *', fuso: 'Etc/UTC', legenda_cron: 'a cada 15 min', ligada: true, funcionario_slug: 'chefe', proxima_em: ms(12), rodando_desde: null, ultimo_estado: 'ok', ultimo_codigo: 0, ultimo_resumo: 'Tudo verde nas 12 checagens.', falhas_seguidas: 0, alarme_ativo: false, total_execucoes: 42, gatilho_evento: 'saude.alerta', gatilho_via: '', tem_webhook: false, webhook_dica: '', pendencias: [], pode_recusar: false, hash_revisao: 'hr-11-v1', proposta: null, mudancas: [], atualizado_em: 1795930000000 },
          { id: 12, slug: 'backup-diario', nome: 'backup-diario', descricao: 'Snapshot diário determinístico', grupo: 'infra', modo: 'script', cron: '0 3 * * *', fuso: 'Etc/UTC', legenda_cron: 'todo dia às 03:00', ligada: true, proxima_em: ms(600), rodando_desde: null, ultimo_estado: 'ok', ultimo_codigo: 0, ultimo_resumo: 'Snapshot diário determinístico', falhas_seguidas: 0, alarme_ativo: false, total_execucoes: 30, gatilho_evento: '', gatilho_via: '', tem_webhook: false, webhook_dica: '', pendencias: [], pode_recusar: false, hash_revisao: 'hr-12-v1', proposta: null, mudancas: [], atualizado_em: 1795930000000 },
        ],
        fontes: [
          { id: 21, slug: 'github', nome: 'GitHub Releases', descricao: 'Releases dos repositórios da casa', modo_auth: 'hmac_github', header_nome: 'X-Hub-Signature-256', segredo_dica: 'whsec_…9f1a', evento_base: 'externo.github', url_relativa: '/api/orq/webhooks/fontes/github', teto_hora: 600, ativa: true, criado_em: ms(-9000), atualizado_em: ms(-50) },
        ],
        webhook_entregas: [
          { id: 31, fonte_id: 21, rotina_id: null, direcao: 'entrada', chave_entrega: 'gh-delivery-1', status_http: 200, situacao: 'aceita', evento_nome: 'externo.github', cabecalhos_seguros: {}, payload_resumo: '{"action":"published"}', disparos: 1, em: ms(-20) },
        ],
        eventos_orq: [
          { id: 41, nome: 'subir.entrega_pronta', dados: { entrega: 7 }, em: ms(-15), conversa_id: null, origem: 'orq_entregar', disparos: 1 },
        ],
        chaves_evento: [
          { id: 51, nome: 'CI Externo', prefixos: ['externo.ci.*'], token_dica: 'orq_ev_…a1b2', teto_hora: 120, ativa: true, ultimo_uso_em: ms(-300), criado_em: ms(-9000) },
        ],
        regras_gatilho: [
          { id: 61, nome: 'Avisar entrega pronta', ativa: true, aprovada: true, gatilho_evento: 'subir.*', gatilho_filtro: {}, espera_min: 0, teto_hora: 60, acao_tipo: 'caixa', acao_config: { texto: 'Entrega pronta pra subir', funcionario_id: null }, disparos_total: 3, ultimo_em: ms(-40), criado_em: ms(-8000), atualizado_em: ms(-40) },
        ],
        // Drive: pastas (caminho) e arquivos (ArquivoListado); a lista sai por pasta como em drive.rs.
        drive_pastas: ['relatorios', 'relatorios/2026'],
        drive: [
          { id: 1, nome: 'guia-marca.pdf', caminho: 'guia-marca.pdf', tamanho: 48120, tipo: 'application/pdf', versao: 2, atualizado_em: ms(-30), por: { nome: 'Ana', funcionario: '', via: 'tela' }, texto: false, apagado_em: null, some_em: null },
          { id: 2, nome: 'novembro.md', caminho: 'relatorios/novembro.md', tamanho: 2048, tipo: 'text/markdown', versao: 1, atualizado_em: ms(-60), por: { nome: 'Ana', funcionario: '', via: 'tela' }, texto: true, apagado_em: null, some_em: null },
        ],
        wiki_projetos: [{ slug: 'principal', nome: 'Base da Empresa' }],
        wiki_paginas: [
          { id: 1, projeto_id: 1, caminho: 'wiki/arquitetura-nucleo.md', slug: 'arquitetura-nucleo', projeto: 'principal', titulo: 'Arquitetura do Núcleo', tipo: 'conceito', resumo: 'Contratos /api/v1/* e /api/orq/*' },
          { id: 2, projeto_id: 1, caminho: 'wiki/margem-por-loja.md', slug: 'margem-por-loja', projeto: 'principal', titulo: 'Margem por loja', tipo: 'fato', resumo: 'Como a margem de cada marketplace é medida' },
        ],
        conectores: [{ apelido: 'github', nome: 'GitHub', situacao: 'ativo', descricao: 'Repositórios e releases' }],
      }],
      ['clientes', {
        duvidas: [
          { id: 901, pergunta: 'Dúvida exclusiva da área Clientes', opcoes: '["Confirmar"]', estado: 'aberta', area_trabalho: 'clientes', criado_em: ms(-5) },
        ],
        avisos: [],
        entregas: [],
        lotes: [],
        regras_subida: [],
        funcionarios: [
          { apelido: 'atendimento', nome: 'Atendimento Clientes', cargo: 'Suporte dedicado', setor: 'Clientes', agente: 'claude', rodando: false },
        ],
        startups: [],
        setores: [{ id: 'cli', nome: 'Clientes' }],
        memorias: [{ id: 2, titulo: 'Regra exclusiva Clientes', tipo: 'regra', escopo: 'startup', conteudo: 'Isolamento total de dados da área Clientes.' }],
        tarefas: [{ id: 'tarefa-clientes-1', titulo: 'Tarefa exclusiva Clientes', status: 'aberta', owner: 'atendimento', criada: ms(-90), atualizada: ms(-30) }],
        agendados: [],
        rotinas: [],
        fontes: [],
        webhook_entregas: [],
        eventos_orq: [],
        chaves_evento: [],
        regras_gatilho: [],
        drive_pastas: [],
        drive: [],
        wiki_projetos: [],
        wiki_paginas: [],
        conectores: [],
      }],
    ]);
    if (cenario === 'vazio') return;
    this.addNo({ no: 'no-estacao', maquina: 'estacao-ana', dono: 'ana', autorizados: [], estado_conexao: 'conectado', versao_motor: '1.4.0', ultimo_estado: noEstadoPadrao() });
    this.addNo({ no: 'no-servidor-bia', maquina: 'servidor-bia', dono: 'bia', autorizados: [], estado_conexao: 'conectado', versao_motor: '1.4.0', ultimo_estado: noEstadoPadrao({ sessoes_abertas: 7 }) });
    this.addNo({ no: 'no-antigo', maquina: 'notebook-antigo', dono: 'ana', autorizados: [], estado_conexao: 'versao_incompativel', versao_motor: '0.8.2', ultimo_estado: null });
    this.addNo({ no: 'no-reserva', maquina: 'reserva', dono: 'ana', autorizados: ['bia'], estado_conexao: 'desconectado', versao_motor: '1.4.0', ultimo_estado: noEstadoPadrao({ sessoes_abertas: 0 }) });
    const s1 = this.criarSessao({ no: 'no-estacao', dono: 'ana', agente: 'claude', perfil: 'pessoal', pasta: '/home/ana/projetos/portal', modo: { classe: 'pergunta_sempre' }, titulo: 'Revisar o módulo de login', sessao: 's-login', area: 'trabalho' });
    this.turnoConcluido(s1, 'Revise o módulo de login e me diga o que melhorar.', 'Li o módulo de login. Três pontos:\n\n1. Mensagem de erro única para conta inexistente e senha errada.\n2. Limite de tentativas por pessoa e endereço.\n3. Cookie com `HttpOnly` e `SameSite=Strict`.');
    const s2 = this.criarSessao({ no: 'no-estacao', dono: 'ana', agente: 'claude', perfil: 'pessoal', pasta: '/home/ana/projetos/api', modo: { classe: 'pergunta_sempre' }, titulo: 'Atualizar dependências', sessao: 's-deps', area: 'trabalho' });
    this.mudarEstado(s2, 'dormindo');
    const s3 = this.criarSessao({ no: 'no-estacao', dono: 'ana', agente: 'falso', perfil: 'teste', pasta: '/srv/trabalho/migracao', modo: { classe: 'pergunta_sempre' }, titulo: 'Migração do banco', sessao: 's-migra', area: 'trabalho' });
    this.publicar(s3, 'erro', { codigo: 'agente.morreu', mensagem: 'O processo do agente morreu.', pode_repetir: true });
    this.mudarEstado(s3, 'erro');
    const s4 = this.criarSessao({ no: 'no-estacao', dono: 'ana', agente: 'claude', perfil: 'pessoal', pasta: '/home/ana/projetos/antigo', modo: { classe: 'pergunta_sempre' }, titulo: 'Limpeza do repositório antigo', sessao: 's-antiga', area: 'trabalho' });
    this.mudarEstado(s4, 'fechada');
    this.criarSessao({ no: 'no-estacao', dono: 'ana', agente: 'claude', perfil: 'pessoal', pasta: '/srv/trabalho/clientes', modo: { classe: 'pergunta_sempre' }, titulo: 'Onboarding exclusivo Clientes', sessao: 's-clientes-1', area: 'clientes' });
    this.criarSessao({ no: 'no-servidor-bia', dono: 'bia', agente: 'claude', perfil: 'pessoal', pasta: '/home/bia/site', modo: { classe: 'pergunta_sempre' }, titulo: 'Site da Bia', sessao: 's-bia', area: 'trabalho' });
  }

  addNo(n) {
    this.nos.set(n.no, { ultimo_sinal_em: agora(), ...n });
  }

  // ---------- Eventos ----------
  publicar(s, nome, dados, extra = {}) {
    const no = s ? s.no : extra.no || null;
    const seq = (this.seq.get(no) || 0) + 1;
    this.seq.set(no, seq);
    const env = {
      evento_id: this.proximoId++,
      no,
      seq,
      epoca: 'ep-1',
      nome,
      hora: agora(),
      dados,
    };
    if (s) env.sessao = s.sessao;
    if (extra.turno) env.turno = extra.turno;
    if (extra.sinais_texto) env.sinais_texto = extra.sinais_texto;
    if (extra.mascarado) env.mascarado = true;
    if (extra.visivelPara) Object.defineProperty(env, 'visivelPara', { value: extra.visivelPara, enumerable: false });
    this.eventos.push(env);
    const deveNotificarEquipe = s && (env.nome === 'sessao.estado' || env.nome === 'turno.fim');
    if (s) this.projetar(s, env);
    for (const fn of this.ouvintes) fn(env);
    if (deveNotificarEquipe && (s.sessao_mae || [...this.sessoes.values()].some((x) => x.sessao_mae === s.sessao))) {
      this.notificarEquipe(s.dono, s.sessao);
    }
    return env;
  }

  /** Projeção atômica (S-35). */
  projetar(s, env) {
    const d = env.dados || {};
    s.ultima_atividade = env.hora;
    s.ultimo_evento_id = env.evento_id;
    switch (env.nome) {
      case 'sessao.estado':
        s.estado = d.estado;
        break;
      case 'turno.fim':
        s.ultimo_turno_fim = d;
        break;
      case 'sessao.info':
        if (typeof d.titulo === 'string') s.titulo = d.titulo;
        if (Array.isArray(d.comandos)) s.comandos = d.comandos;
        if (d.modo) s.modo = d.modo;
        if (typeof d.modelo === 'string') s.modelo = d.modelo;
        if (typeof d.esforco === 'string') s.esforco = d.esforco;
        break;
      case 'fila.mudou':
        s.fila = { parada: !!d.parada, motivo_espera: d.motivo_espera, itens: d.itens };
        break;
      case 'uso':
        s.uso = d;
        s.contexto = { usado: d.contexto_usado, janela: d.janela };
        break;
      case 'plano':
        s.plano = d;
        break;
      case 'permissao.pedida': {
        const p = { ...d, sessao: s.sessao, no: s.no, sinais_texto: env.sinais_texto || [], mascarado: env.mascarado === true };
        const atual = this.permissoes.get(d.pedido) || {};
        this.permissoes.set(d.pedido, { ...atual, p, aberta: true });
        break;
      }
      case 'permissao.encerrada': {
        const r = this.permissoes.get(d.pedido);
        if (r) {
          r.aberta = false;
          if (d.motivo === 'respondida') r.respondida = true;
          else r.motivoFim = d.motivo;
        }
        break;
      }
      default:
        break;
    }
  }

  eventoGlobal(env, pessoa, papel) {
    if (env.sessao) {
      const s = this.sessoes.get(env.sessao);
      return !!s && s.dono === pessoa && EVENTOS_GLOBAIS.has(env.nome);
    }
    if (env.visivelPara) return env.visivelPara(pessoa, papel);
    return false;
  }

  // ---------- Sessões ----------
  criarSessao({ no, dono, agente, perfil, pasta, modo, titulo, sessao, modelo, esforco, sessao_mae, delegacao, area = 'trabalho' }) {
    const s = {
      sessao: sessao || id('s'),
      no,
      dono,
      area: area || 'trabalho',
      titulo: titulo || '',
      agente,
      perfil,
      pasta,
      estado: 'livre',
      interrompida: false,
      modo: { classe: (modo && modo.classe) || 'pergunta_sempre', id: (modo && modo.id) || 'default' },
      modelo: modelo || 'modelo-a',
      esforco: esforco || 'medio',
      contexto: null,
      fila: { parada: false, itens: [] },
      criada_em: agora(),
      ultima_atividade: agora(),
      anuncio: anuncioPadrao(agente),
      config_imposta: { ativa: false },
      comandos: [],
      turno: null,
      ultimo_turno_fim: null,
      sessao_mae: sessao_mae || null,
      delegacao: delegacao ? { ...delegacao } : (sessao_mae ? { tipo: 'subchat', papel: 'subchat' } : null),
      timers: [],
      ultimo_evento_id: 0,
    };
    const m = s.anuncio.modos.find((x) => x.classe === s.modo.classe);
    if (m) s.modo.id = m.id;
    this.sessoes.set(s.sessao, s);
    this.publicar(s, 'sessao.aberta', {
      agente,
      perfil: { nome: perfil, tipo: 'chave_api' },
      pasta,
      modo: s.modo,
      modelo: s.modelo,
      esforco: s.esforco,
      anuncio: s.anuncio,
      config_imposta: s.config_imposta,
      config_pessoal_carregada: false,
    });
    this.publicar(s, 'sessao.info', {
      titulo: s.titulo,
      comandos: [
        { nome: 'revisar', descricao: 'Revisa as mudanças da pasta' },
        { nome: 'testar', descricao: 'Roda os testes do projeto' },
        { nome: 'resumir', descricao: 'Resume a conversa até aqui' },
      ],
    });
    this.publicar(s, 'sessao.estado', { estado: 'livre' });
    if (s.sessao_mae || s.delegacao) this.notificarEquipe(s.dono, s.sessao);
    return s;
  }

  estadoDelegado(s) {
    const pendentes = this.pendentesDe(s.sessao).length;
    const delEst = s.delegacao && typeof s.delegacao.estado === 'string' && ESTADOS_EQUIPE.has(s.delegacao.estado) ? s.delegacao.estado : null;
    if (s.estado === 'rodando') return 'trabalhando';
    if (s.estado === 'erro') return 'erro';
    if (s.estado === 'parada_no_limite') return 'parou';
    if (s.estado === 'esperando_permissao') return 'esperando';
    if (s.estado === 'fechada') return s.interrompida ? 'parou' : 'concluido';
    if (pendentes > 0) return 'esperando';
    if (s.estado === 'livre' || s.estado === 'dormindo') {
      if (s.interrompida) return 'parou';
      if (s.fila && s.fila.itens && s.fila.itens.length > 0) return 'enfileirado';
      if (s.ultimo_turno_fim && typeof s.ultimo_turno_fim === 'object') {
        const m = s.ultimo_turno_fim.motivo;
        if (m === 'cancelado' || m === 'limite_de_tokens' || m === 'limite_de_passos' || m === 'recusa') return 'parou';
        return 'concluido';
      }
      if (s.estado === 'dormindo') return 'concluido';
      if (delEst) return delEst;
      return 'esperando';
    }
    return 'parou';
  }

  equipeDaSessao(raiz) {
    const podeUsar = (noId) => {
      const n = this.nos.get(noId);
      return !!n && (n.dono === raiz.dono || (Array.isArray(n.autorizados) && n.autorizados.includes(raiz.dono)));
    };
    const minhas = [...this.sessoes.values()].filter((x) => x.dono === raiz.dono && podeUsar(x.no));
    const porId = new Map(minhas.map((x) => [x.sessao, x]));
    const filhasPorMae = new Map();
    for (const x of minhas) {
      if (!x.sessao_mae || x.sessao_mae === x.sessao || !porId.has(x.sessao_mae)) continue;
      if (!filhasPorMae.has(x.sessao_mae)) filhasPorMae.set(x.sessao_mae, []);
      filhasPorMae.get(x.sessao_mae).push(x);
    }

    const tipoDe = (x) => (x.delegacao && x.delegacao.tipo) || 'subchat';
    let mae = null;
    if (raiz.sessao_mae && raiz.sessao_mae !== raiz.sessao && TIPOS_DELEGACAO_ESTRUTURAL.has(tipoDe(raiz))) {
      const m = porId.get(raiz.sessao_mae);
      if (m) {
        const slugM = (m.delegacao && m.delegacao.slug) || null;
        mae = {
          sessao: m.sessao,
          titulo: tituloSessaoSim(m),
          agente: m.agente,
          slug: slugM,
          nome: (m.delegacao && m.delegacao.nome) || (slugM ? `@${slugM}` : m.agente),
        };
      }
    }

    const visitados = new Set([raiz.sessao]);
    let anc = raiz;
    for (let i = 0; i < 6; i++) {
      if (!anc.sessao_mae || !TIPOS_DELEGACAO_ESTRUTURAL.has(tipoDe(anc))) break;
      const pm = porId.get(anc.sessao_mae);
      if (!pm || visitados.has(pm.sessao)) break;
      visitados.add(pm.sessao);
      anc = pm;
    }

    const normAss = (v) => String(v || '').trim().replace(/\s+/g, ' ').toLowerCase();
    const assuntoExpPorSessao = new Map();
    const brutos = [];
    const fila = [[raiz.sessao, 0]];
    while (fila.length) {
      const [atual, prof] = fila.shift();
      if (prof >= 3) continue;
      for (const f of filhasPorMae.get(atual) || []) {
        const tipo = tipoDe(f);
        if (prof > 0 && !TIPOS_DELEGACAO_ESTRUTURAL.has(tipo)) continue;
        if (visitados.has(f.sessao)) continue;
        visitados.add(f.sessao);
        const del = f.delegacao || {};
        const slug = del.slug || null;
        const papel = del.papel || papelPadraoSim(tipo);
        const estado = this.estadoDelegado(f);
        const atualizado = f.ultima_atividade || f.criada_em;
        const assExp = typeof del.assunto === 'string' ? normAss(del.assunto) : '';
        assuntoExpPorSessao.set(f.sessao, assExp);
        brutos.push({
          troca_id: del.troca_id || null,
          tipo,
          papel,
          sessao: f.sessao,
          slug,
          nome: del.nome || (slug ? `@${slug}` : f.agente),
          estado,
          superada: del.superada === true,
          parecer: del.parecer || '',
          assunto: del.assunto || tituloSessaoSim(f),
          modelo: f.modelo || '',
          agente: f.agente || '',
          nivel: prof + 1,
          criado_em: f.criada_em,
          fim_em: ['concluido', 'erro', 'parou'].includes(estado) ? atualizado : null,
          atualizado_em: atualizado,
        });
        if (TIPOS_DELEGACAO_ESTRUTURAL.has(tipo) && prof + 1 < 3) fila.push([f.sessao, prof + 1]);
      }
    }

    if (!mae && !brutos.length) return equipeVazia();

    // Superada automática (paridade): só `erro`, comparado por `criado_em`, exigindo
    // mesma sessão destino ou mesmo (slug não vazio, papel, delegacao.assunto explícito).
    for (const d of brutos) {
      if (d.superada || d.estado !== 'erro') continue;
      const tA = Date.parse(d.criado_em) || 0;
      const slA = d.slug ? String(d.slug).trim().toLowerCase() : '';
      const assA = assuntoExpPorSessao.get(d.sessao) || '';
      const superado = brutos.some((b) => {
        if (b.superada || b.estado === 'erro') return false;
        if ((Date.parse(b.criado_em) || 0) <= tA) return false;
        if (d.sessao && d.sessao === b.sessao) return true;
        if (!slA || !assA) return false;
        const slB = b.slug ? String(b.slug).trim().toLowerCase() : '';
        if (slB !== slA || b.papel !== d.papel) return false;
        return (assuntoExpPorSessao.get(b.sessao) || '') === assA;
      });
      if (superado) d.superada = true;
    }

    const cmp = (a, b) => (PRIORIDADE_EQUIPE[a.estado] ?? 4) - (PRIORIDADE_EQUIPE[b.estado] ?? 4)
      || (Date.parse(b.atualizado_em) || 0) - (Date.parse(a.atualizado_em) || 0)
      || a.nivel - b.nivel
      || String(a.slug || '').localeCompare(String(b.slug || ''));

    const ativos = brutos.filter((d) => !d.superada).sort(cmp);
    const superadas = brutos.filter((d) => d.superada).sort((a, b) => (Date.parse(b.atualizado_em) || 0) - (Date.parse(a.atualizado_em) || 0));

    const resumo = { total: 0, trabalhando: 0, enfileirados: 0, esperando: 0, concluidos: 0, parados: 0, erros: 0 };
    for (const d of ativos) {
      resumo.total++;
      if (d.estado === 'trabalhando') resumo.trabalhando++;
      else if (d.estado === 'enfileirado') resumo.enfileirados++;
      else if (d.estado === 'esperando') resumo.esperando++;
      else if (d.estado === 'concluido') resumo.concluidos++;
      else if (d.estado === 'erro') resumo.erros++;
      else resumo.parados++;
    }

    const delegados = [...ativos.slice(0, 16), ...superadas.slice(0, Math.max(0, 16 - ativos.length))];
    return { mae, delegados, resumo };
  }

  notificarEquipe(dono, sessaoId) {
    const vistos = new Set();
    let cur = this.sessoes.get(sessaoId);
    for (let i = 0; i <= 3 && cur && cur.dono === dono; i++) {
      if (vistos.has(cur.sessao)) break;
      vistos.add(cur.sessao);
      const eq = this.equipeDaSessao(cur);
      const env = {
        no: cur.no,
        seq: 0,
        epoca: 'ep-1',
        nome: 'equipe.atualizada',
        hora: agora(),
        dados: { sessao: cur.sessao, equipe: eq },
      };
      Object.defineProperty(env, 'visivelPara', { value: (p) => p === dono, enumerable: false });
      for (const fn of this.ouvintes) fn(env);
      cur = cur.sessao_mae ? this.sessoes.get(cur.sessao_mae) : null;
    }
  }

  /**
   * Aviso efêmero `conta.estado`, como o servidor manda a cada conversa aberta ligada à conta
   * (agentes_contas.rs, notificar_conta_estado_conversas): sem `evento_id`, sem `sessao` no
   * envelope (a conversa vai em `dados.sessao` e `dados.sessao_id`), só para o dono, sem
   * `url_verificacao` (TC10-24). O retrato da sessão não guarda nada disto: o estado durável é o
   * da conta (`contasEmVerificacao`), que a tela lê em GET /api/v1/sessoes/{s}/conta
   * (`conta.estado_conta`, em n3a-servidor.mjs). A conversa avisada fica ligada à conta, como no
   * servidor, que só avisa as conversas ligadas. O que vier a mais em `dados` segue só no aviso:
   * serve ao teste de fluxo hostil. `calado`: o estado durável muda e o aviso não sai (é o aviso que
   * se perde numa queda do fluxo, ou o `false` que o servidor não manda depois de conferir a conta).
   */
  avisarContaEstado(s, dados = {}, { calado = false } = {}) {
    const limpo = {
      perfil: typeof dados.perfil === 'string' ? dados.perfil : 'pessoal',
      provedor: typeof dados.provedor === 'string' ? dados.provedor : 'anthropic',
      verificacao_pendente: dados.verificacao_pendente === true,
      conta_id: typeof dados.conta_id === 'string' ? dados.conta_id : 'c-pessoal',
      host_verificacao: dados.verificacao_pendente === true && typeof dados.host_verificacao === 'string' ? dados.host_verificacao : null,
    };
    s.conta_id = limpo.conta_id;
    if (limpo.verificacao_pendente) this.contasEmVerificacao.add(limpo.conta_id);
    else this.contasEmVerificacao.delete(limpo.conta_id);
    const env = { nome: 'conta.estado', hora: agora(), dados: { ...dados, ...limpo, sessao: s.sessao, sessao_id: s.sessao } };
    Object.defineProperty(env, 'visivelPara', { value: (p) => p === s.dono, enumerable: false });
    if (!calado) for (const fn of this.ouvintes) fn(env);
    return env;
  }

  /**
   * Conta da conversa, na forma de GET /api/v1/sessoes/{sessao}/conta (agentes_rotas_extra.rs,
   * montar_conta_sessao_json). É o que a tela lê ao abrir a conversa para saber se a conta segue em
   * verificação. Conversa sem conta ligada responde `conta: null`, como o servidor sem linha em
   * agentes_contas_conversas; a ligada pelo aviso `conta.estado` traz o estado durável da conta.
   */
  contaDaSessao(s) {
    const id = typeof s.conta_id === 'string' ? s.conta_id : null;
    const ativa = !id || !this.contasEmVerificacao.has(id);
    const motivo_nao_troca = s.estado === 'rodando' || s.estado === 'esperando_permissao' ? 'em_turno' : s.estado === 'fechada' ? 'sessao_fechada' : null;
    return {
      ok: true,
      sessao: s.sessao,
      provedor: s.agente,
      conta: id ? { conta_id: id, apelido: id, tipo: 'assinatura', estado_conta: ativa ? 'ativa' : 'verificacao_pendente' } : null,
      conta_anterior: '',
      escolha: id ? 'manual' : 'padrao',
      pode_trocar: motivo_nao_troca === null,
      motivo_nao_troca,
      opcoes: id ? [{ conta_id: id, apelido: id, tipo: 'assinatura', escopo_conta: 'pessoal', selecionavel: ativa, motivo: ativa ? null : 'conta.indisponivel' }] : [],
      etag: `conta-${s.sessao}`,
    };
  }

  projecaoSessao(s) {
    return {
      sessao: s.sessao,
      no: s.no,
      titulo: s.titulo,
      agente: s.agente,
      perfil: s.perfil,
      pasta: s.pasta,
      estado: s.estado,
      interrompida: s.interrompida,
      modo: s.modo,
      modelo: s.modelo,
      esforco: s.esforco,
      contexto: s.contexto,
      itens_na_fila: s.fila.itens.length,
      permissoes_pendentes: this.pendentesDe(s.sessao).length,
      equipe: this.equipeDaSessao(s),
      ...(s.orq ? { orq: s.orq } : {}),
      ...(s.modo_herdado_de ? { modo_herdado_de: s.modo_herdado_de } : {}),
      criada_em: s.criada_em,
      ultima_atividade: s.ultima_atividade,
    };
  }

  /** Retrato de GET /api/v1/sessoes/{sessao} (api-v1 `Sessao`): permissoes_pendentes é a lista S-35. */
  detalheSessao(s) {
    return {
      ...this.projecaoSessao(s),
      anuncio: s.anuncio,
      comandos: s.comandos,
      config_imposta: s.config_imposta,
      dono_sessao: s.dono,
      fila: s.fila,
      permissoes_pendentes: this.pendentesDe(s.sessao),
      uso: s.uso || null,
      plano: s.plano || null,
      ultimo_evento_id: s.ultimo_evento_id,
    };
  }

  pendentesDe(sessao) {
    return [...this.permissoes.values()].filter((r) => r.aberta && (!sessao || r.p.sessao === sessao)).map((r) => r.p);
  }

  mudarEstado(s, estado, extra = {}) {
    if (s.estado === estado) return;
    this.publicar(s, 'sessao.estado', { estado, ...extra });
  }

  cancelarTimers(s) {
    for (const t of s.timers || []) clearTimeout(t);
    s.timers = [];
  }

  agendar(s, passos) {
    // passos: [[atrasoMs, fn], ...] cumulativos
    let t = 0;
    for (const [atraso, fn] of passos) {
      t += atraso;
      const h = setTimeout(() => {
        s.timers = s.timers.filter((x) => x !== h);
        fn();
      }, t);
      s.timers.push(h);
    }
  }

  /** Histórico pronto de um turno (fixture). */
  turnoConcluido(s, pedido, resposta) {
    const turno = id('t');
    this.publicar(s, 'turno.inicio', { turno, origem: 'pessoa', pedido: { texto: pedido, origem: 'pessoa' } }, { turno });
    this.publicar(s, 'mensagem.pedaco', { de: 'agente', texto: resposta, mensagem: 'm1' }, { turno });
    this.publicar(s, 'uso', { contexto_usado: 18200, janela: 200000 }, { turno });
    this.publicar(s, 'turno.fim', { turno, motivo: 'fim', tokens: { entrada: 15000, saida: 3200, total: 18200 } }, { turno });
  }

  // ---------- sessao.enviar / fila ----------
  enviar(s, texto, anexos, origem = 'pessoa') {
    const ocupada = !!s.turno;
    if (ocupada || s.fila.parada) {
      const item = { item: id('i'), posicao: s.fila.itens.length + 1, texto, origem, criado_em: agora() };
      if (anexos && anexos.length) item.anexos = anexos;
      s.fila.itens.push(item);
      this.publicarFila(s);
      return { situacao: 'na_fila', item: item.item, posicao: item.posicao, motivo_espera: s.fila.parada ? 'parada' : undefined };
    }
    const item = id('i');
    const turno = this.iniciarTurno(s, { texto, anexos, origem, item });
    return { situacao: 'entregue_agora', item, turno };
  }

  publicarFila(s) {
    s.fila.itens.forEach((it, i) => (it.posicao = i + 1));
    const dados = { parada: s.fila.parada, itens: s.fila.itens.map((x) => ({ ...x })) };
    if (s.fila.parada && s.fila.itens.length) dados.motivo_espera = 'parada';
    this.publicar(s, 'fila.mudou', dados);
  }

  andarFila(s) {
    if (s.turno || s.fila.parada || !s.fila.itens.length || s.estado === 'fechada') return;
    const it = s.fila.itens.shift();
    this.publicarFila(s);
    this.iniciarTurno(s, { texto: it.texto, anexos: it.anexos, origem: it.origem, item: it.item });
  }

  iniciarTurno(s, { texto, anexos, origem, item }) {
    const turno = id('t');
    s.turno = { turno, inicio: Date.now() };
    const ped = { texto, origem };
    if (anexos && anexos.length) ped.anexos = anexos;
    this.publicar(s, 'turno.inicio', { turno, origem, pedido: ped, item }, { turno });
    this.mudarEstado(s, 'rodando');
    const t = String(texto || '').toLowerCase();
    if (t.includes('demor')) this.roteiroDemorado(s, turno);
    else if (t.includes('xss')) this.roteiroXss(s, turno);
    else if (t.includes('ocult') || t.includes('m73')) this.roteiroM73(s, turno);
    else if (t.includes('permiss')) this.roteiroPermissao(s, turno, {});
    else this.roteiroPadrao(s, turno, texto);
    return turno;
  }

  fimTurno(s, turno, motivo = 'fim', tokens = { entrada: 12000, saida: 2400, total: 14400 }) {
    if (!s.turno || s.turno.turno !== turno) return;
    this.cancelarTimers(s);
    for (const r of this.permissoes.values()) {
      if (r.aberta && r.p.turno === turno) {
        clearTimeout(r.timerVence);
        this.publicar(s, 'permissao.encerrada', { pedido: r.p.pedido, motivo: 'turno_cancelado', quem: 'motor' }, { turno });
      }
    }
    this.publicar(s, 'turno.fim', { turno, motivo, tokens }, { turno });
    s.turno = null;
    this.mudarEstado(s, 'livre');
    setTimeout(() => this.andarFila(s), 30);
  }

  pedacos(s, turno, de, texto, n = 4, passo = 40, mensagem = 'm') {
    const partes = [];
    const tam = Math.ceil(texto.length / n);
    for (let i = 0; i < texto.length; i += tam) partes.push(texto.slice(i, i + tam));
    return partes.map((p) => [passo, () => this.publicar(s, 'mensagem.pedaco', { de, texto: p, mensagem }, { turno })]);
  }

  roteiroPadrao(s, turno, texto) {
    const chLer = id('c');
    const chEd = id('c');
    const chEx = id('c');
    const resposta = `Entendi: "${String(texto).slice(0, 80)}". Vou ler os arquivos, ajustar o código e rodar os testes.\n\n` +
      'Plano:\n- ler `src/login.rs`\n- corrigir a mensagem de erro\n- rodar `cargo test`\n\n```rust\nfn entrar() -> Resultado {\n    validar()?;\n}\n```\n\nMais detalhes em https://www.w3.org/TR/WCAG21/.';
    const saida = Array.from({ length: 30 }, (_, i) => `teste ${i + 1} ... ok`).join('\n') + '\n\nresultado: ok. 30 passaram; 0 falharam';
    this.saidas.set(chEx, { texto: saida, total_bytes: Buffer.byteLength(saida) });
    this.agendar(s, [
      ...this.pedacos(s, turno, 'raciocinio', 'Preciso primeiro entender a estrutura do módulo antes de editar.', 3, 30, 'r1'),
      [40, () => this.publicar(s, 'plano', { passos: [
        { conteudo: 'Ler o módulo', estado: 'em_andamento', prioridade: 'alta' },
        { conteudo: 'Corrigir a mensagem de erro', estado: 'pendente', prioridade: 'alta' },
        { conteudo: 'Rodar os testes', estado: 'pendente', prioridade: 'media' },
      ] }, { turno })],
      // TW-4: cadência confortável para o cursor .prosa.ativa ser observado (6 × 120 ms)
      ...this.pedacos(s, turno, 'agente', resposta, 6, 120, 'm1'),
      [40, () => this.publicar(s, 'ferramenta', { chamada: chLer, nome: 'Read', tipo: 'ler', titulo: 'Ler src/login.rs', estado: 'rodando', locais: [{ caminho: `${s.pasta}/src/login.rs`, linha: 12, fora_da_pasta: false }] }, { turno })],
      [60, () => this.publicar(s, 'ferramenta', { chamada: chLer, tipo: 'ler', titulo: 'Ler src/login.rs', estado: 'concluida', locais: [{ caminho: `${s.pasta}/src/login.rs`, linha: 12, fora_da_pasta: false }] }, { turno })],
      [40, () => this.publicar(s, 'plano', { passos: [
        { conteudo: 'Ler o módulo', estado: 'concluido', prioridade: 'alta' },
        { conteudo: 'Corrigir a mensagem de erro', estado: 'em_andamento', prioridade: 'alta' },
        { conteudo: 'Rodar os testes', estado: 'pendente', prioridade: 'media' },
      ] }, { turno })],
      [40, () => this.publicar(s, 'ferramenta', {
        chamada: chEd, nome: 'Edit', tipo: 'editar', titulo: 'Editar src/login.rs', estado: 'concluida',
        locais: [{ caminho: `${s.pasta}/src/login.rs`, fora_da_pasta: false }],
        conteudo: [{ tipo: 'mudanca', mudanca: {
          caminho: `${s.pasta}/src/login.rs`, tipo: 'texto', resumida: false, linhas_postas: 1, linhas_tiradas: 1,
          trechos: [{ antigo_inicio: 10, antigo_linhas: 4, novo_inicio: 10, novo_linhas: 4, linhas: [
            { op: 'contexto', texto: 'fn entrar(p: &Pedido) -> Resultado {', antiga: 10, nova: 10 },
            { op: 'contexto', texto: '    let conta = buscar(&p.pessoa);', antiga: 11, nova: 11 },
            { op: 'tirada', texto: '    if conta.is_none() { return erro("conta inexistente"); }', antiga: 12 },
            { op: 'posta', texto: '    if conta.is_none() { return erro_unico(); }', nova: 12 },
            { op: 'contexto', texto: '}', antiga: 13, nova: 13 },
          ] }],
        } }],
      }, { turno })],
      [40, () => this.publicar(s, 'ferramenta', { chamada: chEx, nome: 'Bash', tipo: 'executar', titulo: 'cargo test', estado: 'rodando', conteudo: [{ tipo: 'saida_comando', cauda: 'compilando…', total_bytes: 12, completa: false }] }, { turno })],
      [80, () => this.publicar(s, 'ferramenta', { chamada: chEx, nome: 'Bash', tipo: 'executar', titulo: 'cargo test', estado: 'concluida', conteudo: [{ tipo: 'saida_comando', cauda: saida.split('\n').slice(-6).join('\n'), total_bytes: Buffer.byteLength(saida), completa: false }] }, { turno })],
      [40, () => this.publicar(s, 'uso', { contexto_usado: 42000, janela: 200000, custo: { valor: '0.18', moeda: 'USD' }, modelo: s.modelo }, { turno })],
      [40, () => this.publicar(s, 'plano', { passos: [
        { conteudo: 'Ler o módulo', estado: 'concluido', prioridade: 'alta' },
        { conteudo: 'Corrigir a mensagem de erro', estado: 'concluido', prioridade: 'alta' },
        { conteudo: 'Rodar os testes', estado: 'concluido', prioridade: 'media' },
      ] }, { turno })],
      ...this.pedacos(s, turno, 'agente', 'Pronto: a mensagem de erro agora é única e os 30 testes passaram.', 2, 40, 'm2'),
      [60, () => this.fimTurno(s, turno, 'fim')],
    ]);
  }

  roteiroDemorado(s, turno) {
    let n = 0;
    const passo = () => {
      if (!s.turno || s.turno.turno !== turno) return;
      n++;
      this.publicar(s, 'mensagem.pedaco', { de: 'agente', texto: `Trabalhando… etapa ${n}. `, mensagem: 'longa' }, { turno });
      if (n < 400) this.agendar(s, [[300, passo]]);
      else this.fimTurno(s, turno, 'fim');
    };
    this.agendar(s, [[100, passo]]);
  }

  resumoDe(params) {
    const mac = createHmac('sha256', this.chaveResumo).update(Buffer.concat([Buffer.from('motor-contrato/resumo-permissao'), Buffer.from([0]), Buffer.from(params)])).digest();
    return `hmac-sha256:${b64url(mac)}`;
  }

  pedirPermissao(s, turno, opcoes = {}) {
    const pedido = id('p');
    const chamada = opcoes.chamada || id('c');
    const titulo = opcoes.titulo || `Escrever ${s.pasta}/NOTAS.md`;
    const caminhos = opcoes.caminhos || [{ caminho: `${s.pasta}/NOTAS.md`, fora_da_pasta: false }];
    const params = opcoes.params || JSON.stringify({ sessionId: s.sessao, toolCall: { toolCallId: chamada, title: titulo }, options: TIPOS_OPCAO });
    const venceS = Number.isFinite(opcoes.vence_s) ? opcoes.vence_s : 15 * 60;
    const dados = {
      pedido,
      turno,
      chamada,
      tipo_ferramenta: opcoes.tipo_ferramenta || 'editar',
      titulo,
      conteudo_cru: opcoes.conteudo_cru || params,
      resumo: this.resumoDe(params),
      caminhos,
      fora_da_pasta: caminhos.some((c) => c.fora_da_pasta),
      opcoes: opcoes.opcoes || [
        { opcao: 'allow_once', nome: 'Permitir uma vez', tipo: 'permitir_uma_vez' },
        { opcao: 'allow_always', nome: 'Permitir sempre', tipo: 'permitir_sempre' },
        { opcao: 'reject_once', nome: 'Negar uma vez', tipo: 'negar_uma_vez' },
        { opcao: 'reject_always', nome: 'Negar sempre', tipo: 'negar_sempre' },
      ],
      vence_em: new Date(Date.now() + venceS * 1000).toISOString(),
    };
    this.publicar(s, 'ferramenta', { chamada, nome: 'Write', tipo: 'editar', titulo, estado: 'pendente', locais: caminhos }, { turno, sinais_texto: opcoes.sinaisFerramenta });
    this.publicar(s, 'permissao.pedida', dados, { turno, sinais_texto: opcoes.sinais_texto, mascarado: opcoes.mascarado });
    this.mudarEstado(s, 'esperando_permissao');
    const reg = this.permissoes.get(pedido);
    reg.continuar = opcoes.continuar || ((permitiu) => this.continuarAposPermissao(s, turno, chamada, titulo, permitiu));
    reg.timerVence = setTimeout(() => {
      if (!reg.aberta) return;
      this.publicar(s, 'permissao.encerrada', { pedido, motivo: 'vencida', quem: 'motor' }, { turno });
      reg.continuar(false);
    }, venceS * 1000);
    return reg;
  }

  continuarAposPermissao(s, turno, chamada, titulo, permitiu) {
    if (!s.turno || s.turno.turno !== turno) return;
    this.mudarEstado(s, 'rodando');
    if (permitiu) {
      this.agendar(s, [
        [40, () => this.publicar(s, 'ferramenta', { chamada, nome: 'Write', tipo: 'editar', titulo, estado: 'concluida', conteudo: [{ tipo: 'mudanca', mudanca: { caminho: `${s.pasta}/NOTAS.md`, tipo: 'texto', arquivo_novo: true, resumida: false, linhas_postas: 2, linhas_tiradas: 0, trechos: [{ antigo_inicio: 0, antigo_linhas: 0, novo_inicio: 1, novo_linhas: 2, linhas: [{ op: 'posta', texto: '# Notas', nova: 1 }, { op: 'posta', texto: 'Arquivo criado com permissão.', nova: 2 }] }] } }] }, { turno })],
        ...this.pedacos(s, turno, 'agente', 'Feito: criei o arquivo NOTAS.md com a sua permissão.', 2, 40, 'm3'),
        [40, () => this.fimTurno(s, turno, 'fim')],
      ]);
    } else {
      this.agendar(s, [
        [40, () => this.publicar(s, 'ferramenta', { chamada, nome: 'Write', tipo: 'editar', titulo, estado: 'falhou' }, { turno })],
        ...this.pedacos(s, turno, 'agente', 'A ação foi negada; não alterei nada.', 2, 40, 'm3'),
        [40, () => this.fimTurno(s, turno, 'fim')],
      ]);
    }
  }

  roteiroPermissao(s, turno, opcoes) {
    this.agendar(s, [
      ...this.pedacos(s, turno, 'agente', 'Preciso criar um arquivo de notas na pasta.', 2, 30, 'm1'),
      [40, () => this.pedirPermissao(s, turno, opcoes)],
    ]);
  }

  roteiroXss(s, turno) {
    const x = '<script>window.__xss=1</script> <img src=x onerror=window.__xss=2> [link](javascript:alert(1)) [ok](https://exemplo.org/a)';
    const ch = id('c');
    this.agendar(s, [
      [30, () => this.publicar(s, 'mensagem.pedaco', { de: 'raciocinio', texto: x, mensagem: 'r' }, { turno })],
      [30, () => this.publicar(s, 'mensagem.pedaco', { de: 'agente', texto: `Texto com ${x}\n\n- item <b>negrito?</b>\n\n\`<script>alert(2)</script>\`\n\n[dados](data:text/html,<script>alert(3)</script>) [vb](vbscript:msgbox) [arq](file:///etc/passwd)`, mensagem: 'm' }, { turno })],
      [30, () => this.publicar(s, 'ferramenta', { chamada: ch, nome: 'Bash', tipo: 'executar', titulo: `echo ${x}`, estado: 'concluida', conteudo: [{ tipo: 'saida_comando', cauda: x, total_bytes: x.length, completa: true }, { tipo: 'texto', texto: x }] }, { turno })],
      [30, () => this.publicar(s, 'aviso', { tipo: 'agente', de: 'agente', texto: x }, { turno })],
      [30, () => this.pedirPermissao(s, turno, { titulo: `Rodar ${x}`, conteudo_cru: JSON.stringify({ cmd: x }), tipo_ferramenta: 'executar', caminhos: [{ caminho: `${s.pasta}/<img src=x onerror=window.__xss=3>`, fora_da_pasta: false }] })],
    ]);
  }

  roteiroM73(s, turno) {
    // U+061C, U+202E, U+200B, U+2060, U+0085 e U+E0001 (TW-6) + U+E0041 (CT-11)
    const oculto = 'ar\u061Cq\u202Euivo\u200B.t\u2060xt\u0085fim\u{E0001}\u{E0041}';
    const ch = id('c');
    this.agendar(s, [
      [30, () => this.publicar(s, 'ferramenta', { chamada: id('c'), nome: 'Read', tipo: 'ler', titulo: `Ler ${oculto}`, estado: 'concluida', locais: [{ caminho: `${s.pasta}/${oculto}`, fora_da_pasta: false }] }, { turno, sinais_texto: [{ campo: '/titulo', tipos: ['direcao', 'largura_zero', 'controle'] }, { campo: '/locais/0/caminho', tipos: ['direcao', 'largura_zero', 'controle'] }] })],
      [30, () => this.pedirPermissao(s, turno, {
        chamada: ch,
        titulo: `Apagar ${oculto}`,
        conteudo_cru: `{"cmd":"rm ${oculto}","token":"[mascarado:forma_de_segredo]"}`,
        tipo_ferramenta: 'apagar',
        caminhos: [{ caminho: `/etc/${oculto}`, fora_da_pasta: true }, { caminho: `${s.pasta}/ok.txt`, fora_da_pasta: false }],
        mascarado: true,
        sinais_texto: [
          { campo: '/titulo', tipos: ['direcao', 'largura_zero', 'controle'] },
          { campo: '/conteudo_cru', tipos: ['direcao', 'largura_zero', 'controle'] },
          { campo: '/caminhos/0/caminho', tipos: ['direcao', 'largura_zero', 'controle'] },
        ],
        sinaisFerramenta: [{ campo: '/titulo', tipos: ['direcao', 'largura_zero', 'controle'] }],
      })],
    ]);
  }

  parar(s) {
    if (!s.turno) {
      s.fila.parada = true;
      this.publicarFila(s);
      return { situacao: 'sem_turno', itens_na_fila: s.fila.itens.length };
    }
    const turno = s.turno.turno;
    s.fila.parada = true; // M-23
    this.cancelarTimers(s);
    for (const r of this.permissoes.values()) {
      if (r.aberta && r.p.turno === turno) {
        clearTimeout(r.timerVence);
        this.publicar(s, 'permissao.encerrada', { pedido: r.p.pedido, motivo: 'turno_cancelado', quem: 'motor' }, { turno });
      }
    }
    this.publicar(s, 'turno.fim', { turno, motivo: 'cancelado' }, { turno });
    s.turno = null;
    this.mudarEstado(s, 'livre');
    this.publicarFila(s);
    return { situacao: 'cancelado', turno, itens_na_fila: s.fila.itens.length };
  }

  soltar(s) {
    s.fila.parada = false;
    this.publicarFila(s);
    if (s.estado === 'erro') this.mudarEstado(s, 'livre');
    setTimeout(() => this.andarFila(s), 20);
    return { situacao: 'andando', itens: s.fila.itens.length };
  }

  fechar(s) {
    if (s.turno) this.parar(s);
    this.cancelarTimers(s);
    this.mudarEstado(s, 'fechada');
    return { situacao: 'fechada' };
  }

  /** permissao.responder (S-24): ordem de conferência da tabela do contrato §4.5. */
  responder(pessoa, nome, pedido, corpo) {
    const r = this.permissoes.get(pedido);
    if (!r) return { situacao: 'sem_efeito', motivo: 'nao_encontrado' };
    if (corpo.sessao !== r.p.sessao) return { situacao: 'sem_efeito', motivo: 'sessao_diferente' };
    if (corpo.turno !== r.p.turno) return { situacao: 'sem_efeito', motivo: 'turno_diferente' };
    const a = Buffer.from(String(corpo.resumo));
    const b = Buffer.from(String(r.p.resumo));
    if (a.length !== b.length || !timingSafeEqual(a, b)) return { situacao: 'sem_efeito', motivo: 'resumo_diferente' };
    if (!r.aberta) return { situacao: 'sem_efeito', motivo: r.respondida ? 'ja_respondida' : r.motivoFim || 'vencida' };
    if (this.forcarSemEfeito) {
      const m = this.forcarSemEfeito;
      this.forcarSemEfeito = null;
      return { situacao: 'sem_efeito', motivo: m };
    }
    const op = (r.p.opcoes || []).find((o) => o.opcao === corpo.opcao);
    if (!op) return { situacao: 'sem_efeito', motivo: 'opcao_invalida' };
    const s = this.sessoes.get(r.p.sessao);
    const no = s && this.nos.get(s.no);
    const pol = no && no.ultimo_estado && no.ultimo_estado.politica;
    if (op.tipo === 'permitir_sempre' && pol && pol.permitir_sempre_proibido) return { situacao: 'sem_efeito', motivo: 'permitir_sempre_proibido' };
    r.aberta = false;
    r.respondida = true;
    clearTimeout(r.timerVence);
    this.publicar(s, 'permissao.encerrada', { pedido, motivo: 'respondida', opcao: op.opcao, tipo_opcao: op.tipo, quem: { pessoa, nome } }, { turno: r.p.turno });
    setTimeout(() => r.continuar && r.continuar(op.tipo.startsWith('permitir')), 20);
    return { situacao: 'aceita' };
  }

  // ---------- Pareamento (S-12..S-14) ----------
  gerarCodigo(criador) {
    const alfa = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    const b = randomBytes(12);
    let c = '';
    for (let i = 0; i < 12; i++) c += alfa[b[i] % alfa.length];
    const codigo = `${c.slice(0, 4)}-${c.slice(4, 8)}-${c.slice(8)}`;
    const expira_em = new Date(Date.now() + 10 * 60 * 1000).toISOString();
    this.codigos.set(codigo, { criador, expira_em, usado: false });
    return { codigo, expira_em };
  }

  tentativa(codigo, maquina = 'maquina-nova', usuario = 'dev') {
    const c = this.codigos.get(codigo);
    if (!c || c.usado || Date.parse(c.expira_em) < Date.now()) return null;
    if ([...this.pareamentos.values()].some((t) => t.codigo === codigo)) return null;
    const chave = randomBytes(32);
    const hex = createHash('sha256').update(chave).digest('hex').slice(0, 32);
    const t = { id: id('par'), codigo, criador: c.criador, maquina, usuario, impressao_digital: hex.match(/.{4}/g).join(' '), expira_em: c.expira_em };
    this.pareamentos.set(t.id, t);
    this.publicar(null, 'pareamento.aguardando_confirmacao', { id: t.id }, { no: null, visivelPara: (p, papel) => p === t.criador || papel === 'administrador' });
    return t;
  }

  confirmar(t, impressao) {
    const a = Buffer.from(String(impressao));
    const b = Buffer.from(t.impressao_digital);
    if (a.length !== b.length || !timingSafeEqual(a, b)) return false;
    const c = this.codigos.get(t.codigo);
    if (c) c.usado = true;
    this.pareamentos.delete(t.id);
    const no = id('no');
    this.addNo({ no, maquina: t.maquina, dono: t.criador, autorizados: [], estado_conexao: 'conectado', versao_motor: '1.4.0', ultimo_estado: noEstadoPadrao({ sessoes_abertas: 0 }) });
    this.publicar(null, 'pareamento.confirmado', { id: t.id, no }, { no, visivelPara: (p, papel) => p === t.criador || papel === 'administrador' });
    return no;
  }

  recusar(t) {
    this.pareamentos.delete(t.id);
    this.publicar(null, 'pareamento.recusado', { id: t.id }, { no: null, visivelPara: (p, papel) => p === t.criador || papel === 'administrador' });
  }

  mudarConexao(noId, estado_conexao) {
    const n = this.nos.get(noId);
    if (!n) return;
    n.estado_conexao = estado_conexao;
    n.ultimo_sinal_em = agora();
    this.publicar(null, 'no.conexao', { no: noId, estado_conexao }, { no: noId, visivelPara: (p, papel) => p === n.dono || n.autorizados.includes(p) || papel === 'administrador' });
  }

  // ---------- Cenários para testes ----------
  historico(s, total = 2000) {
    let n = 0;
    while (n < total) {
      const turno = id('t');
      this.publicar(s, 'turno.inicio', { turno, origem: 'pessoa', pedido: { texto: `Pedido número ${n + 1}`, origem: 'pessoa' } }, { turno });
      n++;
      // TW-15: os 6 pedaços são da MESMA mensagem do turno (um único .turno-agente)
      const mensagem = `m-${turno}`;
      for (let k = 0; k < 6 && n < total; k++, n++) this.publicar(s, 'mensagem.pedaco', { de: 'agente', texto: `Parte ${k + 1} da resposta ${n}. `, mensagem }, { turno });
      if (n < total) {
        this.publicar(s, 'ferramenta', { chamada: id('c'), tipo: 'ler', titulo: `Ler arquivo ${n}`, estado: 'concluida', locais: [{ caminho: `${s.pasta}/a${n}.txt`, fora_da_pasta: false }] }, { turno });
        n++;
      }
      if (n < total) {
        this.publicar(s, 'turno.fim', { turno, motivo: 'fim', tokens: { total: 100 } }, { turno });
        n++;
      }
    }
  }
}
