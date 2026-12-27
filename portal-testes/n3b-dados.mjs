// Dados de exemplo N3-B para os prints (page.route sobre o servidor simulado). Só leitura e
// respostas de sucesso às rotas que faltam (ROTAS-FALTANDO-N3B.md), no formato proposto lá.

const H = 3600000;
const agora = Date.now();

const FUNCS = [
  { id: 1, slug: 'dev', nome: 'Dev', cargo: 'Engenheiro do núcleo', setor_id: 1, startup_id: 1, papel: 'executor', especialidade: 'codigo', harness: 'claude', modelo: 'opus', esforco: 'alto', conversas_abertas: 2, aparencia: { cor: 'azul', olhos: 'redondos', acessorio: 'oculos' } },
  { id: 2, slug: 'ops', nome: 'Ops', cargo: 'Operação e deploy', setor_id: 2, startup_id: 1, papel: 'executor', especialidade: 'operacao', harness: 'codex', modelo: 'gpt-5', conversas_abertas: 1 },
  { id: 3, slug: 'curadora', nome: 'Curadora', cargo: 'Curadoria da Wiki', setor_id: 3, startup_id: 2, especialidade: 'texto', harness: 'claude', modelo: 'sonnet', conversas_abertas: 0, aparencia: { cor: 'verde', olhos: 'sono', acessorio: 'chapeu' } },
  { id: 4, slug: 'coordenador', nome: 'Coordenador', cargo: 'Coordena a fila', setor_id: 1, startup_id: 1, papel: 'coordenador', especialidade: 'coordenacao', harness: 'claude', modelo: 'opus', conversas_abertas: 3 },
];

export const EQUIPE = {
  config: { perfilBenchmark: 'desempenho', trocaNoLimite: true },
  catalogoModelos: [{ harness: 'claude', modelo: 'opus', nome: 'Opus' }, { harness: 'claude', modelo: 'sonnet', nome: 'Sonnet' }, { harness: 'codex', modelo: 'gpt-5', nome: 'GPT-5' }],
  propostasPendentes: 1,
  startups: [{ id: 1, slug: 'nucleo', nome: 'Núcleo', descricao: 'Orquestrador em Rust', cwdPadrao: 'projetos/orquestrador-nucleo', repos: ['orquestrador-nucleo'], regras: 'Sem deploy sem ordem.' }, { id: 2, slug: 'conteudo', nome: 'Conteúdo', descricao: 'Wiki e posts' }],
  setores: [{ id: 1, slug: 'eng', nome: 'Engenharia', startupId: 1 }, { id: 2, slug: 'ops', nome: 'Operação', startupId: 1 }, { id: 3, slug: 'cur', nome: 'Curadoria', startupId: 2 }],
  funcionarios: FUNCS,
  benchmarks: [
    { especialidade: 'codigo', rotulo: 'Código', ranking: [{ harness: 'claude', modelo: 'opus', nome: 'Opus', score: 92, precoIn: 15, precoOut: 75, fixado: true }, { harness: 'codex', modelo: 'gpt-5', nome: 'GPT-5', score: 89, precoIn: 5, precoOut: 15 }], propostaModelo: null },
    { especialidade: 'texto', rotulo: 'Texto', ranking: [{ harness: 'claude', modelo: 'sonnet', nome: 'Sonnet', score: 85, precoIn: 3, precoOut: 15 }, { harness: 'claude', modelo: 'opus', nome: 'Opus', score: 88, precoIn: 15, precoOut: 75 }], propostaModelo: { harness: 'claude', modelo: 'opus', nome: 'Opus' } },
  ],
  memorias: [],
  disputas: [{ id: 5, titulo: 'Deploy só da main', atual: 'Deploy só com ordem e da main limpa.', nova: 'Deploy pode sair do ramo se o teste passar.', autor: 'ops' }],
  trocas: [
    { tipo: 'pedido', origemFuncionarioId: 4, destinoFuncionarioId: 1, destinoConversaId: 31, assunto: 'Revisar o diff do Subir', estado: 'aprovada', criadoEm: agora - H },
    { tipo: 'resposta', origemFuncionarioId: 1, destinoFuncionarioId: 4, destinoConversaId: 32, assunto: 'Revisão feita, 2 ajustes', estado: 'respondida', criadoEm: agora - 2 * H },
  ],
};

export const MEMORIAS = [
  { id: 1, escopo: 'global', tipo: 'regra', titulo: 'Deploy só com ordem do Leo', conteudo: 'Nenhum deploy sai sem a palavra "subir".', confianca: 'verificada', estado: 'ativa', usos: 12 },
  { id: 2, escopo: 'funcionario', escopoId: 1, tipo: 'fato', titulo: 'Testes do portal vão pela fila', conteudo: 'node --test só a fila de testes.', confianca: 'aprendida', estado: 'ativa', usos: 4 },
];

export const TAREFAS = {
  tarefas: [
    { id: 'n3b-telas', titulo: 'Telas N3-B do portal', status: 'em-andamento', prioridade: 2, owner: 'dev', conversa_id: 31, objetivo: 'Equipe, Agenda, Arquivos, Subir', proxima: 'Prints e testes', atualizada: agora - H / 2 },
    { id: 'ajuste-cota', titulo: 'Aprovar gasto extra no Telegram Ads', status: 'prontas', espera: true, pede: 'Passa do teto em US$ 12/dia', prioridade: 1, owner: 'ops', conversa_id: 33 },
    { id: 'wiki-fontes', titulo: 'Vincular fontes às regras da Wiki', status: 'prontas', prioridade: 4, owner: 'curadora' },
    { id: 'pc-video', titulo: 'Render do vídeo no PC', status: 'bloqueadas', prioridade: 3, onde: 'pc', bloqueio: { motivo: 'PC desligado' } },
    { id: 'limpar-wt', titulo: 'Limpar worktrees antigos', status: 'prontas', prioridade: 6 },
  ],
  concluidas: [{ id: 'n3a', titulo: 'Casca N3-A', status: 'concluidas', owner: 'dev', concluida: agora - 5 * H }],
  // Mudanças pedidas pela tela, como GET /api/orq/tarefas devolve (PedidoTarefaTela): uma esperando o executor.
  pedidos: [{ id: '5f2a9c0b1d3e4f60', acao: 'anotar', tarefa: 'limpar-wt', titulo: 'Limpar worktrees antigos', estado: 'pendente', erro: '', aviso: '', criado_em: agora - 600000, fim_em: null, item: null, resumo: 'mover pra concluídas', fazer: false, nome: 'Ana', minha: true, item_estado: null, pode_cancelar: true }],
  gasto_resumo: { tarefas_com_gasto: 2, sessoes: 4, total: { tokens_total: 182000, custo_micros: 820000, custo_usd: 0.82, origem_custo: 'estimado', turnos: 9 } },
};

export const AGENDADOS = {
  agendados: [
    { id: 41, texto: 'Conferir a latência do deploy do Bot', quando: agora + 2 * H, repetir: 0, de_agente: true, conversa_id: 31, estado: 'agendado' },
    { id: 42, texto: 'Resumo semanal de anúncios', quando: agora + 26 * H, repetir: 10080, estado: 'agendado' },
  ],
  disparos: [{ em: agora - 3 * H, texto: 'Ronda de segurança', desfecho: 'entregue', conversa_id: 30 }, { em: agora - 8 * H, texto: 'Backup do Securo', desfecho: 'erro' }],
};

export const ROTINAS = {
  rotinas: [
    { id: 'r-ronda', nome: 'Ronda de segurança', cron: '0 9 * * *', funcionario_slug: 'ops', avisar: 'quando-precisar', ligada: true, ultimo_estado: 'ok', proxima_em: agora + 10 * H, total_execucoes: 40 },
    { id: 'r-noar', nome: 'Conferir após subir', gatilho_evento: 'subir.no_ar', funcionario_slug: 'dev', avisar: 'so-erro', ligada: true, total_execucoes: 7 },
    { id: 'r-backup', nome: 'Backup do Securo', modo: 'script', comando: 'tar czf ~/backups/securo-$(date +%F).tgz servicos/securo/dados', cron: '30 3 * * *', ultimo_codigo: 0, ultima_em: agora - 20 * H, ligada: true },
    { id: 'r-limpa', nome: 'Limpar node_modules velhos', modo: 'script', comando: 'node scripts/limpar.mjs --dias 7', cron: '0 4 * * 1', ultimo_codigo: 2, falhas_seguidas: 1, ligada: false },
  ],
};

export const ENTREGAS = [
  { id: 801, estado: 'pronta', produto: 'bot-do-afiliado', repo: 'bot', branch: 'feat/cupom-lote', sha: '3f9a1c2d7e4b', muda: 'Cadastro de cupons em lote', testes: 'ok 412', revisao_estado: 'aprovada', risco: 'baixo', conversa_id: 31, autor: 'dev', arquivos: 7, linhas_mais: 182, linhas_menos: 40 },
  { id: 802, estado: 'pronta', produto: 'historico-de-precos', branch: 'fix/fusao', sha: '9c1e00aa3b11', muda: 'Corrige fusão de variações', testes: 'ok 96', revisao_estado: 'ajustes', risco: 'medio', conversa_id: 34, autor: 'ops', arquivos: 3, linhas_mais: 20, linhas_menos: 11 },
  { id: 803, estado: 'subindo', produto: 'bot-do-afiliado', branch: 'feat/vitrine', sha: '77aa00bb11cc', lote: 42, mandada_em: agora - 600000, conversa_id: 35 },
  { id: 804, estado: 'no_ar', produto: 'painel', sha: 'aa11bb22cc33', fim_em: agora - 4 * H, latencia: { '10m': 'aprovado', '75m': 'aprovado' } },
];

const DRIVE = {
  modo: 'pasta', pasta: '', pastas: [{ nome: 'relatorios', caminho: 'relatorios', itens: 4 }, { nome: 'marca', caminho: 'marca', itens: 12 }],
  arquivos: [
    { id: 1, nome: 'plano-n3.md', caminho: 'plano-n3.md', tamanho: 4200, tipo: 'text/markdown', versao: 3, atualizado_em: agora - H, por: { nome: 'Dev', funcionario: 'dev', via: 'agente' }, texto: true },
    { id: 2, nome: 'capa.png', caminho: 'capa.png', tamanho: 220000, tipo: 'image/png', versao: 1, atualizado_em: agora - 5 * H, por: { nome: 'Ana', funcionario: '', via: 'tela' }, texto: false },
    { id: 3, nome: 'backup.log', caminho: 'backup.log', tamanho: 900, tipo: 'text/plain', versao: 9, atualizado_em: agora - 20 * H, por: { nome: '', funcionario: '', via: 'script' }, texto: true },
    { id: 4, nome: 'vsl.mp4', caminho: 'vsl.mp4', tamanho: 18000000, tipo: 'video/mp4', versao: 1, atualizado_em: agora - 30 * H, por: { nome: 'Ops', funcionario: 'ops', via: 'agente' }, texto: false },
    { id: 5, nome: 'contrato.pdf', caminho: 'contrato.pdf', tamanho: 300000, tipo: 'application/pdf', versao: 2, atualizado_em: agora - 50 * H, por: { nome: 'Ana', funcionario: '', via: 'tela' }, texto: false },
  ],
  total: 7, lixeira: 3, uso: { bytes: 7.1e9, limite: 10e9, arquivos: 1240 }, ignorados: 0, ignorados_porque: '',
};

const WIKI = [
  { id: 1, slug: 'deploy', titulo: 'Deploy', tipo: 'regra', resumo: 'Como e quando sobe.', links: ['Latência', 'Preflight'], fontes: ['AGENTS.md'], atualizado_por: 'curadora', atualizado_em: agora - H },
  { id: 2, slug: 'latencia', titulo: 'Latência', tipo: 'referencia', resumo: 'Metas p50/p99 por produto.', links: ['Deploy'], fontes: [], atualizado_por: 'dev', atualizado_em: agora - 9 * H },
  { id: 3, slug: 'preflight', titulo: 'Preflight', tipo: 'decisao', resumo: 'Checagem antes de subir.', links: ['Deploy', 'Orçamento de banco'], fontes: ['scripts/deploy-preflight.mjs'] },
  { id: 4, slug: 'cupons', titulo: 'Cupons em lote', tipo: 'produto', resumo: 'Como o Bot cadastra cupons.', links: [], fontes: [] },
];
const GRAFO = { nos: WIKI.map((p) => ({ id: p.slug, titulo: p.titulo, tipo: p.tipo, grau: p.links.length + WIKI.filter((x) => x.links.includes(p.titulo)).length })), arestas: [{ origem: 'deploy', destino: 'latencia' }, { origem: 'deploy', destino: 'preflight' }, { origem: 'latencia', destino: 'deploy' }, { origem: 'preflight', destino: 'deploy' }] };

const LIMITES = {
  atualizado_em: agora - 120000,
  contas: [
    { provedor: 'claude', conta_id: 'c-pessoal', apelido: 'Claude pessoal', escopo: 'pessoal', estado_conta: 'ativa', grupos: [{ grupo_cota: 'padrao', uso_5h_pct: 62, volta_5h_em: agora + 2 * H, uso_semanal_pct: 81, volta_semanal_em: agora + 50 * H, livre: true }] },
    { provedor: 'antigravity', conta_id: 'ag-time', apelido: 'Antigravity do time', escopo: 'time', estado_conta: 'ativa', grupos: [{ grupo_cota: 'gemini', uso_5h_pct: 12, uso_semanal_pct: 30, livre: true }, { grupo_cota: 'claude-gpt', uso_5h_pct: 100, uso_semanal_pct: 97, livre: false, volta_efetiva_em: agora + 3 * H }] },
  ],
  resumo_por_grupo: [{ provedor: 'claude', grupo_cota: 'padrao', contas_total: 1, contas_livres: 1 }, { provedor: 'antigravity', grupo_cota: 'claude-gpt', contas_total: 1, contas_livres: 0 }],
  esperas_ativas_qtd: 1,
};

// : régua do % da semana 20x como vem do servidor ([gasto] semanal_20x_usd de produção).
const SEMANAL_20X = { usd: 2100, fonte: 'config', calibrado_em: null };

const CONSUMO = (u) => ({
  de: '2026-11-29', ate: '2026-12-05', agrupar: u.searchParams.get('agrupar') || 'modelo',
  total: { turnos: 410, sessoes: 38, tokens_entrada: 8200000, tokens_saida: 610000, tokens_cache_lida: 52000000, tokens_cache_gravada: 900000 },
  custos: [{ moeda: 'USD', custo_micros: 14200000 }],
  semanal_20x: SEMANAL_20X,
  linhas: [
    { chave: 'opus', turnos: 210, sessoes: 20, tokens_entrada: 5000000, tokens_saida: 400000, participacao_pct: 61.3 },
    { chave: 'sonnet', turnos: 150, sessoes: 14, tokens_entrada: 2800000, tokens_saida: 180000, participacao_pct: 33.8 },
    { chave: 'gpt-5', turnos: 50, sessoes: 4, tokens_entrada: 400000, tokens_saida: 30000, participacao_pct: 4.9 },
  ],
});

const GASTO = {
  total: { tokens_total: 9100000, custo_usd: 14.2, origem_custo: 'estimado', turnos: 410, semanal_20x: SEMANAL_20X },
  semanal_20x: SEMANAL_20X,
  por_modelo: [{ modelo: 'opus', tokens_total: 5400000, custo_usd: 11.1, origem_custo: 'estimado' }, { modelo: 'sonnet', tokens_total: 2980000, custo_usd: 2.9, origem_custo: 'estimado' }],
  por_pedido: [
    { sessao: '31', titulo: 'Telas N3-B', agente: 'claude', modelo: 'opus', gasto: { tokens_total: 3100000, custo_usd: 6.4, origem_custo: 'estimado', semanal_20x: SEMANAL_20X } },
    { sessao: '33', titulo: 'Anúncios da semana', agente: 'codex', modelo: 'gpt-5', gasto: { tokens_total: 420000, custo_usd: 0.9, origem_custo: 'informado', semanal_20x: SEMANAL_20X } },
  ],
};

const METRICAS = () => {
  const pontos = [];
  for (let i = 0; i < 7 * 24; i++) {
    const t = agora - (7 * 24 - i) * H;
    pontos.push({ em: t, cpu_pct: 25 + 20 * Math.sin(i / 5) + (i % 37 === 0 ? 50 : 0), ram_pct: 55 + 10 * Math.sin(i / 17), disco_pct: 61 + i * 0.02, rede_rx_bps: 200000 + 150000 * Math.sin(i / 3) ** 2, rede_tx_bps: 50000 });
  }
  return { janela: '7d', pontos };
};

const BUSCA = { resultados: [
  { tipo: 'conversa', id: '31', titulo: 'Telas N3-B', trecho: '…a margem do cartão no Kanban…', quando: agora - H },
  { tipo: 'wiki', id: 'latencia', titulo: 'Latência', trecho: 'margem de 10% no p99' },
  { tipo: 'memoria', id: '1', titulo: 'Margem por loja', trecho: 'Regra verificada' },
  { tipo: 'drive', id: '1', titulo: 'plano-n3.md', trecho: 'margem lateral zero' },
] };

/**
 * Leituras N3-B de exemplo que o servidor simulado não responde (ROTAS-FALTANDO-N3B.md §Subir), no formato de lá.
 * Também usadas pelo tw-playwright, que liga só estas (o resto deste arquivo é cenário dos prints).
 * Só entra aqui rota que existe em `api_v1::ROTAS`: fingir uma que o servidor não tem esconde o 404 da tela
 * (#106026, a fila de mudanças da Agenda); o `agenda-mudancas-fila.test.mjs` confere.
 */
export const LEITURAS_FALTANDO_N3B = {
  '/api/v1/subir/politica': {
    modo_automatico: 'desligada', subida_auto_em: null, sem_janela: false, revisao_cruzada: 'com_migracao',
    agente_release: true, agente_release_editavel: true, fiscal: true, fiscal_editavel: false, etag: 'p1',
  },
  '/api/v1/subir/sem-declaracao': { itens: [{ conversa_id: 36, titulo: 'Ajuste no checkout', pedido: 'pode subir isso aí' }] },
};

const corpo = (o) => ({ status: 200, contentType: 'application/json', body: JSON.stringify({ ok: true, ...o }) });

/** Liga as rotas de exemplo no contexto do Playwright. */
export async function rotear(ctx) {
  await ctx.route('**/api/**', async (route) => {
    const r = route.request();
    const u = new URL(r.url());
    const p = u.pathname;
    const m = r.method();
    if (m !== 'GET') {
      if (/^\/api\/v1\/(equipe|agenda|subir|drive|wiki)\//.test(p)) return route.fulfill(corpo({}));
      return route.continue();
    }
    if (p === '/api/orq/estado') {
      const res = await route.fetch();
      const j = await res.json().catch(() => ({}));
      j.entregas = ENTREGAS;
      j.contagens = { ...(j.contagens || {}), subir_pedem: 2 };
      return route.fulfill({ response: res, body: JSON.stringify(j) });
    }
    const mapa = {
      '/api/orq/equipe': EQUIPE,
      '/api/orq/memorias': { memorias: MEMORIAS },
      '/api/orq/tarefas': TAREFAS,
      '/api/orq/agendados': AGENDADOS,
      '/api/orq/rotinas-so': ROTINAS,
      '/api/orq/drive': u.searchParams.get('lixeira') ? { ...DRIVE, arquivos: DRIVE.arquivos.slice(2, 4) } : DRIVE,
      '/api/orq/wiki/projetos': { projetos: [{ slug: 'nucleo', nome: 'Núcleo' }] },
      '/api/orq/wiki/paginas': { paginas: WIKI },
      '/api/orq/wiki/grafo': { grafo: GRAFO },
      '/api/orq/wiki/revisoes': { revisoes: [{ id: 9, tipo: 'atualizar', titulo: 'Atualizar Deploy', detalhe: '- Deploy só da main\n+ Deploy só da main, de árvore limpa', paginas: ['Deploy'], origem: 'curadora', estado: 'aberta' }] },
      '/api/orq/wiki/checagem': { checagem: { problemas: [{ codigo: 'link_quebrado', caminho: 'preflight.md', mensagem: 'Liga para "Orçamento de banco", que não existe.' }, { codigo: 'sem_fontes', caminho: 'cupons.md', mensagem: 'Página sem fonte.' }] } },
      '/api/orq/wiki/fontes': { fontes: [{ id: 1, titulo: 'AGENTS.md', origem: 'arquivo', paginas: 3, lida_em: agora - 30 * H }] },
      '/api/orq/gasto': GASTO,
      '/api/v1/agentes/limites': LIMITES,
      ...LEITURAS_FALTANDO_N3B,
      '/api/v1/busca': BUSCA,
    };
    if (p === '/api/v1/config/agentes/consumo') return route.fulfill(corpo(CONSUMO(u)));
    if (/^\/api\/v1\/nos\/[^/]+\/metricas$/.test(p)) return route.fulfill(corpo(METRICAS()));
    if (/^\/api\/orq\/drive\/arquivo\/\d+\/versoes$/.test(p)) return route.fulfill(corpo({ versoes: [{ n: 3, tamanho: 4200, quando: agora - H, via: 'agente', funcionario: 'dev', conversa_id: 31, nota: 'ajuste' }, { n: 2, tamanho: 3900, quando: agora - 9 * H, via: 'tela', autor: 'Ana' }] }));
    if (mapa[p]) return route.fulfill(corpo(mapa[p]));
    return route.continue();
  });
}
