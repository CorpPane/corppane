// Gera docs/api-v1.schema.json (C-26). Uso: node esquema.mjs <saida>
import fs from 'node:fs';
const ref = (n) => ({ $ref: `#/components/schemas/${n}` });
const json = (s) => ({ content: { 'application/json': { schema: s } } });
const erro = { description: 'Erro no formato único S-44', ...json(ref('Erro')) };
const erros = (...c) => Object.fromEntries(c.map((x) => [String(x), erro]));
const idem = { name: 'Idempotency-Key', in: 'header', required: false, schema: { type: 'string', minLength: 1, maxLength: 256 } };
const p = (nome) => ({ name: nome, in: 'path', required: true, schema: { type: 'string' } });
const q = (nome, schema) => ({ name: nome, in: 'query', required: false, schema });
const ok = (s, d = 'OK') => ({ description: d, ...json(s) });
const aceito = { description: 'C-25: comando demorado, já recebido pelo nó', ...json(ref('EmAndamento')) };
const sse = { description: 'Fluxo SSE (C-21): id: <evento_id>, event: <nome>, data: <evento S-41>; keep-alive a cada 20 s; event: reconectar na contrapressão', content: { 'text/event-stream': { schema: { type: 'string' } } } };
const corpo = (s) => ({ required: true, ...json(s) });
const obj = (props, req = []) => ({ type: 'object', properties: props, required: req });
const str = { type: 'string' }, bool = { type: 'boolean' }, int = { type: 'integer', minimum: 0 }, any = {};
const resultado = obj({ ok: { const: true }, resultado: { type: 'object' }, repetida: bool }, ['ok', 'resultado']);
const comando = (sum, body, extra = {}) => ({ summary: sum, parameters: [idem, ...(extra.parameters || [])], ...(body ? { requestBody: corpo(body) } : {}), responses: { 200: ok(extra.r || resultado), 202: aceito, ...erros(400, 401, 403, 404, 409, 413, 429, 502, 503) } });

const paths = {
  '/api/v1/sessao-web/entrar': { post: { summary: 'C-11: entrada por senha (Origin obrigatório)', requestBody: corpo(obj({ pessoa: str, senha: { type: 'string', minLength: 12, maxLength: 128 } }, ['pessoa', 'senha'])), responses: { 200: { description: 'Sessão criada; Set-Cookie HttpOnly; SameSite=Strict; Path=/', ...json(ref('SessaoWebEntrada')) }, ...erros(400, 401, 403, 413, 429) } } },
  '/api/v1/sessao-web/atual': { get: { summary: 'C-12, C-16: identidade atual (cookie, Bearer ou proxy)', responses: { 200: ok(ref('SessaoWebAtual')), ...erros(401) } } },
  '/api/v1/sessao-web/sair': { post: { summary: 'C-13: revoga a sessão e derruba os fluxos dela', responses: { 200: ok(obj({ ok: { const: true } }, ['ok'])), ...erros(403) } } },
  '/api/v1/nos': { get: { summary: 'C-18: nós visíveis', responses: { 200: ok(obj({ ok: { const: true }, nos: { type: 'array', items: ref('No') } }, ['ok', 'nos'])), ...erros(401) } } },
  '/api/v1/nos/{no}/estado': { get: { summary: 'C-18, S-22: no.estado ao vivo (dono ou autorizados)', parameters: [p('no')], responses: { 200: ok(resultado), 202: aceito, ...erros(401, 403, 404, 409, 502, 503) } } },
  '/api/v1/nos/{no}/metricas': { get: { summary: 'Telemetria ao vivo e histórico de 7 dias do nó (Fatia 3, #2383)', parameters: [p('no'), q('janela', { type: 'string', enum: ['24h', '7d'], default: '7d', description: '24h ou 7d (padrão 7d)' })], responses: { 200: ok(obj({ ok: { const: true }, no: str, janela: str, atual: { type: ['object', 'null'] }, pontos: { type: 'array', items: { type: 'object' } } }, ['ok', 'no', 'janela', 'pontos'])), ...erros(400, 401, 403, 404, 409) } } },
  '/api/v1/nos/{no}/sondar': { post: comando('C-18, S-22: agente.sondar (dono ou autorizados)', obj({ agente: str }, ['agente']), { parameters: [p('no')] }) },
  '/api/v1/nos/{no}/logins-cli/github': { post: comando('Leo #5933: entra no GitHub do nó com um item do cofre (uso processo) e liga o git ao login do gh (dono do nó ou administrador). O token não passa pela rota', obj({ item: str }), { parameters: [p('no')], r: obj({ ok: { type: 'boolean' }, cli: str, feito: { type: 'boolean' }, estado: str, motivo: str, falha: str, conta: str }, ['ok', 'cli', 'feito']) }) },
  '/api/v1/nos/{no}/logins-cli/wrangler': { post: comando('Valida e grava CLOUDFLARE_API_TOKEN do cofre no nó para uso do wrangler nas sessões dos agentes (dono do nó ou administrador). O token não passa pela rota', obj({ item: str }), { parameters: [p('no')], r: obj({ ok: { type: 'boolean' }, cli: str, feito: { type: 'boolean' }, estado: str, motivo: str, falha: str, conta: str }, ['ok', 'cli', 'feito']) }) },
  '/api/v1/nos/{no}/logins-cli/conferir': { post: comando('Reconfere imediatamente os logins de CLI (github, wrangler) no nó e reconcilia avisos (dono do nó ou administrador)', obj({}), { parameters: [p('no')], r: obj({ ok: { type: 'boolean' }, logins_cli: obj({ conferido_em: { type: ['integer', 'null'] }, clis: { type: 'array' } }, ['clis']) }, ['ok', 'logins_cli']) }) },
  '/api/v1/nos/{no}/autorizados': { put: { summary: 'C-18, S-21: autorizados (dono ou administrador)', parameters: [p('no')], requestBody: corpo(obj({ autorizados: { type: 'array', items: str } }, ['autorizados'])), responses: { 200: ok(obj({ ok: { const: true }, autorizados: { type: 'array', items: str } }, ['ok', 'autorizados'])), ...erros(400, 401, 403, 404) } } },
  '/api/v1/nos/{no}/revogar': { post: { summary: 'C-18, S-19: revoga o nó (dono ou administrador)', parameters: [p('no')], responses: { 200: ok(obj({ ok: { const: true }, no: str, estado: { const: 'revogado' }, conexao_derrubada: bool }, ['ok', 'no', 'estado'])), ...erros(401, 403, 404) } } },
  '/api/v1/nos/pareamento': { post: { summary: 'C-18, S-12: código de pareamento de uso único', responses: { 200: ok(ref('CodigoPareamento')), ...erros(401, 403) } } },
  '/api/v1/nos/pareamentos': { get: { summary: 'C-18, S-13: tentativas aguardando confirmação', responses: { 200: ok(obj({ ok: { const: true }, pareamentos: { type: 'array', items: ref('Pareamento') } }, ['ok', 'pareamentos'])), ...erros(401) } } },
  '/api/v1/nos/pareamentos/{id}/confirmar': { post: { summary: 'C-18, S-14: confirma com a impressão digital exata', parameters: [p('id')], requestBody: corpo(obj({ impressao_digital: str }, ['impressao_digital'])), responses: { 200: ok(obj({ ok: { const: true }, no: str }, ['ok', 'no'])), ...erros(400, 401, 403, 404, 409) } } },
  '/api/v1/nos/pareamentos/{id}/recusar': { post: { summary: 'C-18: recusa a tentativa', parameters: [p('id')], responses: { 200: ok(obj({ ok: { const: true } }, ['ok'])), ...erros(401, 403, 404, 409) } } },
  '/api/v1/sessoes': {
    get: { summary: 'C-19: sessões de dono_sessao (projeção), em ordem (ultima_atividade, sessao) decrescente', parameters: [q('no', str), q('estado', { type: 'string', description: 'um ou mais estados separados por vírgula' }), q('agente', str), q('pasta', str), q('limite', { type: 'integer', minimum: 1, maximum: 200, default: 50 }), q('cursor', { type: 'string', description: 'opaco: proximo_cursor da página anterior (posição na ordem (ultima_atividade, sessao) decrescente)' })], responses: { 200: ok(obj({ ok: { const: true }, sessoes: { type: 'array', items: ref('ItemSessao') }, proximo_cursor: { type: ['string', 'null'] } }, ['ok', 'sessoes', 'proximo_cursor'])), ...erros(400, 401) } },
    post: comando('C-19: sessao.abrir', ref('AbrirSessao'), { r: obj({ ok: { const: true }, sessao: str, resultado: { type: 'object' }, repetida: bool }, ['ok', 'sessao', 'resultado']) }),
  },
  '/api/v1/sessoes/{sessao}': {
    get: { summary: 'C-19: retrato da sessão', parameters: [p('sessao')], responses: { 200: ok(obj({ ok: { const: true }, sessao: ref('Sessao') }, ['ok', 'sessao'])), ...erros(400, 401, 403, 404) } },
    patch: comando('C-22: sessao.definir (modo, modelo, esforco)', obj({ modo: { type: 'object' }, modelo: str, esforco: str }), { parameters: [p('sessao')] }),
  },
  '/api/v1/sessoes/{sessao}/eventos': { get: { summary: 'C-20: histórico (S-41)', parameters: [p('sessao'), q('desde_evento', int), q('limite', { type: 'integer', minimum: 1, maximum: 5000, default: 200 }), q('saida_de', str)], responses: { 200: ok(obj({ ok: { const: true }, eventos: { type: 'array', items: ref('Evento') }, mais: bool, ultimo_evento_id: int, saida: any }, ['ok', 'eventos', 'mais', 'ultimo_evento_id'])), ...erros(400, 401, 403, 404) } } },
  '/api/v1/sessoes/{sessao}/fluxo': { get: { summary: 'C-21: fluxo SSE de uma sessão', parameters: [p('sessao'), q('desde_evento', int), { name: 'Last-Event-ID', in: 'header', required: false, schema: int }], responses: { 200: sse, ...erros(400, 401, 403, 404, 429) } } },
  '/api/v1/sessoes/{sessao}/mensagens': { post: comando('C-22: sessao.enviar (S-8)', ref('Pedido'), { parameters: [p('sessao')] }) },
  '/api/v1/sessoes/{sessao}/parar': { post: comando('C-22: sessao.parar', null, { parameters: [p('sessao')] }) },
  '/api/v1/sessoes/{sessao}/fechar': { post: comando('C-22: sessao.fechar', null, { parameters: [p('sessao')] }) },
  '/api/v1/sessoes/{sessao}/fila': { get: { summary: 'C-23: fila', parameters: [p('sessao')], responses: { 200: ok(obj({ ok: { const: true }, parada: bool, motivo_espera: any, itens: { type: 'array', items: { type: 'object' } } }, ['ok', 'parada', 'itens'])), 202: aceito, ...erros(401, 403, 404, 502, 503) } } },
  '/api/v1/sessoes/{sessao}/fila/{item}': {
    patch: comando('C-23: fila.editar', obj({ texto: str }, ['texto']), { parameters: [p('sessao'), p('item')] }),
    delete: comando('C-23: fila.tirar', null, { parameters: [p('sessao'), p('item')] }),
  },
  '/api/v1/sessoes/{sessao}/fila/soltar': { post: comando('C-23: fila.soltar', null, { parameters: [p('sessao')] }) },
  '/api/v1/permissoes': { get: { summary: 'C-24: pendentes de dono_sessao, vencimento mais próximo primeiro', responses: { 200: ok(obj({ ok: { const: true }, permissoes: { type: 'array', items: ref('Permissao') } }, ['ok', 'permissoes'])), ...erros(401) } } },
  '/api/v1/permissoes/{pedido}/responder': { post: comando('C-24, S-24: responder', obj({ sessao: str, turno: str, resumo: str, opcao: str }, ['sessao', 'turno', 'resumo', 'opcao']), { parameters: [p('pedido')], r: ref('RespostaPermissao') }) },
  '/api/v1/fluxo': { get: { summary: 'C-21: fluxo SSE global (estado das sessões, permissões, nós; pareamento só ao criador ou administrador)', parameters: [q('desde_evento', int), { name: 'Last-Event-ID', in: 'header', required: false, schema: int }], responses: { 200: sse, ...erros(400, 401, 403, 429) } } },
  '/api/v1/mcp/tokens': {
    get: { summary: 'Lista tokens MCP externos do titular', responses: { 200: ok(obj({ ok: { const: true }, endpoint: str, tokens: { type: 'array', items: { type: 'object' } } }, ['ok', 'endpoint', 'tokens'])), ...erros(401, 403, 503) } },
    post: { summary: 'Cria token MCP externo', parameters: [{ name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }], requestBody: corpo(obj({ nome: str, area_id: str, escopos: { type: 'array', items: str }, expira_em: int, desafio_id: str }, ['nome', 'escopos'])), responses: { 201: ok(obj({ ok: { const: true }, token: str, registro: { type: 'object' } }, ['ok', 'token', 'registro'])), ...erros(400, 401, 403, 404, 409, 503) } },
  },
  '/api/v1/mcp/tokens/{id}/revogar': {
    post: { summary: 'Revoga token MCP externo', parameters: [p('id'), { name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }], responses: { 200: ok(obj({ ok: { const: true }, id: str, revogado_em: int, ja_revogado: bool }, ['ok', 'id', 'revogado_em'])), ...erros(400, 401, 403, 404, 503) } },
  },
  '/api/v1/conexoes/proxies': {
    get: { summary: 'Lista proxies conectados, provedores, resumo, saídas nativas e túneis ativos', responses: { 200: ok(obj({ ok: { const: true }, proxies: { type: 'array', items: { type: 'object' } }, provedores: { type: 'array', items: { type: 'object' } }, resumo: { type: 'object' }, warp: { type: 'object' }, nos_proxy: { type: 'array' }, tuneis_ativos: { type: 'array' }, usos_recentes: { type: 'array' } }, ['ok', 'proxies', 'resumo'])), ...erros(401, 403, 503) } },
    post: { summary: 'Adiciona um proxy conectado', parameters: [{ name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }, { name: 'Idempotency-Key', in: 'header', required: true, schema: str }], requestBody: corpo(obj({ nome: str, slug: str, protocolo: str, host: str, porta: int, url_atalho: str, usuario: str, senha: str, origem: str, regiao: str, pais: str, notas: str, habilitado: bool, permitir_agentes: bool, padrao: bool, testar_agora: bool }, ['nome'])), responses: { 201: ok(obj({ ok: { const: true }, proxy: { type: 'object' }, sonda: any }, ['ok', 'proxy'])), ...erros(400, 401, 403, 409, 503) } },
  },
  '/api/v1/conexoes/proxies/exportar': {
    post: { summary: 'Exporta proxies conectados em lote (txt, csv, json ou env), opcionalmente com senhas para admin', parameters: [{ name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }], requestBody: { required: false, ...json(obj({ ids: { type: 'array', items: str }, formato: str, protocolo: str, incluir_senhas: bool, apenas_habilitados: bool, apenas_conectados: bool }, [])) }, responses: { 200: ok(obj({ ok: { const: true }, formato: str, protocolo: str, inclui_senhas: bool, total: int, nome_arquivo: str, mime: str, conteudo: str }, ['ok', 'formato', 'total', 'nome_arquivo', 'conteudo'])), ...erros(400, 401, 403, 503) } },
  },
  '/api/v1/conexoes/proxies/testar-todos': {
    post: { summary: 'Executa sonda em todos os proxies habilitados', parameters: [{ name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }], responses: { 200: ok(obj({ ok: { const: true }, resultados: { type: 'array' }, resumo: { type: 'object' } }, ['ok', 'resultados', 'resumo'])), ...erros(400, 401, 403, 503) } },
  },
  '/api/v1/conexoes/proxies/provedores': {
    get: { summary: 'Lista provedores de proxy conectados e metadados de chaves do Cofre', responses: { 200: ok(obj({ ok: { const: true }, provedores: { type: 'array', items: { type: 'object' } }, provedores_suportados: { type: 'array', items: { type: 'object' } }, chaves_cofre: { type: 'array', items: { type: 'object' } } }, ['ok', 'provedores', 'chaves_cofre'])), ...erros(401, 403, 503) } },
    post: { summary: 'Conecta um provedor de proxy (ex.: Proxy-Seller) vinculando chave no Cofre', parameters: [{ name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }, { name: 'Idempotency-Key', in: 'header', required: true, schema: str }], requestBody: corpo(obj({ provedor: str, nome: str, chave_cofre_id: str, chave_cofre_nome: str, api_key: str, cofre_destino_id: str, protocolo_padrao: str, tipos: { type: 'array', items: str }, permitir_agentes_padrao: bool, desligar_ausentes: bool, sincronizar_agora: bool, testar_apos: bool }, ['nome'])), responses: { 201: ok(obj({ ok: { const: true }, provedor: { type: 'object' }, sync: any, sync_erro: any }, ['ok', 'provedor'])), ...erros(400, 401, 403, 409, 422, 502, 503) } },
  },
  '/api/v1/conexoes/proxies/provedores/{id}': {
    patch: { summary: 'Atualiza configuração ou chave no Cofre de um provedor de proxy', parameters: [p('id'), { name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }], requestBody: corpo(obj({ nome: str, chave_cofre_id: str, chave_cofre_nome: str, api_key: str, cofre_destino_id: str, protocolo_padrao: str, tipos: { type: 'array', items: str }, permitir_agentes_padrao: bool, desligar_ausentes: bool, habilitado: bool }, [])), responses: { 200: ok(obj({ ok: { const: true }, provedor: { type: 'object' } }, ['ok', 'provedor'])), ...erros(400, 401, 403, 404, 422, 503) } },
    delete: { summary: 'Remove conexão de provedor de proxy', parameters: [p('id'), q('remover_proxies', bool), { name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }], responses: { 200: ok(obj({ ok: { const: true }, id: str, proxies_removidos: int }, ['ok', 'id'])), ...erros(400, 401, 403, 404, 503) } },
  },
  '/api/v1/conexoes/proxies/provedores/{id}/sincronizar': {
    post: { summary: 'Sincroniza proxies ativos do provedor externo via API usando chave do Cofre', parameters: [p('id'), { name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }], requestBody: { required: false, ...json(obj({ testar_apos: bool }, [])) }, responses: { 200: ok(obj({ ok: { const: true }, provedor: { type: 'object' }, sync: { type: 'object' } }, ['ok', 'provedor', 'sync'])), ...erros(400, 401, 403, 404, 422, 502, 503) } },
  },
  '/api/v1/conexoes/proxies/{id}': {
    patch: { summary: 'Atualiza configuração ou estado de um proxy', parameters: [p('id'), { name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }], requestBody: corpo(obj({ nome: str, protocolo: str, host: str, porta: int, usuario: str, senha: str, limpar_senha: bool, origem: str, regiao: str, pais: str, notas: str, habilitado: bool, permitir_agentes: bool, padrao: bool }, [])), responses: { 200: ok(obj({ ok: { const: true }, proxy: { type: 'object' } }, ['ok', 'proxy'])), ...erros(400, 401, 403, 404, 503) } },
    delete: { summary: 'Remove proxy conectado', parameters: [p('id'), { name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }], responses: { 200: ok(obj({ ok: { const: true }, id: str }, ['ok', 'id'])), ...erros(400, 401, 403, 404, 503) } },
  },
  '/api/v1/conexoes/proxies/{id}/credenciais': {
    post: { summary: 'Revela dados completos de conexão e formatos prontos para copiar de um proxy (somente admin)', parameters: [p('id'), { name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }], responses: { 200: ok(obj({ ok: { const: true }, proxy: { type: 'object' } }, ['ok', 'proxy'])), ...erros(400, 401, 403, 404, 503) } },
  },
  '/api/v1/conexoes/proxies/{id}/testar': {
    post: { summary: 'Executa sonda de saúde e IP de saída em um proxy', parameters: [p('id'), { name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }], responses: { 200: ok(obj({ ok: { const: true }, resultado: { type: 'object' }, proxy: { type: 'object' } }, ['ok', 'resultado', 'proxy'])), ...erros(400, 401, 403, 404, 503) } },
  },
  '/api/v1/conexoes/proxies/tuneis/{tunel_id}': {
    delete: { summary: 'Encerra túnel loopback ativo de proxy', parameters: [p('tunel_id'), { name: 'X-Nucleo-Acao', in: 'header', required: true, schema: { type: 'string', const: '1' } }], responses: { 200: ok(obj({ ok: { const: true }, tunel_id: str }, ['ok', 'tunel_id'])), ...erros(400, 401, 403, 404, 503) } },
  },
};
const schemas = {
  Erro: obj({ ok: { const: false }, erro: obj({ codigo: str, mensagem: str, pode_repetir: bool, regra: any, detalhes: any }, ['codigo', 'mensagem', 'pode_repetir']) }, ['ok', 'erro']),
  EmAndamento: obj({ ok: { const: true }, em_andamento: { const: true }, chave: str }, ['ok', 'em_andamento', 'chave']),
  SessaoWebEntrada: obj({ ok: { const: true }, pessoa: str, nome: str, papel: { enum: ['administrador', 'usuario'] }, versao_ativos: str }, ['ok', 'pessoa', 'nome', 'papel', 'versao_ativos']),
  SessaoWebAtual: obj({ ok: { const: true }, autenticado: { const: true }, pessoa: str, nome: str, papel: { enum: ['administrador', 'usuario'] }, tipo_ator: { enum: ['pessoa', 'servico'] }, modo_auth: { enum: ['cookie', 'bearer', 'proxy'] }, versao_ativos: str }, ['ok', 'autenticado', 'pessoa', 'nome', 'papel', 'modo_auth', 'versao_ativos']),
  No: obj({ no: str, maquina: str, usuario: str, dono: str, autorizados: { type: 'array', items: str }, estado: str, estado_conexao: { enum: ['conectado', 'desconectado', 'revogado', 'versao_incompativel'] }, versao_motor: { type: ['string', 'null'] }, ultimo_sinal_em: { type: ['string', 'null'] }, ultimo_estado: { type: ['object', 'null'], description: 'S-22: só para dono ou autorizados' }, impressao_digital: str }, ['no', 'maquina', 'dono', 'estado_conexao', 'versao_motor', 'ultimo_sinal_em', 'ultimo_estado']),
  CodigoPareamento: obj({ ok: { const: true }, codigo: str, expira_em: str, endereco: str, comando: str }, ['ok', 'codigo', 'expira_em', 'endereco', 'comando']),
  Pareamento: obj({ id: str, maquina: str, usuario: str, impressao_digital: str, expira_em: str, criador: str, criada_em: str, versao_motor: str }, ['id', 'maquina', 'usuario', 'impressao_digital', 'expira_em']),
  Pedido: obj({ texto: str, anexos: { type: 'array' }, modo: { type: 'object' }, origem: { enum: ['pessoa', 'aplicativo', 'colega', 'rotina'], description: 'S-8: com tipo_ator pessoa é fixada em pessoa; com servico, pessoa é 403' } }, ['texto']),
  AbrirSessao: obj({ no: str, agente: str, perfil: str, pasta: str, modo: { type: 'object' }, modelo: str, esforco: str, instrucoes: str, servidores_ferramentas: { type: 'array' }, primeiro_pedido: ref('Pedido'), reserva: any }, ['agente', 'perfil', 'pasta', 'modo']),
  ItemSessao: obj({ sessao: str, no: str, titulo: any, agente: str, perfil: str, pasta: str, estado: str, interrompida: bool, modo: any, modelo: any, esforco: any, contexto: any, itens_na_fila: int, permissoes_pendentes: int, criada_em: str, ultima_atividade: str }, ['sessao', 'no', 'titulo', 'agente', 'perfil', 'pasta', 'estado', 'interrompida', 'modo', 'modelo', 'esforco', 'contexto', 'itens_na_fila', 'permissoes_pendentes', 'criada_em', 'ultima_atividade']),
  Sessao: { type: 'object', properties: { sessao: str, no: str, dono_sessao: str, estado: str, fila: any, permissoes_pendentes: { type: 'array', items: ref('Permissao') }, ultimo_evento_id: int }, required: ['sessao', 'no', 'estado', 'permissoes_pendentes', 'ultimo_evento_id'] },
  Evento: obj({ evento_id: int, no: str, seq: int, epoca: str, nome: str, sessao: str, turno: any, hora: str, sinais_texto: any, mascarado: any, dados: any }, ['evento_id', 'no', 'seq', 'epoca', 'nome', 'hora', 'dados']),
  Permissao: obj(Object.fromEntries(['pedido', 'sessao', 'no', 'turno', 'chamada', 'tipo_ferramenta', 'titulo', 'conteudo_cru', 'resumo', 'caminhos', 'fora_da_pasta', 'opcoes', 'vence_em', 'sinais_texto', 'mascarado'].map((k) => [k, any])), ['pedido', 'sessao', 'no', 'turno', 'chamada', 'tipo_ferramenta', 'titulo', 'conteudo_cru', 'resumo', 'caminhos', 'fora_da_pasta', 'opcoes', 'vence_em', 'sinais_texto', 'mascarado']),
  RespostaPermissao: obj({ ok: { const: true }, situacao: { enum: ['aceita', 'sem_efeito'] }, motivo: str, repetida: bool }, ['ok', 'situacao']),
};
const doc = {
  openapi: '3.1.0',
  info: { title: 'Contrato HTTP/SSE /api/v1 (Caderno 2 v1.1)', version: '1.1.0', description: 'Rotas e corpos de /api/v1/*. Toda resposta tem Cache-Control: no-store, X-Content-Type-Options: nosniff e X-Versao-Ativos (C-9). Autenticação: cookie de sessão de navegador, Authorization: Bearer ou proxy confiável local (S-5). Conferido contra o servidor em crates/servico/tests/casca.rs (C-26).' },
  components: { securitySchemes: { cookie: { type: 'apiKey', in: 'cookie', name: 'motor_web' }, bearer: { type: 'http', scheme: 'bearer' } }, schemas },
  security: [{ cookie: [] }, { bearer: [] }],
  paths,
};
fs.writeFileSync(process.argv[2], JSON.stringify(doc, null, 2) + '\n');
