// Loja simulada de Ideias, Rotinas Prontas e Brainstorming (CONTRATO.md §4).
// Usada pelo servidor-simulado/servidor.mjs para testes de contrato, unidade e Playwright.

import { readFileSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { randomBytes } from 'node:crypto';

const AQUI = dirname(fileURLToPath(import.meta.url));
const FIXTURE = JSON.parse(readFileSync(join(AQUI, 'ideias-fabrica-fixture.json'), 'utf8'));

const RE_OCULTOS = /[\u061c\u200b-\u200f\u202a-\u202e\u2060\u2066-\u2069\ufeff]/;
const ICONES_VALIDOS = new Set([
  'alvo', 'caixa-entrada', 'calendario', 'cifrao', 'doc', 'equipe', 'escudo',
  'grafico', 'lua', 'lupa', 'mala', 'microfone', 'raio', 'relogio', 'sacola', 'centelha',
]);
const TIPOS_VALIDOS = new Set(['pedido', 'agendamento', 'rotina']);
const ESFERAS_VALIDAS = new Set(['empresa', 'pessoal']);
const RE_VAR_NOME = /^[a-z_][a-z0-9_]{0,39}$/;
const CATS_POR_ESFERA = new Map([
  ['empresa', new Set(FIXTURE.categorias.filter((c) => c.esfera === 'empresa').map((c) => c.id))],
  ['pessoal', new Set(FIXTURE.categorias.filter((c) => c.esfera === 'pessoal').map((c) => c.id))],
]);
const CONECTORES_ATIVOS_SIM = new Set(['email', 'arquivos', 'drive', 'wiki', 'whatsapp', 'financeiro', 'site', 'navegador', 'stripe']);

function slugDe(s) {
  return String(s || '')
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-+|-+$/g, '')
    .slice(0, 48) || 'ideia';
}

function temOculto(it) {
  const txt = [
    it.titulo, it.descricao, it.como_funciona, it.corpo_prompt, it.motivo_personalizacao,
    ...(Array.isArray(it.incluido) ? it.incluido.flatMap((b) => [b.titulo, b.descricao]) : []),
  ].filter(Boolean).join('\n');
  return RE_OCULTOS.test(txt);
}

export function criarLojaIdeias({ mundo, orqArea, areaAtivaDe }) {
  let seq = 1;
  let ideias = [];
  let estados = new Map(); // `${pessoa}:${area}:${ideiaId}` -> { estado, salvar_na_paleta, vinculos }
  let rodadas = [];

  function reiniciar() {
    seq = 1;
    estados = new Map();
    rodadas = [];
    const agora = new Date().toISOString();
    ideias = FIXTURE.ideias.map((f, idx) => ({
      id: `fab_${f.slug}`,
      slug: f.slug,
      esfera: f.esfera,
      origem: 'fabrica',
      categoria: f.categoria,
      tipo: f.tipo,
      icone: ICONES_VALIDOS.has(f.icone) ? f.icone : 'centelha',
      titulo: f.titulo,
      descricao: f.descricao,
      incluido: Array.isArray(f.incluido) ? f.incluido : [],
      como_funciona: f.como_funciona || '',
      corpo_prompt: f.corpo_prompt || '',
      variaveis: Array.isArray(f.variaveis) ? f.variaveis : [],
      frequencia_sugerida: f.frequencia_sugerida || null,
      requisitos: Array.isArray(f.requisitos) ? f.requisitos : [],
      motivo_personalizacao: null,
      slug_paleta: f.slug.slice(0, 36),
      rodada_id: null,
      area_dona: null,
      pessoa_dona: null,
      etag: `fab-${idx + 1}-v1`,
      criado_em: agora,
      atualizado_em: agora,
    }));
  }
  reiniciar();

  const chaveEstado = (pessoa, escopo, id) => `${pessoa}:${escopo}:${id}`;
  const escopoDe = (it, area) => (it && it.esfera === 'pessoal' ? '__pessoal__' : (area || 'trabalho'));
  const lerEstado = (pessoa, escopo, id) => estados.get(chaveEstado(pessoa, escopo, id)) || { estado: 'disponivel', salvar_na_paleta: false, vinculos: [] };
  const gravarEstado = (pessoa, escopo, id, st) => estados.set(chaveEstado(pessoa, escopo, id), st);

  function areaPermiteEscrita(area) {
    const reg = mundo.areas.get(area);
    if (!reg) return { ok: true };
    if (reg.arquivada) return { ok: false, status: 409, codigo: 'area.arquivada', mensagem: 'Esta área está arquivada.' };
    if (reg.somente_leitura) return { ok: false, status: 403, codigo: 'acesso.somente_leitura', mensagem: 'Esta área está em modo somente leitura.' };
    return { ok: true };
  }

  function reconciliarVinculos(st, area) {
    const d = orqArea(area);
    const agsArea = Array.isArray(d.agendados) ? d.agendados : [];
    const rotsArea = Array.isArray(d.rotinas) ? d.rotinas : [];
    const todosAgs = () => [...mundo.orqPorArea.values()].flatMap((x) => (Array.isArray(x.agendados) ? x.agendados : []));
    const todosRots = () => [...mundo.orqPorArea.values()].flatMap((x) => (Array.isArray(x.rotinas) ? x.rotinas : []));
    return (st.vinculos || []).map((v) => {
      if (v.tipo === 'agendado') {
        const a = agsArea.find((x) => String(x.id) === String(v.id)) || todosAgs().find((x) => String(x.id) === String(v.id));
        return { ...v, ativo: Boolean(a && a.estado !== 'cancelado'), proxima_em: a ? a.quando : null };
      }
      if (v.tipo === 'rotina_so') {
        const r = rotsArea.find((x) => String(x.id) === String(v.id)) || todosRots().find((x) => String(x.id) === String(v.id));
        return { ...v, ativo: Boolean(r), pausada: r ? r.ligada === false : false, proxima_em: r ? r.proxima_em : null };
      }
      return { ...v, ativo: true };
    });
  }

  function projetar(it, eu, area) {
    const esc = escopoDe(it, area);
    const st = lerEstado(eu.pessoa, esc, it.id);
    const vinculos = reconciliarVinculos(st, area);
    const instalada = st.estado === 'instalada' || st.salvar_na_paleta === true || vinculos.some((v) => v.ativo);
    const estadoEfetivo = st.estado === 'dispensada' ? 'dispensada' : (instalada ? 'instalada' : 'disponivel');
    const fabrica = it.origem === 'fabrica';
    const escreveArea = it.esfera === 'pessoal' ? true : areaPermiteEscrita(area).ok;
    const temAlgumaAreaEditavel = [...mundo.areas.values()].some((a) => !a.arquivada && a.somente_leitura !== true);
    const escreve = (eu.papel === 'administrador' || eu.papel === 'usuario') && escreveArea;
    const podeAgendar = it.esfera === 'pessoal' ? (escreve && temAlgumaAreaEditavel) : escreve;
    const reqs = Array.isArray(it.requisitos) ? it.requisitos : [];
    return {
      ...it,
      requisitos_status: reqs.map((chave) => ({ chave, satisfeito: CONECTORES_ATIVOS_SIM.has(chave) })),
      estado_efetivo: estadoEfetivo,
      instalada,
      vinculos,
      editavel: !fabrica && escreve,
      removivel: !fabrica && escreve,
      acoes_permitidas: {
        usar_agora: true,
        agendar: podeAgendar,
        editar: !fabrica && escreve,
        instalar: escreve,
        desinstalar: escreve && instalada,
        dispensar: escreve,
      },
      sinais_texto: temOculto(it) ? { tem_ocultos: true } : null,
    };
  }

  function visivelPara(it, eu, area) {
    if (it.origem === 'fabrica') return true;
    if (it.esfera === 'pessoal') return it.pessoa_dona === eu.pessoa;
    return (!it.area_dona || it.area_dona === area) && (!it.pessoa_dona || it.origem === 'customizada' || it.pessoa_dona === eu.pessoa);
  }

  function emitirSse(nome, dados, pessoaAlvo = null) {
    mundo.publicar(null, nome, dados, {
      visivelPara: (p) => {
        const reg = mundo.pessoas.get(p);
        if (!reg || reg.escopo_acesso === 'so_apps') return false;
        return !pessoaAlvo || p === pessoaAlvo;
      },
    });
  }

  function listar(eu, area, filtros = {}) {
    const base = ideias.filter((it) => visivelPara(it, eu, area)).map((it) => projetar(it, eu, area));
    const ativos = base.filter((it) => it.estado_efetivo !== 'dispensada');
    const contadores = {
      para_voce: ativos.filter((it) => it.origem === 'brainstorming').length,
      empresa: ativos.filter((it) => it.esfera === 'empresa' && it.origem !== 'brainstorming').length,
      pessoal: ativos.filter((it) => it.esfera === 'pessoal' && it.origem !== 'brainstorming').length,
      instaladas: ativos.filter((it) => it.instalada).length,
    };
    const q = String(filtros.q || '').trim().toLowerCase();
    const incluirDisp = ['1', 'true'].includes(String(filtros.incluir_dispensadas || '').toLowerCase())
      || filtros.estado === 'dispensada';
    const filtrados = base.filter((it) => {
      if (!incluirDisp && it.estado_efetivo === 'dispensada') return false;
      if (filtros.esfera && filtros.esfera !== 'todas' && it.esfera !== filtros.esfera) return false;
      if (filtros.tipo && it.tipo !== filtros.tipo) return false;
      if (filtros.categoria && it.categoria !== filtros.categoria) return false;
      if (filtros.origem && it.origem !== filtros.origem) return false;
      if (filtros.estado && it.estado_efetivo !== filtros.estado) return false;
      if (filtros.rodada_id && it.rodada_id !== filtros.rodada_id) return false;
      if (q && !`${it.titulo} ${it.descricao} ${it.como_funciona} ${it.categoria}`.toLowerCase().includes(q)) return false;
      return true;
    });
    const limite = Math.min(200, Math.max(1, Number(filtros.limite) || 100));
    const ultimaRodada = rodadas.find((r) => r.pessoa === eu.pessoa && (!r.area || r.area === area)) || null;
    return {
      ok: true,
      versao_catalogo: FIXTURE.versao_catalogo,
      area,
      categorias: FIXTURE.categorias,
      contadores,
      itens: filtrados.slice(0, limite),
      ultima_rodada: ultimaRodada,
      proximo_cursor: null,
    };
  }

  function listarPromptsParaPaleta(eu, area) {
    if (!eu || eu.escopo_acesso === 'so_apps' || eu.tipo_ator === 'servico') return [];
    const base = ideias
      .filter((it) => {
        if (it.tipo !== 'pedido') return false;
        if (it.esfera === 'empresa' && !area) return false;
        return visivelPara(it, eu, area || '');
      })
      .map((it) => projetar(it, eu, area || 'trabalho'));
    return base
      .filter((it) => it.estado_efetivo !== 'dispensada')
      .map((it) => ({
        id: it.id,
        nome: it.slug_paleta || it.slug,
        slug_paleta: it.slug_paleta || it.slug,
        titulo: it.titulo,
        descricao: it.descricao,
        texto: it.corpo_prompt,
        origem: 'ideia',
        instalada: it.instalada,
      }));
  }

  function proporBrainstorming({ pessoa = 'ana', area = 'trabalho', esfera = 'empresa', rodadaId = null, itens = [] }) {
    const agora = new Date().toISOString();
    const r = rodadaId ? rodadas.find((x) => x.id === rodadaId) : rodadas.find((x) => x.pessoa === pessoa);
    const rid = r ? r.id : `rod_${++seq}`;
    if (r) {
      r.estado = 'concluida';
      r.atualizado_em = agora;
    } else {
      rodadas.unshift({ id: rid, pessoa, area, esfera, estado: 'concluida', sessao_id: null, criado_em: agora, atualizado_em: agora });
    }
    const criadas = [];
    for (const bruto of itens.slice(0, 12)) {
      const id = `brn_${++seq}_${randomBytes(3).toString('hex')}`;
      const esf = ESFERAS_VALIDAS.has(bruto.esfera) ? bruto.esfera : (esfera === 'pessoal' ? 'pessoal' : 'empresa');
      const nova = {
        id,
        slug: slugDe(bruto.slug || bruto.titulo || id),
        esfera: esf,
        origem: 'brainstorming',
        categoria: String(bruto.categoria || (esf === 'pessoal' ? 'rotina-produtividade' : 'briefing-gestao')),
        tipo: TIPOS_VALIDOS.has(bruto.tipo) ? bruto.tipo : 'pedido',
        icone: ICONES_VALIDOS.has(bruto.icone) ? bruto.icone : 'centelha',
        titulo: String(bruto.titulo || 'Sugestão personalizada'),
        descricao: String(bruto.descricao || ''),
        incluido: Array.isArray(bruto.incluido) && bruto.incluido.length ? bruto.incluido.slice(0, 4) : [
          { tipo: 'analise', titulo: 'Analisar', descricao: 'Leitura do contexto da conta.' },
          { tipo: 'tarefa', titulo: 'Tarefa', descricao: 'Entrega pronta para sua revisão.' },
        ],
        como_funciona: String(bruto.como_funciona || 'Gera um plano pronto para revisão humana.'),
        corpo_prompt: String(bruto.corpo_prompt || bruto.descricao || bruto.titulo || ''),
        variaveis: Array.isArray(bruto.variaveis) ? bruto.variaveis : [],
        frequencia_sugerida: bruto.frequencia_sugerida || null,
        requisitos: Array.isArray(bruto.requisitos) ? bruto.requisitos : [],
        motivo_personalizacao: String(bruto.motivo_personalizacao || 'Baseado nas rotinas e histórico da sua área.'),
        slug_paleta: slugDe(bruto.slug || bruto.titulo || id).slice(0, 36),
        rodada_id: rid,
        area_dona: esf === 'empresa' ? area : null,
        pessoa_dona: pessoa,
        etag: `brn-${seq}-v1`,
        criado_em: agora,
        atualizado_em: agora,
      };
      ideias.unshift(nova);
      criadas.push(nova);
    }
    emitirSse('ideia.brainstorming', { rodada_id: rid, area, quantidade: criadas.length }, pessoa);
    return { rodada_id: rid, ideias: criadas };
  }

  return {
    reiniciar,
    listar,
    listarPromptsParaPaleta,
    proporBrainstorming,
    registrarRotas({ rota, json, erro }) {
      const checarAcesso = (res, eu) => {
        if (!eu || eu.escopo_acesso === 'so_apps' || eu.tipo_ator === 'servico') {
          erro(res, 403, 'acesso.proibido', 'Ideias não está disponível para contas só de apps ou serviço.');
          return false;
        }
        return true;
      };
      const exigirCabAcao = (req, res) => {
        if (req.headers['x-nucleo-acao'] !== '1') {
          erro(res, 403, 'acesso.cabecalho_acao_ausente', 'Mutação humana exige X-Nucleo-Acao: 1.');
          return false;
        }
        return true;
      };
      const buscar = (res, eu, area, id) => {
        const it = ideias.find((x) => x.id === id && visivelPara(x, eu, area));
        if (!it) {
          erro(res, 404, 'ideia.nao_encontrada', 'Ideia não encontrada.');
          return null;
        }
        return it;
      };

      rota('GET', '/api/v1/ideias', (req, res, eu) => {
        if (!checarAcesso(res, eu)) return;
        const u = new URL(req.url, 'http://x');
        const area = u.searchParams.get('area') || areaAtivaDe(eu);
        json(res, 200, listar(eu, area, Object.fromEntries(u.searchParams.entries())));
      });

      rota('GET', '/api/v1/ideias/brainstorming/rodadas', (req, res, eu) => {
        if (!checarAcesso(res, eu)) return;
        const u = new URL(req.url, 'http://x');
        const area = u.searchParams.get('area') || areaAtivaDe(eu);
        const lista = rodadas.filter((r) => r.pessoa === eu.pessoa && (!area || !r.area || r.area === area));
        json(res, 200, { ok: true, rodadas: lista });
      });

      rota('POST', '/api/v1/ideias/brainstorming', (req, res, eu, _, corpo) => {
        if (!checarAcesso(res, eu) || !exigirCabAcao(req, res)) return;
        const esfera = ['empresa', 'pessoal', 'ambas'].includes(corpo.esfera) ? corpo.esfera : 'empresa';
        const areaPedida = String(corpo.area || corpo.area_id || '').trim();
        const area = esfera === 'pessoal' ? null : (areaPedida || areaAtivaDe(eu));
        // C-B3: abrir sessão de agente exige uma área com permissão de escrita, inclusive para
        // brainstorming pessoal (sem vincular `rodada.area` à área da empresa).
        const areaSessao = esfera === 'pessoal' ? (areaPedida || areaAtivaDe(eu)) : area;
        const perm = areaPermiteEscrita(areaSessao);
        if (!perm.ok) return erro(res, perm.status, perm.codigo, perm.mensagem);
        const focoBruto = typeof corpo.foco === 'string' ? corpo.foco.trim() : '';
        if (focoBruto.length > 400) return erro(res, 400, 'ideias.foco_invalido', 'foco deve ter no máximo 400 caracteres.');
        const foco = focoBruto;
        const no = [...mundo.nos.values()].find((n) => n.estado_conexao === 'conectado') || [...mundo.nos.values()][0];
        const s = mundo.criarSessao({
          no: no ? no.no : 'no-estacao',
          dono: eu.pessoa,
          agente: corpo.agente || 'claude',
          perfil: 'padrao',
          pasta: '/srv/exemplo/areas/trabalho',
          modo: { classe: 'pergunta_sempre' },
          titulo: `Brainstorming (${esfera})${foco ? ` · ${foco.slice(0, 40)}` : ''}`,
          area: areaSessao,
        });
        const agora = new Date().toISOString();
        const conversaIdSim = ++seq;
        const rodada = {
          id: `rod_${conversaIdSim}`,
          pessoa: eu.pessoa,
          area,
          esfera,
          foco,
          estado: 'em_andamento',
          sessao_id: s.sessao,
          conversa_id: conversaIdSim,
          criado_em: agora,
          atualizado_em: agora,
        };
        rodadas.unshift(rodada);
        emitirSse('ideia.brainstorming', { rodada_id: rodada.id, estado: 'em_andamento', area }, eu.pessoa);
        json(res, 201, { ok: true, rodada, sessao_id: s.sessao, conversa_id: conversaIdSim });
      });

      rota('GET', '/api/v1/ideias/([^/]+)', (req, res, eu, [id]) => {
        if (!checarAcesso(res, eu)) return;
        const u = new URL(req.url, 'http://x');
        const area = u.searchParams.get('area') || areaAtivaDe(eu);
        const it = buscar(res, eu, area, id);
        if (!it) return;
        json(res, 200, { ok: true, item: projetar(it, eu, area) });
      });

      rota('POST', '/api/v1/ideias', (req, res, eu, _, corpo) => {
        if (!checarAcesso(res, eu) || !exigirCabAcao(req, res)) return;
        const titulo = String(corpo.titulo || '').trim();
        const corpoPrompt = String(corpo.corpo_prompt || '').trim();
        if (!titulo || !corpoPrompt) return erro(res, 400, 'entrada.invalida', 'titulo e corpo_prompt são obrigatórios.');
        const esfera = ESFERAS_VALIDAS.has(corpo.esfera) ? corpo.esfera : 'empresa';
        const areaEnviada = corpo.area !== undefined ? corpo.area : corpo.area_id;
        if (esfera === 'pessoal' && areaEnviada !== undefined && areaEnviada !== null && String(areaEnviada).trim() !== '') {
          return erro(res, 400, 'ideias.area_indevida', 'Ideia pessoal não aceita area.');
        }
        const area = esfera === 'empresa' ? String(areaEnviada || areaAtivaDe(eu)) : null;
        if (esfera === 'empresa') {
          const perm = areaPermiteEscrita(area);
          if (!perm.ok) return erro(res, perm.status, perm.codigo, perm.mensagem);
        }
        const categoria = String(corpo.categoria || (esfera === 'pessoal' ? 'rotina-produtividade' : 'briefing-gestao'));
        if (!CATS_POR_ESFERA.get(esfera).has(categoria)) {
          return erro(res, 400, 'ideias.categoria_invalida', 'Categoria não pertence à esfera da ideia.');
        }
        const variaveis = Array.isArray(corpo.variaveis) ? corpo.variaveis : [];
        if (variaveis.some((v) => typeof v !== 'string' || !RE_VAR_NOME.test(v))) {
          return erro(res, 400, 'ideias.variavel_invalida', 'Variáveis devem usar apenas [a-z_][a-z0-9_]*.');
        }
        const agora = new Date().toISOString();
        const id = `usr_${++seq}_${randomBytes(3).toString('hex')}`;
        const nova = {
          id,
          slug: slugDe(corpo.slug || titulo),
          esfera,
          origem: 'customizada',
          categoria,
          tipo: TIPOS_VALIDOS.has(corpo.tipo) ? corpo.tipo : 'pedido',
          icone: ICONES_VALIDOS.has(corpo.icone) ? corpo.icone : 'centelha',
          titulo,
          descricao: String(corpo.descricao || titulo).trim(),
          incluido: Array.isArray(corpo.incluido) ? corpo.incluido.slice(0, 4) : [],
          como_funciona: String(corpo.como_funciona || '').trim(),
          corpo_prompt: corpoPrompt,
          variaveis,
          frequencia_sugerida: corpo.frequencia_sugerida || null,
          requisitos: Array.isArray(corpo.requisitos) ? corpo.requisitos : [],
          motivo_personalizacao: null,
          slug_paleta: slugDe(corpo.slug || titulo).slice(0, 36),
          rodada_id: null,
          area_dona: area,
          pessoa_dona: eu.pessoa,
          etag: `usr-${seq}-v1`,
          criado_em: agora,
          atualizado_em: agora,
        };
        ideias.unshift(nova);
        emitirSse('ideia.alterada', { ideia_id: nova.id, acao: 'criada', area });
        json(res, 201, { ok: true, ideia: projetar(nova, eu, area || areaAtivaDe(eu)) });
      });

      rota('PATCH', '/api/v1/ideias/([^/]+)', (req, res, eu, [id], corpo) => {
        if (!checarAcesso(res, eu) || !exigirCabAcao(req, res)) return;
        const area = String(corpo.area || areaAtivaDe(eu));
        const it = buscar(res, eu, area, id);
        if (!it) return;
        if (it.origem === 'fabrica') return erro(res, 403, 'ideia.fabrica_imutavel', 'Ideias de fábrica são somente leitura.');
        if (it.esfera === 'empresa') {
          const perm = areaPermiteEscrita(it.area_dona || area);
          if (!perm.ok) return erro(res, perm.status, perm.codigo, perm.mensagem);
        }
        if (!corpo.etag_base || corpo.etag_base !== it.etag) return erro(res, 409, 'recurso.conflito', 'A ideia mudou desde a última leitura (etag divergente).');
        if (typeof corpo.categoria === 'string' && corpo.categoria.trim()) {
          if (!CATS_POR_ESFERA.get(it.esfera).has(corpo.categoria.trim())) {
            return erro(res, 400, 'ideias.categoria_invalida', 'Categoria não pertence à esfera da ideia.');
          }
        }
        if (Array.isArray(corpo.variaveis) && corpo.variaveis.some((v) => typeof v !== 'string' || !RE_VAR_NOME.test(v))) {
          return erro(res, 400, 'ideias.variavel_invalida', 'Variáveis devem usar apenas [a-z_][a-z0-9_]*.');
        }
        for (const k of ['titulo', 'descricao', 'como_funciona', 'corpo_prompt', 'categoria', 'tipo', 'icone']) {
          if (typeof corpo[k] === 'string' && corpo[k].trim()) it[k] = corpo[k].trim();
        }
        if (Array.isArray(corpo.variaveis)) it.variaveis = corpo.variaveis;
        if (Array.isArray(corpo.incluido)) it.incluido = corpo.incluido.slice(0, 4);
        if (corpo.frequencia_sugerida !== undefined) it.frequencia_sugerida = corpo.frequencia_sugerida;
        it.etag = `usr-${++seq}-v2`;
        it.atualizado_em = new Date().toISOString();
        emitirSse('ideia.alterada', { ideia_id: it.id, acao: 'editada', area: it.area_dona });
        const proj = projetar(it, eu, it.area_dona || area);
        json(res, 200, { ok: true, item: proj, ideia: proj });
      });

      rota('DELETE', '/api/v1/ideias/([^/]+)', (req, res, eu, [id]) => {
        if (!checarAcesso(res, eu) || !exigirCabAcao(req, res)) return;
        const u = new URL(req.url, 'http://x');
        const area = u.searchParams.get('area') || areaAtivaDe(eu);
        const it = buscar(res, eu, area, id);
        if (!it) return;
        if (it.origem === 'fabrica') return erro(res, 403, 'ideia.fabrica_imutavel', 'Ideias de fábrica não podem ser apagadas.');
        if (it.esfera === 'empresa') {
          const perm = areaPermiteEscrita(it.area_dona || area);
          if (!perm.ok) return erro(res, perm.status, perm.codigo, perm.mensagem);
        }
        const etagBase = u.searchParams.get('etag_base');
        if (etagBase && etagBase !== it.etag) return erro(res, 409, 'recurso.conflito', 'A ideia mudou antes de apagar.');
        ideias = ideias.filter((x) => x.id !== id);
        emitirSse('ideia.alterada', { ideia_id: id, acao: 'apagada', area: it.area_dona });
        json(res, 200, { ok: true, id });
      });

      rota('POST', '/api/v1/ideias/([^/]+)/instalar', (req, res, eu, [id], corpo) => {
        if (!checarAcesso(res, eu) || !exigirCabAcao(req, res)) return;
        const area = String(corpo.area || corpo.area_id || areaAtivaDe(eu));
        const it = buscar(res, eu, area, id);
        if (!it) return;
        if (it.esfera === 'empresa') {
          const perm = areaPermiteEscrita(area);
          if (!perm.ok) return erro(res, perm.status, perm.codigo, perm.mensagem);
        }
        const esc = escopoDe(it, area);
        const st = lerEstado(eu.pessoa, esc, it.id);
        const vinculos = [...(st.vinculos || [])];
        if (corpo.destino_tipo && corpo.destino_id != null) {
          const ja = vinculos.some((v) => v.tipo === corpo.destino_tipo && String(v.id) === String(corpo.destino_id));
          if (!ja) vinculos.push({ tipo: String(corpo.destino_tipo), id: String(corpo.destino_id) });
        }
        gravarEstado(eu.pessoa, esc, it.id, {
          estado: 'instalada',
          salvar_na_paleta: Boolean(st.salvar_na_paleta || corpo.salvar_na_paleta),
          vinculos,
        });
        emitirSse('ideia.alterada', { ideia_id: it.id, acao: 'instalada', area: it.esfera === 'pessoal' ? null : area });
        json(res, 200, { ok: true, item: projetar(it, eu, area) });
      });

      rota('POST', '/api/v1/ideias/([^/]+)/desinstalar', (req, res, eu, [id], corpo) => {
        if (!checarAcesso(res, eu) || !exigirCabAcao(req, res)) return;
        const area = String(corpo.area || corpo.area_id || areaAtivaDe(eu));
        const it = buscar(res, eu, area, id);
        if (!it) return;
        if (it.esfera === 'empresa') {
          const perm = areaPermiteEscrita(area);
          if (!perm.ok) return erro(res, perm.status, perm.codigo, perm.mensagem);
        }
        const esc = escopoDe(it, area);
        const st = lerEstado(eu.pessoa, esc, it.id);
        const removidos = (st.vinculos || []).map((v) => v.tipo);
        gravarEstado(eu.pessoa, esc, it.id, { estado: 'disponivel', salvar_na_paleta: false, vinculos: [] });
        emitirSse('ideia.alterada', { ideia_id: it.id, acao: 'desinstalada', area: it.esfera === 'pessoal' ? null : area });
        json(res, 200, { ok: true, item: projetar(it, eu, area), vinculos_removidos: removidos });
      });

      rota('POST', '/api/v1/ideias/([^/]+)/dispensar', (req, res, eu, [id], corpo) => {
        if (!checarAcesso(res, eu) || !exigirCabAcao(req, res)) return;
        const area = String(corpo.area || corpo.area_id || areaAtivaDe(eu));
        const it = buscar(res, eu, area, id);
        if (!it) return;
        if (it.esfera === 'empresa') {
          const perm = areaPermiteEscrita(area);
          if (!perm.ok) return erro(res, perm.status, perm.codigo, perm.mensagem);
        }
        const esc = escopoDe(it, area);
        const st = lerEstado(eu.pessoa, esc, it.id);
        gravarEstado(eu.pessoa, esc, it.id, { ...st, estado: 'dispensada' });
        emitirSse('ideia.alterada', { ideia_id: it.id, acao: 'dispensada', area: it.esfera === 'pessoal' ? null : area });
        json(res, 200, { ok: true, item: projetar(it, eu, area) });
      });

      rota('POST', '/api/v1/ideias/([^/]+)/restaurar', (req, res, eu, [id], corpo) => {
        if (!checarAcesso(res, eu) || !exigirCabAcao(req, res)) return;
        const area = String(corpo.area || corpo.area_id || areaAtivaDe(eu));
        const it = buscar(res, eu, area, id);
        if (!it) return;
        if (it.esfera === 'empresa') {
          const perm = areaPermiteEscrita(area);
          if (!perm.ok) return erro(res, perm.status, perm.codigo, perm.mensagem);
        }
        const esc = escopoDe(it, area);
        const st = lerEstado(eu.pessoa, esc, it.id);
        gravarEstado(eu.pessoa, esc, it.id, { ...st, estado: (st.salvar_na_paleta || (st.vinculos || []).length) ? 'instalada' : 'disponivel' });
        emitirSse('ideia.alterada', { ideia_id: it.id, acao: 'restaurada', area: it.esfera === 'pessoal' ? null : area });
        json(res, 200, { ok: true, item: projetar(it, eu, area) });
      });

      rota('POST', '/api/v1/ideias/([^/]+)/vincular', (req, res, eu, [id], corpo) => {
        if (!checarAcesso(res, eu) || !exigirCabAcao(req, res)) return;
        const area = String(corpo.area || corpo.area_id || areaAtivaDe(eu));
        const it = buscar(res, eu, area, id);
        if (!it) return;
        if (it.esfera === 'empresa') {
          const perm = areaPermiteEscrita(area);
          if (!perm.ok) return erro(res, perm.status, perm.codigo, perm.mensagem);
        }
        if (!corpo.destino_tipo || corpo.destino_id == null) return erro(res, 400, 'entrada.invalida', 'destino_tipo e destino_id são obrigatórios.');
        const esc = escopoDe(it, area);
        const st = lerEstado(eu.pessoa, esc, it.id);
        const vinculos = [...(st.vinculos || [])];
        if (!vinculos.some((v) => v.tipo === corpo.destino_tipo && String(v.id) === String(corpo.destino_id))) {
          vinculos.push({ tipo: String(corpo.destino_tipo), id: String(corpo.destino_id) });
        }
        gravarEstado(eu.pessoa, esc, it.id, { ...st, estado: 'instalada', vinculos });
        emitirSse('ideia.alterada', { ideia_id: it.id, acao: 'vinculada', area: it.esfera === 'pessoal' ? null : area });
        json(res, 200, { ok: true, item: projetar(it, eu, area) });
      });

      rota('DELETE', '/api/v1/ideias/([^/]+)/vincular', (req, res, eu, [id]) => {
        if (!checarAcesso(res, eu) || !exigirCabAcao(req, res)) return;
        const u = new URL(req.url, 'http://x');
        const area = u.searchParams.get('area') || areaAtivaDe(eu);
        const tipo = u.searchParams.get('destino_tipo') || '';
        const it = buscar(res, eu, area, id);
        if (!it) return;
        if (it.esfera === 'empresa') {
          const perm = areaPermiteEscrita(area);
          if (!perm.ok) return erro(res, perm.status, perm.codigo, perm.mensagem);
        }
        const esc = escopoDe(it, area);
        const st = lerEstado(eu.pessoa, esc, it.id);
        const vinculos = (st.vinculos || []).filter((v) => tipo && v.tipo !== tipo);
        const instalada = st.salvar_na_paleta || vinculos.length > 0;
        gravarEstado(eu.pessoa, esc, it.id, { ...st, estado: instalada ? 'instalada' : 'disponivel', vinculos });
        emitirSse('ideia.alterada', { ideia_id: it.id, acao: 'desvinculada', area: it.esfera === 'pessoal' ? null : area });
        json(res, 200, { ok: true, item: projetar(it, eu, area) });
      });

      rota('GET', '/api/v1/prompts', (req, res, eu) => {
        const u = new URL(req.url, 'http://x');
        const base = [{ id: 'p1', nome: 'resumo', titulo: 'Resumo do dia', texto: 'Resuma o que mudou em {{pasta}} hoje.' }];
        const areaParam = u.searchParams.get('area');
        const ideiasPaleta = u.searchParams.get('incluir_ideias') === '1'
          ? listarPromptsParaPaleta(eu, areaParam || null)
          : [];
        json(res, 200, { ok: true, itens: base, prompts: [...base, ...ideiasPaleta] });
      });
    },
  };
}
