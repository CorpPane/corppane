// Ficha do funcionário (W-43): leitura pra todos; edição e criação só pra admin (S-4) ou
// capacidade declarada. Aparência ao vivo no <canvas> 16×16 (paleta, olhos, acessório) sem style=.
// Salvar: PATCH /api/v1/equipe/funcionarios/{id} com versao_base; 409 mantém tudo o que se digitou.
// Novo: POST /api/v1/equipe/funcionarios (modelo_catalogo_id opcional, EM-T8).
// Setor e projeto: POST/PATCH /api/v1/equipe/{setores,projetos} (idempotente, só admin).

import { abrirDialogo } from '../dialogos.js';
import { ErroApi, mensagemAmigavel } from '../api.js';
import { CHAVES_PALETA, OLHOS, ACESSORIOS, aparencia as aparenciaPadrao } from '../avatar.js';
import {
  h, botao, limpar, icone, txt, avisar, ler, listaDe, T, avatarDe, aplicarAparencia, rotulado, campoTexto, campoArea,
  seletor, pode, mandar, pegar, enc, novaChave, abrirConversa, avisarOcultos, quando, seloEstado,
} from './n3b-base.js';
import { estadoDoFuncionario } from './orq-equipe.js';

export const ESFORCOS = Object.freeze([
  ['', 'Padrão do modelo'],
  ['low', 'Baixo'],
  ['medium', 'Médio'],
  ['high', 'Alto'],
  ['xhigh', 'Extra alto'],
  ['max', 'Máximo'],
  ['persistent', 'Persistente'],
]);
const LEGADO_ESFORCO = { baixo: 'low', medio: 'medium', alto: 'high' };
const MODOS = [['pergunta_sempre', 'Pergunta sempre (seguro)'], ['aceita_edicoes', 'Aceita edições'], ['planejamento', 'Planejamento'], ['sem_permissao', 'Sem permissão (cuidado)']];
const ROT_OLHOS = { redondo: 'Redondo', brilho: 'Brilho', focado: 'Focado', feliz: 'Feliz', pixel: 'Pixel' };
export const RE_SLUG = /^[a-z0-9](?:[a-z0-9-]{0,38}[a-z0-9])?$/;

/** Normaliza o valor de esforço vindo do servidor (preservando qualquer valor desconhecido sem zerar). */
export function normalizarEsforcoAtual(valor) {
  const bruto = txt(valor).trim();
  if (!bruto) return '';
  const low = bruto.toLowerCase();
  if (Object.hasOwn(LEGADO_ESFORCO, low)) return LEGADO_ESFORCO[low];
  if (ESFORCOS.some(([id]) => id === low)) return low;
  return bruto;
}

/** Opções do `<select>` de esforço, preservando dinamicamente valores desconhecidos do servidor. */
export function opcoesEsforco(atual) {
  const valor = normalizarEsforcoAtual(atual);
  const opcoes = ESFORCOS.map(([v, r]) => [v, r]);
  if (valor && !opcoes.some(([v]) => v === valor)) opcoes.push([valor, valor]);
  return { opcoes, valor };
}

/**
 * Corpo do PATCH da ficha. `esforco` só vai quando a pessoa mudou o valor que veio do servidor: ausente, o
 * servidor mantém o guardado. Assim um esforço que o servidor não aceita mais (fora de low..max e
 * persistent dá 400) fica à vista na ficha sem travar o salvamento do resto; o legado em PT ("alto")
 * aparece já como "high" e vai, o que o atualiza.
 */
export function corpoPatchFicha(corpo, esforcoServidor) {
  const saida = { ...corpo };
  if (saida.esforco === txt(esforcoServidor)) delete saida.esforco;
  return saida;
}

/** Grupo de rádio acessível (role=radiogroup) que repinta a prévia ao escolher. */
function grupoRadio(rotulo, opcoes, valor, aoEscolher, desenhar) {
  const g = h('div.ap-opcoes', { role: 'radiogroup', 'aria-label': rotulo });
  const bts = [];
  for (const [v, rot] of opcoes) {
    const b = h('button.ap-op', { type: 'button', role: 'radio', 'aria-checked': v === valor ? 'true' : 'false', 'aria-label': rot, title: rot, 'data-valor': v, tabindex: v === valor ? '0' : '-1' }, desenhar ? desenhar(v) : rot);
    b.addEventListener('click', () => {
      for (const x of bts) { x.setAttribute('aria-checked', x === b ? 'true' : 'false'); x.setAttribute('tabindex', x === b ? '0' : '-1'); }
      aoEscolher(v);
    });
    b.addEventListener('keydown', (e) => {
      if (!['ArrowRight', 'ArrowLeft', 'ArrowDown', 'ArrowUp'].includes(e.key)) return;
      e.preventDefault();
      const i = bts.indexOf(b);
      const prox = bts[(i + (e.key === 'ArrowRight' || e.key === 'ArrowDown' ? 1 : bts.length - 1)) % bts.length];
      prox.click();
      prox.focus();
    });
    bts.push(b);
    g.append(b);
  }
  return h('div.ap-linha', h('span.n3b-campo-rot', rotulo), g);
}

export async function abrirFicha(v, f, opcoes = {}) {
  const novo = !f;
  const admin = pode('equipe_editar');
  if (novo && !admin) return null;
  const eq = v.equipe || { setores: [], projetos: [], funcionarios: [] };
  const base = f || { slug: '', nome: '', cargo: '', setorId: '', projetoId: '', motor: '', modelo: '', esforco: '', instrucoes: '', aparencia: null, bruto: {} };
  const apIni = { ...aparenciaPadrao(base.slug || 'novo'), ...(base.aparencia || {}) };
  const ap = { paleta: apIni.paleta, olhos: apIni.olhos, acessorio: apIni.acessorio };
  const vivo = f ? estadoDoFuncionario(f.bruto) : { estado: 'livre', conversa: '' };
  const so = !admin;

  // prévia grande: avatar 'g' (64 px) sobre o céu da paleta (classe pal-*, nunca style=)
  const previa = avatarDe(base.slug || 'novo', vivo.estado, 'g', ap, 'Prévia do avatar');
  const palco = h(`div.ficha-palco.pal-${ap.paleta}`, previa);
  const repintar = () => {
    aplicarAparencia(previa, ap, vivo.estado);
    palco.className = `ficha-palco pal-${ap.paleta}`;
  };

  const nome = campoTexto({ maxlength: '80', value: base.nome, required: true, disabled: so });
  const slug = campoTexto({ maxlength: '40', value: base.slug, disabled: !novo, pattern: '[a-z0-9-]+', spellcheck: 'false', 'aria-describedby': 'ficha-slug-ajuda' });
  const selSetor = seletor([['', 'Sem setor'], ...eq.setores.map((s) => [String(s.id), s.nome])], base.setorId ?? '', { disabled: so });
  const selProj = seletor([['', 'Sem projeto'], ...eq.projetos.map((p) => [String(p.id), p.nome])], base.projetoId ?? '', { disabled: so });
  const cargo = campoArea({ rows: '2', maxlength: '400', disabled: so });
  cargo.value = base.cargo;
  const catalogo = listaDe(v.equipe && v.equipe.bruto, 'catalogo_modelos');
  const opModelo = [['', 'O roteador escolhe'], ...catalogo.map((c) => [`${txt(ler(c, 'harness'))}|${txt(ler(c, 'modelo'))}`, `${txt(ler(c, 'nome'), txt(ler(c, 'modelo')))} · ${txt(ler(c, 'harness'))}`])];
  const atualModelo = base.motor && base.modelo ? `${base.motor}|${base.modelo}` : '';
  if (atualModelo && !opModelo.some((o) => o[0] === atualModelo)) opModelo.push([atualModelo, `${base.modelo} · ${base.motor}`]);
  const selModelo = seletor(opModelo, atualModelo, { disabled: so });
  const { opcoes: opEsforco, valor: atualEsforco } = opcoesEsforco(base.esforco);
  const selEsforco = seletor(opEsforco, atualEsforco, { disabled: so, name: 'esforco', 'data-campo': 'esforco' });
  selEsforco.addEventListener('change', () => selEsforco.removeAttribute('aria-invalid'));
  const selModo = seletor(MODOS, txt(ler(base.bruto, 'modo_padrao', 'classe_modo'), 'pergunta_sempre'), { disabled: so });
  const instr = campoArea({ rows: '6', maxlength: '20000', disabled: so });
  instr.value = base.instrucoes;

  const faixaConflito = h('div.n3b-faixa.erro', { hidden: true, role: 'alert', 'data-conflito': '409' });
  const faixaModelo = h('div', { hidden: true });

  const apSec = so ? null : h('section.ficha-sec', { 'aria-label': 'Aparência do avatar' },
    h('h3', 'Aparência'),
    grupoRadio('Paleta e cenário', CHAVES_PALETA.map((p) => [p, p]), ap.paleta, (x) => { ap.paleta = x; repintar(); },
      (p) => avatarDe(base.slug || 'novo', 'livre', 'xs', { ...ap, paleta: p }, '')),
    grupoRadio('Olhos', OLHOS.map((o) => [o, ROT_OLHOS[o] || o]), ap.olhos, (x) => { ap.olhos = x; repintar(); }),
    grupoRadio('Acessório', ACESSORIOS.map((a) => [a, a]), ap.acessorio, (x) => { ap.acessorio = x; repintar(); }),
  );

  const conversas = f ? listaDe(f.bruto, 'conversas_recentes', 'conversas') : [];
  const secConv = f ? h('section.ficha-sec', { 'aria-label': 'Conversas recentes' },
    h('h3', 'Conversas recentes'),
    conversas.length ? h('div.n3b-lista', conversas.slice(0, 8).map((c) => {
      const id = txt(ler(c, 'sessao', 'id'));
      const b = h('button.ficha-conv', { type: 'button', 'data-abrir-sessao': id }, avatarDe(base.slug, txt(ler(c, 'estado'), 'livre'), 'pp', ap), h('span.corta', T(ler(c, 'titulo'), `conversa #${id}`)), h('span.apoio', quando(ler(c, 'ultima_atividade', 'atualizado_em'))));
      b.addEventListener('click', () => { dlg.close(); abrirConversa(id, b); });
      return b;
    })) : h('p.apoio', vivo.conversa ? '' : 'Nenhuma conversa recente.'),
    vivo.conversa ? botao(`Abrir a conversa atual #${vivo.conversa}`, { classe: 'pequeno' }, () => { dlg.close(); abrirConversa(vivo.conversa); }) : null,
  ) : null;

  const topo = h('div.ficha-topo', palco,
    h('div.ficha-id',
      so ? h('div.ficha-nome', T(base.nome)) : rotulado('Nome', nome),
      novo ? rotulado('Identificador', slug, 'Só letras minúsculas, números e hífen. Não muda depois.') : h('p.mono.apoio', `@${base.slug}`),
      f ? h('div.n3b-meta', seloEstado(vivo.estado === 'rodando' ? 'trabalhando' : vivo.estado === 'esperando_permissao' ? 'espera' : 'livre', vivo.estado === 'rodando' ? 'trabalhando' : vivo.estado === 'esperando_permissao' ? 'esperando por ti' : 'livre')) : null,
    ),
  );
  const corpo = h('div.n3b-dlg-corpo.ficha',
    faixaConflito,
    faixaModelo,
    topo,
    h('section.ficha-sec', { 'aria-label': 'Lugar na equipe' },
      h('div.n3b-form-2', rotulado('Setor', selSetor), rotulado('Projeto', selProj)),
      so ? h('div', h('span.n3b-campo-rot', 'Cargo'), h('p', T(base.cargo, '—'))) : rotulado('Cargo e papel', cargo),
    ),
    apSec,
    h('section.ficha-sec', { 'aria-label': 'Comportamento e regras' },
      h('h3', 'Comportamento'),
      h('div.n3b-form-2', rotulado('Motor e modelo preferido', selModelo), rotulado('Esforço', selEsforco)),
      rotulado('Modo padrão das conversas', selModo, 'Subir, gastar, mandar pra fora e apagar sempre pedem o teu ok, em qualquer modo.'),
      so ? h('div', h('span.n3b-campo-rot', 'Instruções próprias'), h('pre.n3b-pre', { tabindex: '0' }, T(base.instrucoes, '—'))) : rotulado('Instruções próprias', instr, 'Entram no contexto de toda conversa deste funcionário.'),
    ),
    secConv,
  );
  if (so) avisarOcultos(corpo, 'na ficha');

  let chave = novaChave();
  let versaoBase = base.versao;
  const btSalvar = admin ? botao(novo ? 'Criar funcionário' : 'Salvar', { classe: 'primario', 'data-acao': 'salvar-ficha' }) : null;
  let modeloCatalogoId = null;

  const coletar = () => {
    const [harness, modelo] = selModelo.value ? selModelo.value.split('|') : ['', ''];
    return {
      nome: nome.value.trim(),
      cargo: cargo.value.trim(),
      setor_id: selSetor.value ? Number(selSetor.value) || selSetor.value : null,
      projeto_id: selProj.value ? Number(selProj.value) || selProj.value : null,
      harness, modelo, esforco: selEsforco.value, modo_padrao: selModo.value,
      instrucoes: instr.value,
      aparencia: { cor: ap.paleta, olhos: ap.olhos, acessorio: ap.acessorio },
    };
  };

  const salvar = async () => {
    const corpoReq = coletar();
    if (!corpoReq.nome) { avisar('O nome é obrigatório.', true); nome.focus(); return; }
    if (novo && !RE_SLUG.test(slug.value.trim())) { avisar('Identificador inválido: use a-z, 0-9 e hífen.', true); slug.focus(); return; }
    btSalvar.setAttribute('aria-busy', 'true');
    try {
      if (novo) await mandar('POST', '/api/v1/equipe/funcionarios', { ...corpoReq, identificador: slug.value.trim(), ...(modeloCatalogoId ? { modelo_catalogo_id: modeloCatalogoId } : {}) }, chave);
      else await mandar('PATCH', `/api/v1/equipe/funcionarios/${enc(base.slug)}`, { ...corpoPatchFicha(corpoReq, base.esforco), versao_base: versaoBase }, chave);
      chave = novaChave();
      avisar(novo ? 'Funcionário criado.' : 'Ficha salva.');
      dlg.close();
      await v.carregarEquipe(true, true);
    } catch (e) {
      if (!(e instanceof ErroApi && e.rede)) chave = novaChave();
      if (e instanceof ErroApi && e.status === 400 && /esfor/i.test(String(e.message || ''))) {
        // esforço fora da lista do servidor (low..max, persistent): marca o campo e diz o que o servidor disse
        selEsforco.setAttribute('aria-invalid', 'true');
        selEsforco.focus();
        avisar(mensagemAmigavel(e), true);
      } else if (e instanceof ErroApi && e.status === 409) {
        // 409: a ficha mudou no servidor. Nada do que se digitou some (S-44 / TW-23).
        const atual = e.detalhes && (e.detalhes.atual || e.detalhes.servidor);
        limpar(faixaConflito, icone('dif'),
          h('span', 'Outra pessoa ou agente salvou esta ficha depois que tu abriste. As tuas mudanças continuam aqui. ',
            atual ? 'A versão do servidor está abaixo; salvar de novo sobrescreve com a tua.' : 'Salvar de novo sobrescreve com a tua.'),
          atual ? h('pre.n3b-pre', { tabindex: '0' }, T(JSON.stringify(atual, null, 2))) : null,
        );
        faixaConflito.hidden = false;
        const nv = e.detalhes && (e.detalhes.versao_atual || e.detalhes.etag);
        if (nv !== undefined) versaoBase = nv;
        btSalvar.textContent = 'Salvar por cima';
      } else {
        avisar(mensagemAmigavel(e), true);
      }
    } finally {
      btSalvar.removeAttribute('aria-busy');
    }
  };
  if (btSalvar) btSalvar.addEventListener('click', salvar);

  const dlg = abrirDialogo({
    titulo: novo ? 'Novo funcionário' : txt(base.nome, base.slug),
    classe: 'n3b-dlg-largo',
    corpo: [corpo],
    rodape: admin ? [botao('Cancelar', {}, () => dlg.close()), btSalvar] : [botao('Fechar', {}, () => dlg.close())],
  });

  // EM-T8: "Partir de modelo pronto" (13 agentes embarcados), só na criação.
  if (novo) {
    const aplicar = async (item) => {
      const id = txt(ler(item, 'id'));
      let full = item;
      try {
        const r = await pegar(`/api/v1/catalogo/itens/${enc(id)}`);
        full = ler(r.dados, 'item') || item;
      } catch { /* sem o detalhe, usa o resumo da lista */ }
      modeloCatalogoId = id;
      if (!nome.value) nome.value = txt(ler(full, 'nome', 'titulo'));
      if (!slug.value) slug.value = txt(ler(full, 'slug', 'id')).toLowerCase().replace(/[^a-z0-9-]/g, '-').slice(0, 40);
      cargo.value = txt(ler(full, 'descricao', 'resumo'), cargo.value);
      const conteudo = txt(ler(full, 'conteudo', 'instrucoes'));
      const defesa = txt(ler(full, 'bloco_defesa_prompt'));
      instr.value = [conteudo, defesa ? `\n## Defesa de Prompt\n${defesa}` : ''].filter(Boolean).join('\n');
      avisar('Campos preenchidos pelo modelo: confira e ajuste antes de criar.');
    };
    faixaModelo.hidden = false;
    limpar(faixaModelo, h('div.n3b-faixa', icone('camadas'), h('span', 'Partir de modelo pronto'), h('div.acoes', h('span.apoio', 'carregando…'))));
    try {
      const r = await pegar('/api/v1/catalogo?tipo=agente&limite=50');
      const itens = listaDe(r.dados, 'itens');
      const lista = h('div.ficha-modelos', { role: 'list' }, itens.map((it) => {
        const b = h('button.ficha-modelo', { type: 'button', role: 'listitem', 'data-modelo-catalogo': txt(ler(it, 'id')) },
          avatarDe(txt(ler(it, 'slug', 'id')), 'livre', 'p'), h('span', h('strong', T(ler(it, 'nome', 'titulo'))), h('span.apoio', T(ler(it, 'resumo', 'descricao')))));
        b.addEventListener('click', () => aplicar(it));
        return b;
      }));
      limpar(faixaModelo, h('details.ficha-modelos-det', { open: !!opcoes.modelos }, h('summary', `Partir de modelo pronto (${itens.length})`), itens.length ? lista : h('p.apoio', 'O catálogo embarcado está vazio.')));
    } catch (e) {
      limpar(faixaModelo, h('p.apoio', { 'data-catalogo': 'indisponivel' }, `Modelos prontos indisponíveis agora (${mensagemAmigavel(e)}). Dá pra criar do zero.`));
    }
  }
  return dlg;
}

/** Novo/Editar projeto ou setor (W-45). Validação no cliente e no servidor; só admin. */
export function abrirGrupo(v, tipo, item) {
  if (!pode('equipe_editar')) return null;
  const ehProj = tipo === 'projeto';
  const nome = campoTexto({ maxlength: '80', required: true, value: item ? item.nome : '' });
  const slug = campoTexto({ maxlength: '40', value: item ? item.slug : '', disabled: !!item, spellcheck: 'false' });
  const desc = campoArea({ rows: '3', maxlength: '600' });
  desc.value = item ? item.descricao : '';
  const pasta = campoTexto({ maxlength: '400', value: item && item.pasta ? item.pasta : '', spellcheck: 'false' });
  const repos = campoArea({ rows: '2', maxlength: '2000', spellcheck: 'false' });
  repos.value = item && item.repos ? item.repos.join('\n') : '';
  const regras = campoArea({ rows: '4', maxlength: '8000' });
  regras.value = item && item.regras ? item.regras : '';
  const form = h('form.n3b-form', { 'data-form': tipo },
    h('div.n3b-form-2', rotulado('Nome', nome), rotulado('Identificador', slug, item ? 'Não muda depois de criado.' : 'a-z, 0-9 e hífen.')),
    rotulado(ehProj ? 'Descrição' : 'Responsabilidade', desc),
    ehProj ? rotulado('Pasta de trabalho padrão', pasta) : null,
    ehProj ? rotulado('Repositórios (um por linha)', repos) : null,
    ehProj ? rotulado('Regra geral do projeto', regras, 'Entra no contexto de todo funcionário vinculado.') : null,
  );
  let chave = novaChave();
  const bt = botao(item ? 'Salvar' : ehProj ? 'Criar projeto' : 'Criar setor', { classe: 'primario', 'data-acao': `salvar-${tipo}` });
  const dlg = abrirDialogo({
    titulo: `${item ? 'Editar' : 'Novo'} ${ehProj ? 'projeto' : 'setor'}`,
    classe: 'n3b-dlg',
    corpo: [form],
    rodape: [botao('Cancelar', {}, () => dlg.close()), bt],
  });
  bt.addEventListener('click', async () => {
    const n = nome.value.trim();
    const s = slug.value.trim() || n.toLowerCase().normalize('NFD').replace(/[̀-ͯ]/g, '').replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '').slice(0, 40);
    if (!n) { avisar('O nome é obrigatório.', true); nome.focus(); return; }
    if (!RE_SLUG.test(s)) { avisar('Identificador inválido.', true); slug.focus(); return; }
    const corpo = { nome: n, slug: s, descricao: desc.value.trim() };
    if (ehProj) Object.assign(corpo, { pasta: pasta.value.trim(), repos: repos.value.split('\n').map((x) => x.trim()).filter(Boolean), regras: regras.value });
    bt.setAttribute('aria-busy', 'true');
    try {
      const rota = `/api/v1/equipe/${ehProj ? 'projetos' : 'setores'}`;
      if (item) await mandar('PATCH', `${rota}/${enc(item.slug || item.id)}`, corpo, chave);
      else await mandar('POST', rota, corpo, chave);
      chave = novaChave();
      avisar(item ? 'Salvo.' : ehProj ? 'Projeto criado.' : 'Setor criado.');
      dlg.close();
      await v.carregarEquipe(true, true);
    } catch (e) {
      if (!(e instanceof ErroApi && e.rede)) chave = novaChave();
      avisar(mensagemAmigavel(e), true);
    } finally {
      bt.removeAttribute('aria-busy');
    }
  });
  return dlg;
}
