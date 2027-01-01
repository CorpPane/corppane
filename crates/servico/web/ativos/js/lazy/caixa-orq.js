// Paridade completa da Caixa do CorpPane com o Orquestrador:
// modo roteado (/api/orq/itens), seletor @funcionário com avatar 16x16, seletor Onde (VPS + máquinas
// autorizadas S-22 + PCs pareados), Modelo/Esforço/Forçar visíveis na barra, Conta (EP10-09 Fase B),
// Agendar inline (epoch ms + repetir + dias + atalhos), Ajustes do roteador (/api/orq/configurar)
// e faixa de itens roteados com reenvio (/api/orq/itens/{id}/destinar).
// CSP C-8 / Trusted Types: construção exclusiva com h(), limpar() e textContent, sem marcação crua nem estilo em linha.

import { h, botao, limpar, icone } from '../dom.js';
import { criarAvatar } from '../avatar.js';
import { estado, ouvir, emitir, logado, aindaValido, sinalAreaAtual, atualizarSessao, salvarPastaNo, podeEscrever, souAdmin, ehSoApps, vistaVisivel, rotuloNo } from '../estado.js';
import {
  consultarDisponibilidadeMuse, criarAgenteMuse, deveSugerirAgenteMuse, renderBannerSugestaoMuse,
  sugestaoMuseDispensada, temAgenteMuse, textoMencionaMuse,
} from './muse-sugestao.js';
import { api, chamar, Intencao, ErroApi, mensagemAmigavel, resultadoDe, enc } from '../api.js';
import { avisar } from '../dialogos.js';
import { txt, ROTULO_CONEXAO, bytesUtf8, LIMITE_TEXTO } from '../util.js';
import { normalizarBusca } from '../vistas.js';
import {
  criarControlesQuando, protegerSegredos, formatarHoraAgendada, rotuloRepetir, avisarComLink,
  fusoPadrao, garantirFusoEmpresa, inserirAntes, LIMITE_TEXTO_AGENDADO,
} from './n3a-compositor.js';
import { animarSaida } from './motion.js';

const PLACEHOLDER_DIRETO = 'Manda qualquer coisa...';
const PLACEHOLDER_ROTEADO = 'Manda qualquer coisa, de qualquer projeto. O roteador acha a conversa certa ou abre uma nova.';
const JANELA_PC_ONLINE_MS = 45_000;

// Contrato de regras.rs::configurar (sem '/' no modelo do roteador salvo opção explícita do servidor).
const MODELOS_ROTEADOR_PADRAO = [
  { valor: 'jev', nome: 'JEV (sem modelo)' },
  { valor: 'antigravity/gemini-helium-low', nome: 'Gemini Helium (Low)' },
  { valor: 'haiku', nome: 'Claude Haiku' },
  { valor: 'sonnet', nome: 'Claude Sonnet' },
  { valor: 'opus', nome: 'Claude Opus' },
];

const MODELOS_TAREFA_PADRAO = [
  { valor: 'sonnet', nome: 'Claude Sonnet' },
  { valor: 'opus', nome: 'Claude Opus' },
  { valor: 'haiku', nome: 'Claude Haiku' },
  { valor: 'codex/gpt-5.4', nome: 'Codex · GPT-5.4' },
  { valor: 'antigravity/gemini-2.5-pro', nome: 'Antigravity · Gemini 2.5 Pro' },
  { valor: 'grok/grok-4', nome: 'Grok · Grok 4' },
];

const ESFORCOS_PADRAO = [
  { valor: 'low', nome: 'Baixo' },
  { valor: 'medium', nome: 'Médio' },
  { valor: 'high', nome: 'Alto' },
  { valor: 'xhigh', nome: 'Máximo' },
];

const ESFORCOS_POR_AGENTE_PADRAO = {
  claude: ['low', 'medium', 'high'],
  codex: ['low', 'medium', 'high', 'xhigh'],
  antigravity: ['low', 'medium', 'high', 'xhigh'],
  grok: ['low', 'medium', 'high', 'xhigh'],
};

const PERMISSOES_PADRAO = [
  { valor: 'manual', nome: 'Perguntar sempre', dica: 'pede tua aprovação antes de editar arquivos ou rodar comandos', pergunta: true },
  { valor: 'edicoes', nome: 'Aceitar edições', dica: 'edita arquivos direto e pergunta antes de rodar comandos', pergunta: true },
  { valor: 'plano', nome: 'Somente leitura', dica: 'só lê e planeja, sem editar arquivos nem rodar comandos', pergunta: true },
  { valor: 'auto', nome: 'Automático', dica: 'executa edições e comandos da rotina sem pausar a cada passo', pergunta: false },
  { valor: 'bypass', nome: 'Sem confirmação', dica: 'executa tudo sem pedir confirmação; use só em tarefas de confiança', pergunta: false },
];

const ROTULO_ITEM_ESTADO = {
  pendente: 'Na fila',
  roteando: 'Roteando',
  decidido: 'Decidido',
  entregando: 'Entregando',
  entregue: 'Entregue',
  erro: 'Erro',
};

const MOTIVO_CONTA = {
  pausada: 'pausada',
  verificacao_pendente: 'verificação pendente',
  precisa_login: 'precisa reconectar',
  login_vencido: 'login vencido',
  sem_credencial: 'sem credencial',
  revogada: 'revogada',
  indisponivel: 'indisponível',
};

export function garantirCssCaixaOrq() {
  if (typeof document === 'undefined' || document.getElementById('css-lazy-caixa-orq')) return;
  const link = h('link', {
    id: 'css-lazy-caixa-orq',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/caixa-orq.css', import.meta.url).href,
  });
  if (document.head) document.head.append(link);
}

// ---------------------------------------------------------------------------
// Funções puras (exportadas para testes unitários sem rede)
// ---------------------------------------------------------------------------

/** Decide se o ambiente atual suporta a Caixa roteada (sem quebrar servidor N1b nu). */
export function suportaCaixaRoteada(orqEstado, funcionarios) {
  const temFuncs = Array.isArray(funcionarios) && funcionarios.some((f) => f && f.ativo !== false && txt(f.slug || f.identificador));
  const temRot = Boolean(orqEstado && typeof orqEstado.roteador === 'object' && orqEstado.roteador !== null);
  const temEuRot = Boolean(orqEstado && orqEstado.eu && typeof orqEstado.eu.modelo === 'string' && orqEstado.eu.modelo.trim().length > 0);
  return temFuncs || temRot || temEuRot;
}

/** Extrai `@slug` inicial do texto do pedido, se houver. */
export function extrairArrobaInicial(texto) {
  const m = /^\s*@([a-zA-Z0-9_-]{1,64})(?=\s|$)/.exec(String(texto || ''));
  return m ? m[1].toLowerCase() : '';
}

/** Agente correspondente a um valor de modelo ("codex/gpt-5.4" -> "codex", "opus" -> "claude"). */
export function agenteDoModelo(valor) {
  const v = String(valor || '').trim();
  if (!v) return '';
  if (v.includes('/')) return v.split('/')[0];
  return 'claude';
}

function normalizarListaOpcoes(lista, padrao) {
  const fonte = Array.isArray(lista) && lista.length ? lista : padrao;
  const vistos = new Set();
  const out = [];
  for (const it of fonte) {
    if (!it) continue;
    const valor = typeof it === 'string' ? it : txt(it.valor || it.id);
    if (!valor || vistos.has(valor)) continue;
    vistos.add(valor);
    out.push({
      valor,
      nome: typeof it === 'string' ? it : txt(it.nome || it.rotulo || valor),
      dica: typeof it === 'object' ? txt(it.dica) : '',
      pergunta: typeof it === 'object' ? Boolean(it.pergunta) : false,
    });
  }
  return out;
}

/** Mescla opções do servidor (`orqEstado.roteador.opcoes`), padrões da casa e modelos sondados no nó. */
export function normalizarOpcoesRoteador(orqEstado, modelosNo = []) {
  const temOps = Boolean(orqEstado && orqEstado.roteador && orqEstado.roteador.opcoes && typeof orqEstado.roteador.opcoes === 'object');
  const ops = temOps ? orqEstado.roteador.opcoes : {};
  const baseRoteador = normalizarListaOpcoes(ops.modelos_roteador || ops.modelosRoteador || ops.modelos, MODELOS_ROTEADOR_PADRAO);
  let modelosRoteador = baseRoteador;
  if (temOps) {
    const vistosRot = new Set(baseRoteador.map((x) => x.valor));
    modelosRoteador = [...baseRoteador];
    for (const m of normalizarListaOpcoes(ops.modelos_tarefa || ops.modelosTarefa, [])) {
      if (!m || !m.valor || vistosRot.has(m.valor)) continue;
      vistosRot.add(m.valor);
      modelosRoteador.push(m);
    }
    for (const m of Array.isArray(modelosNo) ? modelosNo : []) {
      if (!m || !m.valor || vistosRot.has(m.valor)) continue;
      vistosRot.add(m.valor);
      modelosRoteador.push({ valor: m.valor, nome: txt(m.nome || m.valor), dica: '', pergunta: false });
    }
  }
  const baseTarefa = normalizarListaOpcoes(ops.modelos_tarefa || ops.modelosTarefa || ops.modelos, MODELOS_TAREFA_PADRAO);
  const vistos = new Set(baseTarefa.map((x) => x.valor));
  const modelosTarefa = [...baseTarefa];
  for (const m of Array.isArray(modelosNo) ? modelosNo : []) {
    if (!m || !m.valor || vistos.has(m.valor)) continue;
    vistos.add(m.valor);
    modelosTarefa.push({ valor: m.valor, nome: txt(m.nome || m.valor), dica: '', pergunta: false });
  }
  const esforcos = normalizarListaOpcoes(ops.esforcos, ESFORCOS_PADRAO);
  const esforcosPorAgente = (ops.esforcos_por_agente || ops.esforcosPorAgente) || ESFORCOS_POR_AGENTE_PADRAO;
  const permBruto = (orqEstado && orqEstado.permissoes && orqEstado.permissoes.opcoes) || ops.permissoes;
  const permissoes = normalizarListaOpcoes(permBruto, PERMISSOES_PADRAO);
  return { modelosRoteador, modelosTarefa, esforcos, esforcosPorAgente, permissoes };
}

/** Filtra opções de esforço compatíveis com o agente do modelo escolhido. */
export function opcoesEsforcoParaModelo(opcoes, modelo) {
  const todos = (opcoes && opcoes.esforcos) || ESFORCOS_PADRAO;
  const ag = agenteDoModelo(modelo);
  const mapa = (opcoes && opcoes.esforcosPorAgente) || ESFORCOS_POR_AGENTE_PADRAO;
  const permitidos = ag && Array.isArray(mapa[ag]) ? mapa[ag] : null;
  return permitidos && permitidos.length ? todos.filter((e) => permitidos.includes(e.valor)) : todos;
}

export function normalizarFuncionarioCaixa(f) {
  if (!f || typeof f !== 'object') return null;
  const slug = txt(f.slug || f.identificador).replace(/^@/, '');
  if (!slug) return null;
  const ef = f.modelo_efetivo || f.modeloEfetivo || {};
  return {
    id: f.id !== undefined && f.id !== null ? f.id : slug,
    idNum: Number.isInteger(Number(f.id)) && Number(f.id) > 0 ? Number(f.id) : null,
    slug,
    nome: txt(f.nome, slug),
    modelo: txt(ef.modelo || f.modelo),
    esforco: txt(ef.esforco || f.esforco),
    ativo: f.ativo !== false,
  };
}

export function rotuloPadraoModelo({ funcionario, temEquipe, modoDireto }) {
  if (modoDireto) return 'Padrão do agente';
  if (funcionario) {
    return funcionario.modelo
      ? `Função · ${funcionario.modelo} (@${funcionario.slug})`
      : `Da função (@${funcionario.slug})`;
  }
  return temEquipe ? 'Da função (equipe)' : 'Padrão da conta';
}

export function rotuloPadraoEsforco({ modeloAtual, funcionario, temEquipe, modoDireto }) {
  if (modoDireto) return 'Padrão do agente';
  if (modeloAtual) return 'Padrão do modelo';
  if (funcionario) {
    return funcionario.esforco
      ? `Função · ${funcionario.esforco} (@${funcionario.slug})`
      : `Da função (@${funcionario.slug})`;
  }
  return temEquipe ? 'Da função (equipe)' : 'Padrão';
}

const PERM_CURTA = {
  auto: 'Auto',
  manual: 'Manual',
  edicoes: 'Edições',
  plano: 'Leitura',
  bypass: 'Sem conf.',
};

/** Linha de resumo do painel recolhível Ajustes do roteador (curta + detalhe completo no corpo). */
export function resumoAjustesRoteador(orqEstado, opcoes) {
  const eu = (orqEstado && orqEstado.eu) || {};
  const rot = (orqEstado && orqEstado.roteador) || null;
  const ligado = rot ? rot.ligado !== false : true;
  const mod = txt(eu.modelo, 'jev');
  const esf = txt(eu.esforco, 'low');
  const nomeMod = (opcoes.modelosRoteador.find((x) => x.valor === mod) || { nome: mod }).nome;
  const nomeEsf = (opcoes.esforcos.find((x) => x.valor === esf) || { nome: esf }).nome;
  const descMod = mod === 'jev'
    ? 'JEV'
    : `JEV, na dúvida ${nomeMod}${mod.includes('/') ? '' : ` · ${nomeEsf}`}`;
  const modCurto = mod === 'jev' ? 'JEV' : `JEV/${nomeMod.replace(/^Claude\s+/i, '')}`;
  const convs = eu.considerar_abertas ? 'todas as conversas' : 'só as do orquestrador';
  const entrega = estadoEntregaServidor(eu).ligada ? 'entrega sem a janela' : 'entrega desligada';
  const perm = txt(eu.permissao, 'auto');
  const nomePerm = (opcoes.permissoes.find((x) => x.valor === perm) || { nome: perm }).nome;
  const permCurta = PERM_CURTA[perm] || nomePerm;
  const prefixo = ligado ? 'Roteador' : 'Roteador parado';
  return {
    ligado,
    texto: `${prefixo}: ${modCurto} · ${permCurta}`,
    detalhe: `${prefixo} · ${descMod} · ${convs} · ${entrega} · permissões ${nomePerm}`,
    motivo: rot && rot.motivo ? txt(rot.motivo) : '',
  };
}

/**
 * Estado do interruptor "Entregar sem precisar desta janela". Aqui só o servidor entrega: o portal não tem entrega
 * pela janela, e o laço do servidor pula quem está com `entrega_servidor = 0` (modo de cliente externo, que entrega
 * pela API). Desligar pela tela deixaria todo pedido roteado parado em "decidido". Ligado, o interruptor fica
 * travado; desligado (só pela API ou vindo do legado), a tela avisa e só deixa ligar.
 */
export function estadoEntregaServidor(eu) {
  const ligada = !(eu && eu.entrega_servidor === false);
  return {
    ligada,
    travada: ligada,
    rotulo: ligada ? 'Entregar sem precisar desta janela (sempre ligado)' : 'Entregar sem precisar desta janela',
    dica: ligada ? 'Aqui quem entrega é o servidor: não existe entrega por esta janela, então a opção fica ligada.' : '',
    aviso: ligada ? '' : 'Entrega pelo servidor desligada: pedido roteado só sai se outro cliente entregar pela API. Marque "Entregar sem precisar desta janela" para o servidor entregar.',
  };
}

/** Filtra e rotula contas de `/api/v1/config/agentes/contas` (EP10-09 Fase B). */
export function opcoesContasParaAgente(contas, agente = '') {
  const lista = Array.isArray(contas) ? contas : [];
  const ag = txt(agente).toLowerCase();
  const filtradas = ag
    ? lista.filter((c) => c && (!c.provedor || txt(c.provedor).toLowerCase() === ag || txt(c.provedor).toLowerCase().includes(ag)))
    : lista;
  return filtradas
    .filter((c) => c && typeof c.conta_id === 'string' && c.conta_id)
    .map((c) => {
      const podeUsar = !c.pode || c.pode.usar !== false;
      const pausada = Boolean(c.pausada);
      const est = txt(c.estado_conta, 'pronta');
      const ok = podeUsar && !pausada && (est === 'pronta' || est === 'ativa' || est === 'ok' || !est);
      const sufixoEstado = pausada
        ? 'pausada'
        : !podeUsar
          ? 'sem permissão'
          : !ok
            ? (MOTIVO_CONTA[est] || est)
            : c.padrao
              ? 'padrão'
              : '';
      const rotulo = [txt(c.apelido, c.conta_id), txt(c.provedor), sufixoEstado].filter(Boolean).join(' · ');
      return { id: c.conta_id, rotulo, disponivel: ok, padrao: Boolean(c.padrao), provedor: txt(c.provedor) };
    });
}

/** Monta corpo de `POST /api/orq/itens` (compatível com backend atual e extensão). */
export function montarCorpoItem({
  texto,
  funcionarioId,
  modeloTarefa,
  esforcoTarefa,
  forcarModelo,
  onde,
  pasta,
  contaId,
  modo,
  anexosIds,
  area,
  origemEntrada,
  auxiliadoPorDitado,
  contextoTela,
}) {
  const corpo = { texto };
  if (funcionarioId !== null && funcionarioId !== undefined && Number.isInteger(Number(funcionarioId)) && Number(funcionarioId) > 0) {
    corpo.funcionario_id = Number(funcionarioId);
  }
  if (modeloTarefa) corpo.modelo_tarefa = modeloTarefa;
  if (esforcoTarefa) corpo.esforco_tarefa = esforcoTarefa;
  if (forcarModelo && (modeloTarefa || esforcoTarefa)) corpo.forcar_modelo = true;
  if (area) corpo.area = area;
  if (onde) {
    corpo.no_id = onde.startsWith('no:') ? onde.slice(3) : onde;
  }
  if (pasta) corpo.pasta = pasta;
  if (contaId) corpo.conta_id = contaId;
  if (modo) corpo.modo = modo;
  if (Array.isArray(anexosIds) && anexosIds.length) corpo.anexos_ids = anexosIds;
  if (origemEntrada) corpo.origem_entrada = origemEntrada;
  if (auxiliadoPorDitado) corpo.auxiliado_por_ditado = true;
  if (contextoTela) corpo.contexto_tela = contextoTela;
  return corpo;
}

/** Monta corpo de `POST /api/v1/agenda/agendados` compatível com `EntradaCriarAgendado` (`quando` em epoch ms i64). */
export function montarCorpoAgendado({
  texto,
  quando,
  funcionarioId,
  modeloTarefa,
  esforcoTarefa,
  modoDireto,
  area,
}) {
  const corpo = {
    quando: quando.quandoMs,
    fuso: quando.fuso,
    texto,
    repetir: quando.repetir || 0,
    de_agente: false,
  };
  if (quando.repetir > 0 && quando.dias) corpo.dias = quando.dias;
  if (area) corpo.area = area;
  if (!modoDireto) {
    if (funcionarioId !== null && funcionarioId !== undefined && Number.isInteger(Number(funcionarioId)) && Number(funcionarioId) > 0) {
      corpo.funcionario_id = Number(funcionarioId);
    }
    if (modeloTarefa) corpo.modelo_tarefa = modeloTarefa;
    if (esforcoTarefa) corpo.esforco_tarefa = esforcoTarefa;
  }
  return corpo;
}

// ---------------------------------------------------------------------------
// Utilitários de DOM
// ---------------------------------------------------------------------------

function definirRotuloBotao(bt, rotulo) {
  if (!bt) return;
  for (const no of [...bt.childNodes]) {
    if (no.nodeType === 3) {
      no.textContent = rotulo;
      return;
    }
  }
  bt.append(document.createTextNode(rotulo));
}

function opcoesDeSelect(sel) {
  return sel ? [...sel.querySelectorAll('option')] : [];
}

function preencherSelect(sel, itens, valorAtual, { manterFoco = true } = {}) {
  if (manterFoco && typeof document !== 'undefined' && document.activeElement === sel) return;
  const sig = JSON.stringify(itens);
  if (sel._caixaSig !== sig) {
    limpar(sel, itens.map((it) => h('option', { value: it.valor, disabled: Boolean(it.disabled) }, it.nome)));
    sel._caixaSig = sig;
  }
  if (valorAtual !== undefined && valorAtual !== null) {
    const alvo = String(valorAtual);
    if (itens.some((it) => String(it.valor) === alvo && !it.disabled)) sel.value = alvo;
    else if (itens.length && !itens.some((it) => String(it.valor) === sel.value)) sel.value = String(itens[0].valor);
  }
}

function limparSelect(sel) {
  if (!sel) return;
  sel.replaceChildren();
  sel._caixaSig = '';
  sel.value = '';
}

function temRoteadorConfig(orqEstado) {
  if (!orqEstado || typeof orqEstado !== 'object') return false;
  if (orqEstado.roteador && typeof orqEstado.roteador === 'object') return true;
  return Boolean(orqEstado.eu && typeof orqEstado.eu.modelo === 'string' && orqEstado.eu.modelo.length > 0);
}

// ---------------------------------------------------------------------------
// Integração viva na instância de VistaCaixa
// ---------------------------------------------------------------------------

export function ligarCaixaOrq(v, { prepararBase, enviadoBase }) {
  if (v.caixaOrq) return v.caixaOrq;
  garantirCssCaixaOrq();

  const st = {
    orqEstado: estado.orqEstado || null,
    funcionarios: [],
    desktopNos: [],
    contas: [],
    fila: null,
    museDisp: null,
    museChecadoChave: '',
    carregando: false,
    chaveCarga: '',
    agendando: false,
    enviando: false,
    intencaoItem: new Intencao(),
    assinaturaItem: '',
    intencaoAgendar: new Intencao(),
    assinaturaAgendar: '',
    forcarModelo: false,
    ultimoSlugAvatar: '',
    roteandoIds: new Set(),
    descartandoIds: new Set(),
    desfazerPendentes: new Map(),
    descartandoLote: false,
  };

  // --- Seletores inline da Caixa roteada (sem classe .campo para evitar borda dupla dentro da pílula) ---
  const avFunc = h('span.caixa-orq-av', { hidden: true });
  const selFunc = h('select.caixa-orq-sel', { name: 'funcionario', 'aria-label': 'Funcionário' });
  const wrapFunc = h('span.caixa-orq-escolha.caixa-orq-func', {
    role: 'group',
    'aria-label': 'Funcionário de destino',
    title: 'Opcional: escolha quem faz ou escreva @slug no começo do pedido. No automático, o roteador decide.',
  }, avFunc, h('span.caixa-orq-escolha-rot', '@'), selFunc);

  const selOnde = h('select.caixa-orq-sel', { name: 'onde', 'aria-label': 'Onde executar' });
  const wrapOnde = h('span.caixa-orq-escolha.caixa-orq-onde', {
    role: 'group',
    'aria-label': 'Onde executar',
    title: 'Remoto (VPS padrão), uma máquina autorizada ou um PC pareado.',
  }, h('span.caixa-orq-escolha-rot', 'Onde'), selOnde);

  const selModeloTarefa = h('select.caixa-orq-sel', { name: 'modelo_tarefa', 'aria-label': 'Modelo da tarefa' });
  const selEsforcoTarefa = h('select.caixa-orq-sel.caixa-orq-sel-esforco', { name: 'esforco_tarefa', 'aria-label': 'Esforço da tarefa' });
  const chkForcar = h('input', { type: 'checkbox', name: 'forcar_modelo' });
  const wrapForcar = h('label.caixa-orq-forcar', {
    hidden: true,
    title: 'Forçar abre conversa nova já neste modelo e esforço, sem reaproveitar outra conversa. Vale só para este pedido.',
  }, chkForcar, h('span', 'Forçar'));
  const wrapModelo = h('span.caixa-orq-escolha.caixa-orq-modelo', {
    role: 'group',
    'aria-label': 'Modelo e esforço da tarefa',
  }, h('span.caixa-orq-escolha-rot', 'Modelo'), selModeloTarefa, selEsforcoTarefa, wrapForcar);

  const elControles = v.btOpcoes && v.btOpcoes.parentNode;
  const grupoAgente = (v.selAgente && typeof v.selAgente.closest === 'function' && v.selAgente.closest('.compor-grupo'))
    || (v.selAgente && v.selAgente.parentNode);
  const grupoNo = (v.selNo && typeof v.selNo.closest === 'function' && v.selNo.closest('.compor-grupo'))
    || (v.selNo && v.selNo.parentNode);
  const parPerfil = v.selPerfil && v.selPerfil.parentNode;

  const elEscolhas = h('div.caixa-orq-escolhas', { hidden: true }, wrapFunc, wrapOnde, wrapModelo);
  if (elControles) {
    // Barra principal minimalista: Anexar, Ditar, Segredo, Ideias, Agendar, Opções
    if (v.btAnexar) {
      if (!v.btAnexar.getAttribute('title')) v.btAnexar.setAttribute('title', 'Anexar arquivo');
      inserirAntes(elControles, v.btAnexar, v.btOpcoes);
    }
    if (v.btDitar) inserirAntes(elControles, v.btDitar, v.btOpcoes);
    if (v.btSegredo) inserirAntes(elControles, v.btSegredo, v.btOpcoes);
    if (v.btIdeias) inserirAntes(elControles, v.btIdeias, v.btOpcoes);
    if (v.btAgendar) {
      if (!v.btAgendar.getAttribute('title')) v.btAgendar.setAttribute('title', 'Agendar envio');
      inserirAntes(elControles, v.btAgendar, v.btOpcoes);
    }
  }
  if (v.painelOpcoes) {
    inserirAntes(v.painelOpcoes, elEscolhas, v.painelOpcoes.firstChild || null);
  } else if (elControles) {
    inserirAntes(elControles, elEscolhas, v.btOpcoes);
  }

  // --- Conta (EP10-09 Fase B) e Pasta opcional dedicada do modo roteado (sem herdar auto-preenchimento de preencherNo) ---
  const selConta = h('select.campo.compor-sel', { name: 'conta_id', 'aria-label': 'Conta de IA' });
  const parConta = h('label.compor-par.caixa-par-conta', { hidden: true }, h('span.compor-lbl', 'Conta'), selConta);
  const campoPastaRoteada = h('input.campo.compor-pasta.caixa-pasta-roteada', {
    type: 'text',
    name: 'pasta_roteada',
    value: '',
    'aria-label': 'Pasta de trabalho (opcional)',
    placeholder: 'Padrão da função',
    autocomplete: 'off',
    spellcheck: 'false',
    ...(v.listaPastas && v.listaPastas.id ? { list: v.listaPastas.id } : {}),
  });
  const parPasta = h('label.compor-par.caixa-par-pasta', { hidden: true }, h('span.compor-lbl', 'Pasta (opcional)'), campoPastaRoteada);
  if (v.painelOpcoes) {
    inserirAntes(v.painelOpcoes, parConta, parPerfil || v.painelOpcoes.firstChild);
    inserirAntes(v.painelOpcoes, parPasta, v.sugestoesPasta || null);
    // Marca os pares Modelo/Esforço e sugestões do nó (modo direto) para não duplicar nem escrever em v.campoPasta no modo roteado
    for (const sel of [v.selModelo, v.selEsforco]) {
      if (sel && sel.parentNode && sel.parentNode.classList) sel.parentNode.classList.add('caixa-par-direto');
    }
    if (v.sugestoesPasta && v.sugestoesPasta.classList) v.sugestoesPasta.classList.add('caixa-par-direto');
  }

  // --- Barra inline de Agendar (.caixa-quando) ---
  const ctrlQuando = criarControlesQuando({
    fuso: fusoPadrao,
    aoMudar: () => atualizarEstadoAgendar(),
  });
  const titQuando = h('span.caixa-quando-tit', `Agendar envio (${fusoPadrao()})`);
  const notaQuandoDireto = h('p.caixa-quando-nota', { hidden: true },
    'Pedido agendado sai pelo roteador na hora marcada (máquina, agente e pasta do modo direto não ficam presos ao agendamento).');
  const btFecharQuando = botao('Fechar', { classe: 'fantasma pequeno', 'data-acao': 'fechar-agendar' }, () => fecharAgendar());
  const elQuando = h('div.caixa-quando', { hidden: true, 'aria-label': 'Agendar pedido' },
    h('div.caixa-quando-cab',
      titQuando,
      btFecharQuando,
    ),
    ctrlQuando.el,
    notaQuandoDireto,
  );
  if (v.painelOpcoes && v.painelOpcoes.parentNode === v.elCompor) {
    inserirAntes(v.elCompor, elQuando, v.painelOpcoes);
  } else {
    v.elCompor.append(elQuando);
  }

  // --- Painel recolhível Ajustes do roteador ---
  const indRot = h('span.caixa-ajustes-ind', { 'aria-hidden': 'true' });
  const resumoRot = h('span.caixa-ajustes-resumo', 'Roteador');
  const selRotModelo = h('select.campo', { name: 'rot_modelo', 'aria-label': 'Modelo do roteador' });
  const selRotEsforco = h('select.campo', { name: 'rot_esforco', 'aria-label': 'Esforço do roteador' });
  const chkAbertas = h('input', { type: 'checkbox', name: 'considerar_abertas' });
  const chkEntrega = h('input', { type: 'checkbox', name: 'entrega_servidor' });
  const rotEntrega = h('span', 'Entregar sem precisar desta janela');
  const wrapEntrega = h('label.caixa-ajustes-chk', chkEntrega, rotEntrega);
  const notaEntrega = h('p.caixa-ajustes-nota.alerta-modo', { hidden: true, 'data-nota': 'entrega' });
  const chkAutoRetomar = h('input', { type: 'checkbox', name: 'auto_retomar' });
  const wrapAutoRetomar = h('label.caixa-ajustes-chk', chkAutoRetomar, h('span', 'Continuar sozinho o que parar sem sinal'));
  const chkGancho = h('input', { type: 'checkbox', name: 'gancho_turno' });
  const selPermissao = h('select.campo', { name: 'permissao', 'aria-label': 'Modo de permissões das conversas novas' });
  const notaPermissao = h('p.caixa-ajustes-nota', { hidden: true });
  const detalheAjustes = h('p.caixa-ajustes-detalhe.apoio', { hidden: true });
  const erroAjustes = h('div.alerta', { role: 'alert', hidden: true });

  const elAjustes = h('details.caixa-ajustes', { hidden: true, 'data-roteador': 'ligado' },
    h('summary', indRot, resumoRot, h('span.caixa-ajustes-seta', icone('chevronBaixo'))),
    h('div.caixa-ajustes-corpo',
      detalheAjustes,
      h('div.caixa-ajustes-linha',
        h('label.caixa-ajustes-campo', h('span.compor-lbl', 'Roteador'), selRotModelo),
        h('label.caixa-ajustes-campo', h('span.compor-lbl', 'Esforço do roteador'), selRotEsforco),
        h('label.caixa-ajustes-campo', h('span.compor-lbl', 'Permissões'), selPermissao),
      ),
      h('div.caixa-ajustes-checks',
        h('label.caixa-ajustes-chk', chkAbertas, h('span', 'Considerar todas as conversas')),
        wrapEntrega,
        wrapAutoRetomar,
        h('label.caixa-ajustes-chk', chkGancho, h('span', 'Lembrar o agente de fechar o turno')),
      ),
      notaEntrega,
      notaPermissao,
      erroAjustes,
    ),
  );
  v.elCompor.append(elAjustes);

  const elSugestaoMuse = h('div.caixa-sugestao-muse', { hidden: true });
  inserirAntes(v.elCompor, elSugestaoMuse, v.elCompor.firstChild || null);

  // --- Aviso pós-agendamento / envio ---
  const txtAgendou = h('span.caixa-agendou-txt');
  const btVerAgendados = botao('Ver em Agenda › Agendados', { classe: 'fantasma pequeno', 'data-acao': 'ver-agendados' }, () => {
    emitir('navegar', { vista: 'agenda', subvista: 'agendados' });
  });
  const elAgendou = h('div.caixa-agendou', { role: 'status', hidden: true }, txtAgendou, btVerAgendados);
  if (v.elCompor.parentNode) {
    v.elCompor.after(elAgendou);
  }

  // --- Faixa de itens roteados da Caixa ---
  const contItens = h('span.contador-aba', '0');
  const btDescartarErros = botao('Descartar com erro', {
    classe: 'fantasma pequeno',
    hidden: true,
    'data-acao': 'descartar-erros',
  }, () => descartarTodosComErro());
  const listaItens = h('ul.caixa-itens-lista', { 'aria-label': 'Pedidos na fila do roteador' });
  const secItens = h('section.caixa-itens-orq', { 'aria-label': 'Fila do roteador', hidden: true },
    h('div.caixa-itens-cab', h('div.sec-tit', h('h2', 'Fila do roteador'), contItens), btDescartarErros),
    listaItens,
  );
  if (elAgendou.parentNode) {
    elAgendou.after(secItens);
  }

  // --- Helpers de estado interno ---
  function funcionariosAtivos() {
    return st.funcionarios.filter((f) => f && f.ativo !== false);
  }

  function emModoRoteado() {
    return suportaCaixaRoteada(st.orqEstado, st.funcionarios) && selFunc.value !== '__direto__';
  }

  function funcionarioAlvo() {
    const val = selFunc.value;
    if (val === '__direto__') return null;
    const ativos = funcionariosAtivos();
    if (val) {
      return ativos.find((f) => String(f.id) === val || f.slug === val) || null;
    }
    const arroba = extrairArrobaInicial(v.campoTexto.value);
    if (!arroba) return null;
    return ativos.find((f) => f.slug.toLowerCase() === arroba) || null;
  }

  function modelosSondadosNo() {
    const vistos = new Set();
    const out = [];
    const add = (valor, nome) => {
      const val = txt(valor).trim();
      if (!val || vistos.has(val)) return;
      vistos.add(val);
      out.push({ valor: val, nome: txt(nome || val) });
    };
    if (v.selModelo) {
      for (const o of v.selModelo.querySelectorAll('option')) {
        if (o.value) add(o.value, o.textContent || o.value);
      }
    }
    for (const no of Array.isArray(estado.nos) ? estado.nos : []) {
      const ags = no && no.ultimo_estado && Array.isArray(no.ultimo_estado.agentes) ? no.ultimo_estado.agentes : [];
      for (const ag of ags) {
        const agId = txt(ag && (ag.agente || ag.provedor)).trim();
        for (const m of Array.isArray(ag && ag.modelos) ? ag.modelos : []) {
          if (typeof m === 'string') {
            const s = m.trim();
            if (s) add(!s.includes('/') && agId && agId !== 'claude' ? `${agId}/${s}` : s, s);
          } else if (m && typeof m === 'object') {
            const raw = txt(m.valor || m.id || m.modelo).trim();
            if (raw) add(!raw.includes('/') && agId && agId !== 'claude' ? `${agId}/${raw}` : raw, txt(m.nome || m.rotulo || raw));
          }
        }
      }
    }
    return out;
  }

  function opcoesAtuais() {
    return normalizarOpcoesRoteador(st.orqEstado, modelosSondadosNo());
  }

  function pintarAvatarFunc() {
    const f = funcionarioAlvo();
    if (!f) {
      if (st.ultimoSlugAvatar !== '' || !avFunc.hidden) {
        st.ultimoSlugAvatar = '';
        avFunc.hidden = true;
        avFunc.replaceChildren();
      }
      return;
    }
    if (st.ultimoSlugAvatar === f.slug && !avFunc.hidden) return;
    st.ultimoSlugAvatar = f.slug;
    avFunc.hidden = false;
    limpar(avFunc, criarAvatar(f.slug, 'livre', 'xs'));
  }

  function atualizarIndicadorOpcoes() {
    if (!v.btOpcoes) return;
    let qtd = 0;
    if (selFunc.value) qtd++;
    if (selOnde.value) qtd++;
    if (selModeloTarefa.value) qtd++;
    if (selEsforcoTarefa.value) qtd++;
    if (chkForcar.checked) qtd++;
    if (selConta.value) qtd++;
    if (String(campoPastaRoteada.value || '').trim()) qtd++;
    if (v.selModo && v.selModo.value && v.selModo.value !== 'pergunta_sempre') qtd++;
    if (emModoRoteado()) {
      const f = funcionarioAlvo();
      const base = f ? `@${f.slug}` : '@auto';
      const extras = f ? Math.max(0, qtd - (selFunc.value ? 1 : 0)) : qtd;
      definirRotuloBotao(v.btOpcoes, extras ? `${base} · ${extras}` : base);
      v.btOpcoes.setAttribute('data-auto-chip', '1');
      v.btOpcoes.setAttribute('title', 'Destino, onde executar, modelo, esforço, forçar e conta');
    } else {
      definirRotuloBotao(v.btOpcoes, qtd ? `Opções (${qtd})` : 'Opções');
      v.btOpcoes.removeAttribute('data-auto-chip');
    }
    v.btOpcoes.setAttribute('data-tem-opcoes', qtd ? '1' : '0');
  }

  function pintarForcar() {
    const tem = Boolean(selModeloTarefa.value || selEsforcoTarefa.value);
    wrapForcar.hidden = !tem;
    if (!tem) {
      chkForcar.checked = false;
      st.forcarModelo = false;
    }
    wrapForcar.classList.toggle('ativo', Boolean(chkForcar.checked));
  }

  function atualizarRotulosModeloEsforco(opcoes = opcoesAtuais(), opts = {}) {
    const roteado = emModoRoteado();
    const f = funcionarioAlvo();
    const temEquipe = funcionariosAtivos().length > 0;

    const modAtual = selModeloTarefa.value;
    const itensMod = [
      { valor: '', nome: rotuloPadraoModelo({ funcionario: f, temEquipe, modoDireto: !roteado }) },
      ...opcoes.modelosTarefa,
    ];
    preencherSelect(selModeloTarefa, itensMod, modAtual, opts);

    const esfAtual = selEsforcoTarefa.value;
    const esfs = opcoesEsforcoParaModelo(opcoes, selModeloTarefa.value);
    const itensEsf = [
      { valor: '', nome: rotuloPadraoEsforco({ modeloAtual: selModeloTarefa.value, funcionario: f, temEquipe, modoDireto: !roteado }) },
      ...esfs,
    ];
    preencherSelect(selEsforcoTarefa, itensEsf, esfAtual, opts);
    pintarForcar();
  }

  function atualizarSelectFuncionarios(opts = {}) {
    const ativos = funcionariosAtivos();
    const atual = selFunc.value;
    const itens = [
      { valor: '', nome: 'Automático (roteador)' },
      ...ativos.map((f) => ({
        valor: String(f.id),
        nome: f.modelo ? `@${f.slug} · ${f.modelo}` : `@${f.slug} · ${f.nome}`,
      })),
      { valor: '__direto__', nome: 'Sessão direta no motor' },
    ];
    preencherSelect(selFunc, itens, atual, opts);
    pintarAvatarFunc();
  }

  function atualizarSelectOnde(opts = {}) {
    const atual = selOnde.value;
    const nos = logado() ? v.nosAutorizados() : [];
    const pcs = (Array.isArray(st.desktopNos) ? st.desktopNos : []).filter((p) => p && p.estado !== 'revogado');
    const itens = [
      { valor: '', nome: 'Remoto · VPS (padrão)' },
      ...nos.map((n) => ({
        valor: `no:${n.no}`,
        nome: `Máquina · ${rotuloNo(n) || txt(n.no)} · ${ROTULO_CONEXAO[n.estado_conexao] || txt(n.estado_conexao)}`,
      })),
      ...pcs.map((p) => {
        const online = p.online === true || p.estado === 'online' || (p.ultimo_visto_em && Date.now() - Number(p.ultimo_visto_em) <= JANELA_PC_ONLINE_MS);
        return {
          valor: `pc:${p.id}`,
          nome: `No PC · ${txt(p.nome, p.slug || `PC ${p.id}`)} (${online ? 'online' : 'fila'})`,
        };
      }),
    ];
    preencherSelect(selOnde, itens, atual, opts);
  }

  function atualizarSelectContas(opts = {}) {
    const agenteFiltro = emModoRoteado() ? '' : v.selAgente.value;
    const ops = opcoesContasParaAgente(st.contas, agenteFiltro);
    if (!ops.length) {
      parConta.hidden = true;
      if (parPerfil) parPerfil.hidden = false;
      limparSelect(selConta);
      return;
    }
    parConta.hidden = false;
    if (parPerfil) parPerfil.hidden = true;
    const atual = selConta.value;
    const itens = [
      { valor: '', nome: 'Padrão automático' },
      ...ops.map((o) => ({ valor: o.id, nome: o.rotulo, disabled: !o.disponivel })),
    ];
    preencherSelect(selConta, itens, atual, opts);
  }

  function atualizarAjustes(opts = {}) {
    if (!temRoteadorConfig(st.orqEstado)) {
      elAjustes.hidden = true;
      elAjustes.open = false;
      resumoRot.textContent = 'Roteador';
      resumoRot.title = '';
      detalheAjustes.hidden = true;
      detalheAjustes.textContent = '';
      notaPermissao.hidden = true;
      notaPermissao.textContent = '';
      notaPermissao.className = 'caixa-ajustes-nota';
      notaEntrega.hidden = true;
      notaEntrega.textContent = '';
      erroAjustes.hidden = true;
      erroAjustes.textContent = '';
      limparSelect(selRotModelo);
      limparSelect(selRotEsforco);
      limparSelect(selPermissao);
      return;
    }
    elAjustes.hidden = false;
    const eu = st.orqEstado.eu || {};
    const opcoes = opcoesAtuais();
    const res = resumoAjustesRoteador(st.orqEstado, opcoes);
    elAjustes.setAttribute('data-roteador', res.ligado ? 'ligado' : 'parado');
    resumoRot.textContent = res.texto;
    resumoRot.title = res.motivo ? `${res.detalhe} · ${res.motivo}` : res.detalhe;
    detalheAjustes.hidden = !res.detalhe;
    detalheAjustes.textContent = res.motivo ? `${res.detalhe} (${res.motivo})` : res.detalhe;

    const modRot = txt(eu.modelo, 'jev');
    preencherSelect(selRotModelo, opcoes.modelosRoteador, modRot, opts);
    const esfRot = txt(eu.esforco, 'low');
    preencherSelect(selRotEsforco, opcoes.esforcos, esfRot, opts);
    selRotEsforco.disabled = modRot === 'jev' || modRot.includes('/');

    chkAbertas.checked = Boolean(eu.considerar_abertas);
    const ent = estadoEntregaServidor(eu);
    const entregaOn = ent.ligada;
    chkEntrega.checked = entregaOn;
    chkEntrega.disabled = ent.travada;
    wrapEntrega.setAttribute('data-travado', ent.travada ? '1' : '0');
    wrapEntrega.title = ent.dica;
    rotEntrega.textContent = ent.rotulo;
    notaEntrega.hidden = !ent.aviso;
    notaEntrega.textContent = ent.aviso;
    chkAutoRetomar.checked = Boolean(eu.auto_retomar);
    chkAutoRetomar.disabled = !entregaOn;
    wrapAutoRetomar.setAttribute('data-desabilitado', entregaOn ? '0' : '1');
    chkGancho.checked = Boolean(eu.gancho_turno);

    const permVal = txt(eu.permissao, 'auto');
    preencherSelect(selPermissao, opcoes.permissoes, permVal, opts);
    const permObj = opcoes.permissoes.find((p) => p.valor === permVal);
    const modoFora = st.orqEstado.modo_fora;
    if (modoFora && modoFora.aviso) {
      notaPermissao.hidden = false;
      notaPermissao.className = 'caixa-ajustes-nota alerta-modo';
      notaPermissao.textContent = `Permissões fora do escolhido: ${txt(modoFora.aviso)}${modoFora.vezes > 1 ? ` (${modoFora.vezes} seguidas)` : ''}.`;
    } else if (permObj && permObj.dica) {
      notaPermissao.hidden = false;
      notaPermissao.className = 'caixa-ajustes-nota';
      notaPermissao.textContent = `${permObj.nome}: ${permObj.dica}.`;
    } else {
      notaPermissao.hidden = true;
      notaPermissao.textContent = '';
    }
  }

  let ultimoTotalItensVisiveis = 0;

  function itemCombinaFiltro(it) {
    const q = normalizarBusca(v.busca || '').trim();
    const quem = normalizarBusca(v.quem || '').trim().replace(/^@+/, '');
    const quemLimpo = txt(it.quem).trim().replace(/^@+/, '').toLowerCase();
    const funcItem = st.funcionarios.find((f) => f && f.slug && f.slug.toLowerCase() === (txt(it.funcionario_slug).trim().toLowerCase() || quemLimpo)) || null;
    if (quem) {
      const camposQuem = [
        it.modelo_tarefa,
        it.quem,
        it.funcionario_slug,
        funcItem && funcItem.slug,
      ].map((x) => normalizarBusca(x));
      if (!camposQuem.some((c) => c === quem || c.startsWith(`${quem}/`) || c === `@${quem}`)) return false;
    }
    if (q) {
      const tudo = normalizarBusca([
        it.id,
        it.texto,
        it.quem,
        it.funcionario_slug,
        it.funcionario_nome,
        funcItem && funcItem.nome,
        funcItem && funcItem.slug,
        it.conversa_titulo,
        it.modelo_tarefa,
        it.esforco_tarefa,
        it.motivo,
        it.erro,
        it.estado,
      ].map((x) => txt(x)).join(' '));
      if (!tudo.includes(q)) return false;
    }
    return true;
  }

  function atualizarItensRoteados() {
    const brutos = st.orqEstado && Array.isArray(st.orqEstado.itens) ? st.orqEstado.itens : [];
    const ativos = brutos.filter((it) => it && !st.desfazerPendentes.has(String(it.id)) && ['pendente', 'roteando', 'decidido', 'entregando', 'erro'].includes(txt(it.estado)));
    const filtrando = Boolean(txt(v.busca).trim() || txt(v.quem).trim());
    const visiveis = filtrando ? ativos.filter(itemCombinaFiltro) : ativos;
    ultimoTotalItensVisiveis = visiveis.length;
    if (!visiveis.length) {
      secItens.hidden = true;
      contItens.textContent = '0';
      btDescartarErros.hidden = true;
      listaItens.replaceChildren();
      return;
    }
    secItens.hidden = false;
    contItens.textContent = filtrando && visiveis.length !== ativos.length
      ? `${visiveis.length}/${ativos.length}`
      : String(visiveis.length);
    const erros = visiveis.filter((it) => {
      const est = txt(it.estado);
      return est === 'erro' || (est === 'decidido' && Boolean(txt(it.erro)));
    });
    btDescartarErros.hidden = !(podeEscrever() && erros.length >= 2);
    btDescartarErros.disabled = st.descartandoLote;
    definirRotuloBotao(btDescartarErros, st.descartandoLote ? 'Descartando…' : `Descartar com erro (${erros.length})`);
    limpar(listaItens, visiveis.map((it) => {
      const est = txt(it.estado, 'pendente');
      const temErro = Boolean(txt(it.erro));
      const classeSelo = est === 'erro' || (est === 'decidido' && temErro) ? 'erro' : est === 'entregando' || est === 'roteando' ? 'ok' : 'vez';
      const meta = [
        txt(it.quem),
        txt(it.modelo_tarefa),
        txt(it.esforco_tarefa),
        txt(it.motivo),
      ].filter(Boolean);
      const acoes = [];
      const emVoo = st.roteandoIds.has(String(it.id));
      const descartando = st.descartandoIds.has(String(it.id));
      const travado = emVoo || descartando || st.descartandoLote;
      if (podeEscrever() && (est === 'erro' || est === 'pendente' || (est === 'decidido' && temErro))) {
        acoes.push(botao(emVoo ? 'Roteando…' : 'Rotear de novo', {
          classe: 'pequeno',
          disabled: travado,
          'data-acao': 'rotear-de-novo',
          'data-item': String(it.id),
        }, () => rotearDeNovo(it.id)));
      }
      if (podeEscrever() && (est === 'erro' || (est === 'decidido' && temErro))) {
        acoes.push(botao(descartando ? 'Descartando…' : 'Descartar', {
          classe: 'fantasma pequeno',
          disabled: travado,
          'data-acao': 'descartar-item',
          'data-item': String(it.id),
        }, () => descartarItem(it.id)));
      }
      if (it.conversa_id) {
        acoes.push(botao('Ver conversas', { classe: 'fantasma pequeno', 'data-acao': 'item-abrir-conversa' }, () => {
          emitir('navegar', { vista: 'conversas' });
        }));
      }
      const quemLimpo = txt(it.quem).trim().replace(/^@+/, '').toLowerCase();
      const funcItem = st.funcionarios.find((f) => f && f.slug && f.slug.toLowerCase() === (txt(it.funcionario_slug).trim().toLowerCase() || quemLimpo)) || null;
      const espSlug = txt(it.funcionario_slug || (funcItem && funcItem.slug)).trim().replace(/^@+/, '');
      const espNome = txt(it.funcionario_nome || (funcItem && funcItem.nome)).trim();
      const espSub = espSlug && espNome && espNome.toLowerCase() !== espSlug.toLowerCase() ? `@${espSlug}` : '';
      const espChip = (espNome || espSlug)
        ? h('span.caixa-item-esp', h('span.esp-nome', espNome || `@${espSlug}`), espSub ? h('span.esp-slug.mono', espSub) : null)
        : null;
      return h('li.cartao.caixa-item-orq', { 'data-orq-item': String(it.id), 'data-estado': est },
        h('div.caixa-item-topo',
          h('span', { classe: `selo ${classeSelo}` }, ROTULO_ITEM_ESTADO[est] || est),
          espChip,
          it.conversa_titulo ? h('span.apoio', txt(it.conversa_titulo)) : null,
        ),
        h('p.caixa-item-texto', txt(it.texto).slice(0, 280)),
        meta.length ? h('div.caixa-item-meta', meta.map((m) => h('span', m))) : null,
        it.erro ? h('p.caixa-item-erro', txt(it.erro)) : null,
        acoes.length ? h('div.caixa-item-acoes', acoes) : null,
      );
    }));
  }

  function atualizarBotao() {
    const q = st.agendando ? ctrlQuando.ler() : null;
    if (st.enviando) {
      v.btMandar.disabled = true;
      definirRotuloBotao(v.btMandar, q ? 'Agendando…' : 'Mandando…');
      return;
    }
    const roteado = emModoRoteado();
    const conectado = v.nosAutorizados().some((n) => n.estado_conexao === 'conectado');
    v.btMandar.disabled = !(roteado || st.agendando || conectado);
    definirRotuloBotao(v.btMandar, q ? 'Agendar' : 'Mandar');
    v.btMandar.title = q
      ? `Sai ${formatarHoraAgendada(q.quandoMs, Date.now(), q.fuso)}${q.repetir ? `, ${rotuloRepetir(q.repetir)}` : ''}`
      : '';
  }

  function atualizarEstadoAgendar() {
    elQuando.hidden = !st.agendando;
    titQuando.textContent = `Agendar envio (${fusoPadrao()})`;
    notaQuandoDireto.hidden = emModoRoteado();
    v.btAgendar.setAttribute('aria-expanded', st.agendando ? 'true' : 'false');
    atualizarBotao();
  }

  function alternarAgendar() {
    st.agendando = !st.agendando;
    atualizarEstadoAgendar();
    if (st.agendando) ctrlQuando.focar();
  }

  function fecharAgendar() {
    st.agendando = false;
    atualizarEstadoAgendar();
  }

  function atualizarSugestaoMuse() {
    const museDetectado = Boolean(st.museDisp && st.museDisp.museDetectado);
    const chromeConectado = Boolean(st.museDisp && st.museDisp.disponivel);
    const mostrar = deveSugerirAgenteMuse({
      museDetectado,
      mencaoNoTexto: textoMencionaMuse(v.campoTexto && v.campoTexto.value),
      chromeConectado,
      temMuse: temAgenteMuse(st.funcionarios),
      dispensado: sugestaoMuseDispensada(),
      podeCriar: souAdmin() && podeEscrever(),
    });
    if (!mostrar) {
      elSugestaoMuse.hidden = true;
      elSugestaoMuse.removeAttribute('data-modo-muse');
      limpar(elSugestaoMuse);
      return;
    }
    const modo = museDetectado ? 'detectado' : 'mencao';
    if (!elSugestaoMuse.hidden && elSugestaoMuse.getAttribute('data-modo-muse') === modo) return;
    elSugestaoMuse.setAttribute('data-modo-muse', modo);
    elSugestaoMuse.hidden = false;
    limpar(elSugestaoMuse, renderBannerSugestaoMuse({
      contexto: 'caixa',
      porMencao: !museDetectado,
      aoCriar: async ({ chave, renovarChave }) => {
        try {
          const r = await criarAgenteMuse({ chave });
          await carregarDados(true);
          const fMuse = funcionariosAtivos().find((f) => f.slug.toLowerCase() === 'muse')
            || (r.funcionario ? normalizarFuncionarioCaixa(r.funcionario) : null);
          if (fMuse && opcoesDeSelect(selFunc).some((o) => o.value === String(fMuse.id))) {
            selFunc.value = String(fMuse.id);
            pintarAvatarFunc();
            atualizarRotulosModeloEsforco();
          } else if (v.campoTexto && !v.campoTexto.value.trim()) {
            v.campoTexto.value = '@muse ';
            v.campoTexto.focus();
          }
          atualizarSugestaoMuse();
          avisar('Agente @muse criado. Já pode mandar sua tarefa no chat.');
        } catch (e) {
          if (!e || !e.rede) renovarChave();
          avisar(mensagemAmigavel(e), true);
        }
      },
      aoDispensar: () => atualizarSugestaoMuse(),
    }));
  }

  function sincronizarLayout(opts = {}) {
    const roteado = emModoRoteado();
    const suportado = suportaCaixaRoteada(st.orqEstado, st.funcionarios);
    v.elCompor.classList.toggle('caixa-modo-roteado', roteado);
    elEscolhas.hidden = !suportado;
    wrapOnde.hidden = !roteado;
    wrapModelo.hidden = !roteado;

    if (grupoAgente) grupoAgente.hidden = roteado;
    if (grupoNo) grupoNo.hidden = roteado;
    parPasta.hidden = !roteado;
    titQuando.textContent = `Agendar envio (${fusoPadrao()})`;
    notaQuandoDireto.hidden = roteado;

    if (v.campoTexto) {
      v.campoTexto.placeholder = roteado ? PLACEHOLDER_ROTEADO : PLACEHOLDER_DIRETO;
    }
    if (roteado && v.avisoSemMaquina) {
      v.avisoSemMaquina.hidden = true;
    }

    atualizarSelectFuncionarios(opts);
    atualizarSelectOnde(opts);
    atualizarRotulosModeloEsforco(opcoesAtuais(), opts);
    atualizarSelectContas(opts);
    atualizarAjustes(opts);
    atualizarItensRoteados();
    atualizarBotao();
    atualizarIndicadorOpcoes();
    atualizarSugestaoMuse();
    if (v.escritorioVivo) v.escritorioVivo.atualizar(st.funcionarios);
    if (v.cotasMostrador) v.cotasMostrador.atualizarFila(st.fila);
    if (v.caixaQuadro) v.caixaQuadro.render();
  }

  // --- Persistência de configurações no servidor (/api/orq/configurar) ---
  async function salvarConfig(patch, { origem = 'ajustes', prevBarra = null } = {}) {
    if (!logado()) return;
    erroAjustes.hidden = true;
    erroAjustes.textContent = '';
    if (origem === 'barra') v.erroComp('');
    const ger = estado.geracaoArea;
    const area = estado.areaAtiva;
    const euAnt = st.orqEstado && st.orqEstado.eu ? { ...st.orqEstado.eu } : null;
    if (st.orqEstado && st.orqEstado.eu) Object.assign(st.orqEstado.eu, patch);
    atualizarAjustes();
    try {
      const { dados } = await chamar('/api/orq/configurar', { metodo: 'POST', corpo: patch });
      if (!aindaValido(ger, area)) return;
      if (dados && typeof dados === 'object') {
        if (!st.orqEstado) st.orqEstado = {};
        st.orqEstado.eu = { ...(st.orqEstado.eu || {}), ...dados };
        if (estado.orqEstado) estado.orqEstado.eu = st.orqEstado.eu;
      }
      atualizarAjustes();
    } catch (e) {
      if (!aindaValido(ger, area)) return;
      if (euAnt && st.orqEstado) st.orqEstado.eu = euAnt;
      if (prevBarra) {
        if (prevBarra.modelo !== undefined) selModeloTarefa.value = prevBarra.modelo;
        atualizarRotulosModeloEsforco(opcoesAtuais(), { manterFoco: false });
        if (prevBarra.esforco !== undefined) selEsforcoTarefa.value = prevBarra.esforco;
        pintarForcar();
      }
      atualizarAjustes({ manterFoco: false });
      if (!(e instanceof ErroApi && e.status === 401)) {
        const msg = `Não deu para salvar ajuste: ${mensagemAmigavel(e)}`;
        erroAjustes.hidden = false;
        erroAjustes.textContent = msg;
        if (origem === 'barra' || !elAjustes.open) v.erroComp(msg);
      }
    }
  }

  async function rotearDeNovo(itemId) {
    const chave = String(itemId);
    if (!podeEscrever() || st.roteandoIds.has(chave) || st.descartandoIds.has(chave) || st.descartandoLote) return;
    v.erroComp('');
    st.roteandoIds.add(chave);
    atualizarItensRoteados();
    if (v.caixaQuadro) v.caixaQuadro.render();
    const ger = estado.geracaoArea;
    const area = estado.areaAtiva;
    try {
      await chamar(`/api/orq/itens/${enc(itemId)}/destinar`, { metodo: 'POST', corpo: { rotear: true } });
      if (!aindaValido(ger, area)) return;
      await recarregarEstadoCaixa();
    } catch (e) {
      if (!aindaValido(ger, area)) return;
      if (!(e instanceof ErroApi && e.status === 401)) {
        const msg = `Não deu para rotear de novo: ${mensagemAmigavel(e)}`;
        if (v.elCompor && !v.elCompor.hidden) v.erroComp(msg);
        else avisar(msg, true);
        // Sincroniza a lista após 409/erro para tirar cartões obsoletos da tela.
        await recarregarEstadoCaixa();
      }
    } finally {
      st.roteandoIds.delete(chave);
      if (aindaValido(ger, area)) {
        atualizarItensRoteados();
        if (v.caixaQuadro) v.caixaQuadro.render();
      }
    }
  }

  async function efetivarDescarte(itemId, ger, area) {
    const chave = String(itemId);
    st.descartandoIds.add(chave);
    atualizarItensRoteados();
    if (v.caixaQuadro) v.caixaQuadro.render();
    try {
      await chamar(`/api/orq/itens/${enc(itemId)}/descartar`, { metodo: 'POST', corpo: {} });
      if (!aindaValido(ger, area)) return;
      await recarregarEstadoCaixa();
    } catch (e) {
      if (!aindaValido(ger, area)) return;
      if (!(e instanceof ErroApi && e.status === 401)) {
        const msg = `Não deu para descartar a mensagem: ${mensagemAmigavel(e)}`;
        if (v.elCompor && !v.elCompor.hidden) v.erroComp(msg);
        else avisar(msg, true);
        await recarregarEstadoCaixa();
      }
    } finally {
      st.descartandoIds.delete(chave);
      if (aindaValido(ger, area)) {
        atualizarItensRoteados();
        if (v.caixaQuadro) v.caixaQuadro.render();
      }
    }
  }

  function confirmarDesfazeresCaixa() {
    for (const [, p] of [...st.desfazerPendentes]) p.confirmar();
    st.desfazerPendentes.clear();
  }

  function cancelarDesfazeresCaixa() {
    for (const [, p] of [...st.desfazerPendentes]) p.cancelar(false);
    st.desfazerPendentes.clear();
  }

  async function descartarItem(itemId, opc = {}) {
    const chave = String(itemId);
    if (!podeEscrever() || st.descartandoIds.has(chave) || st.roteandoIds.has(chave) || st.descartandoLote || st.desfazerPendentes.has(chave)) return;
    v.erroComp('');
    const ger = estado.geracaoArea;
    const area = estado.areaAtiva;
    const atraso = Number.isFinite(opc.desfazerMs)
      ? opc.desfazerMs
      : (Number.isFinite(v.caixaDesfazerMs) ? v.caixaDesfazerMs : 5000);
    if (atraso <= 0) {
      return efetivarDescarte(itemId, ger, area);
    }
    const cardEl = (listaItens && listaItens.querySelector && listaItens.querySelector(`[data-orq-item="${chave}"]`)) || null;
    const registro = { timer: null, feito: false, confirmar: null, cancelar: null };
    registro.confirmar = () => {
      if (registro.feito) return;
      registro.feito = true;
      if (registro.timer) clearTimeout(registro.timer);
      st.desfazerPendentes.delete(chave);
      efetivarDescarte(itemId, ger, area);
    };
    registro.cancelar = (redesenhar = true) => {
      if (registro.feito) return;
      registro.feito = true;
      if (registro.timer) clearTimeout(registro.timer);
      st.desfazerPendentes.delete(chave);
      if (redesenhar && aindaValido(ger, area)) {
        atualizarItensRoteados();
        if (v.caixaQuadro) v.caixaQuadro.render();
      }
    };
    st.desfazerPendentes.set(chave, registro);
    const aplicarSaida = () => {
      if (registro.feito) return;
      atualizarItensRoteados();
      if (v.caixaQuadro) v.caixaQuadro.render();
    };
    if (cardEl) {
      cardEl.setAttribute('data-saindo', '1');
      animarSaida(cardEl, () => aplicarSaida(), { duracao: 160 });
    } else {
      aplicarSaida();
    }
    registro.timer = setTimeout(() => registro.confirmar(), atraso);
    if (registro.timer && typeof registro.timer.unref === 'function') registro.timer.unref();
    avisar('Pedido descartado.', {
      duracaoMs: atraso,
      acaoRotulo: 'Desfazer',
      aoAcao: () => registro.cancelar(true),
    });
  }

  async function descartarTodosComErro() {
    if (!podeEscrever() || st.descartandoLote) return;
    const brutos = st.orqEstado && Array.isArray(st.orqEstado.itens) ? st.orqEstado.itens : [];
    const ids = brutos
      .filter((it) => it && (txt(it.estado) === 'erro' || (txt(it.estado) === 'decidido' && Boolean(txt(it.erro)))))
      .map((it) => it.id);
    if (!ids.length) return;
    v.erroComp('');
    st.descartandoLote = true;
    atualizarItensRoteados();
    const ger = estado.geracaoArea;
    const area = estado.areaAtiva;
    try {
      for (const id of ids) {
        if (!aindaValido(ger, area)) return;
        await chamar(`/api/orq/itens/${enc(id)}/descartar`, { metodo: 'POST', corpo: {} });
      }
      if (!aindaValido(ger, area)) return;
      await recarregarEstadoCaixa();
    } catch (e) {
      if (!aindaValido(ger, area)) return;
      if (!(e instanceof ErroApi && e.status === 401)) {
        const msg = `Não deu para descartar as mensagens com erro: ${mensagemAmigavel(e)}`;
        if (v.elCompor && !v.elCompor.hidden) v.erroComp(msg);
        else avisar(msg, true);
      }
      await recarregarEstadoCaixa();
    } finally {
      st.descartandoLote = false;
      if (aindaValido(ger, area)) atualizarItensRoteados();
    }
  }

  async function recarregarEstadoCaixa() {
    if (!logado()) return;
    const ger = estado.geracaoArea;
    const area = estado.areaAtiva;
    try {
      const { dados } = await api.orqEstado(area, 'caixa', '', sinalAreaAtual());
      if (!aindaValido(ger, area)) return;
      st.orqEstado = dados;
      estado.orqEstado = dados;
      aplicarPreferenciasIniciais(dados);
      sincronizarLayout();
    } catch { /* mantém último estado conhecido */ }
  }

  function aplicarPreferenciasIniciais(dados) {
    if (!dados || !dados.eu) return;
    if (typeof document === 'undefined' || document.activeElement !== selModeloTarefa) {
      const mt = txt(dados.eu.modelo_tarefa);
      if (mt && selModeloTarefa.value !== mt) {
        const opcoes = normalizarOpcoesRoteador(dados, modelosSondadosNo());
        atualizarRotulosModeloEsforco(opcoes);
        if (opcoesDeSelect(selModeloTarefa).some((o) => o.value === mt)) selModeloTarefa.value = mt;
      }
    }
    if (typeof document === 'undefined' || document.activeElement !== selEsforcoTarefa) {
      const et = txt(dados.eu.esforco_tarefa);
      if (et && selEsforcoTarefa.value !== et) {
        atualizarRotulosModeloEsforco();
        if (opcoesDeSelect(selEsforcoTarefa).some((o) => o.value === et)) selEsforcoTarefa.value = et;
      }
    }
    pintarForcar();
  }

  async function carregarDados(forcar = false) {
    if (!logado() || ehSoApps() || !vistaVisivel(v.raiz)) return;
    const ger = estado.geracaoArea;
    const area = estado.areaAtiva || '';
    const chave = `${ger}:${area}`;
    if (!forcar && (st.carregando || st.chaveCarga === chave)) return;
    st.carregando = true;
    st.chaveCarga = chave;
    const sinal = sinalAreaAtual();
    const seguro = (url) => chamar(url, { sinal }).then((r) => r.dados, () => null);
    try {
      const [eq, est, desk, cnts] = await Promise.all([
        seguro('/api/orq/equipe'),
        api.orqEstado(area, 'caixa', '', sinal).then((r) => r.dados, () => null),
        seguro('/api/orq/desktop/resumo'),
        seguro('/api/v1/config/agentes/contas'),
      ]);
      if (!aindaValido(ger, area)) return;
      if (eq && Array.isArray(eq.funcionarios)) {
        st.funcionarios = eq.funcionarios.map(normalizarFuncionarioCaixa).filter(Boolean);
      }
      if (souAdmin() && podeEscrever() && !temAgenteMuse(st.funcionarios) && !sugestaoMuseDispensada() && (forcar || st.museChecadoChave !== chave)) {
        st.museChecadoChave = chave;
        consultarDisponibilidadeMuse({ sinal }).then((disp) => {
          if (!aindaValido(ger, area)) return;
          st.museDisp = disp;
          atualizarSugestaoMuse();
        }, () => {});
      }
      if (est && typeof est === 'object') {
        st.orqEstado = est;
        estado.orqEstado = est;
        aplicarPreferenciasIniciais(est);
      } else if (estado.orqEstado) {
        st.orqEstado = estado.orqEstado;
      }
      if (desk && Array.isArray(desk.nos)) {
        st.desktopNos = desk.nos;
      }
      if (cnts && Array.isArray(cnts.contas)) {
        st.contas = cnts.contas;
      }
      st.fila = cnts && cnts.fila && typeof cnts.fila === 'object' ? cnts.fila : null;
      if (!(st.orqEstado && typeof st.orqEstado.fuso === 'string' && st.orqEstado.fuso.trim())) {
        await garantirFusoEmpresa(sinal);
        if (!aindaValido(ger, area)) return;
      }
      sincronizarLayout();
    } finally {
      if (st.chaveCarga === chave) st.carregando = false;
    }
  }

  // --- Envio unificado (Agendar inline, Modo Direto EP10-09 ou Modo Roteado; false cai no POST /api/v1/sessoes legado) ---
  async function enviar() {
    if (st.enviando) return true;
    const agendandoAgora = st.agendando;
    const roteadoAgora = emModoRoteado();
    // A2: quando contas EP10-09 estão ativas (`!parConta.hidden`), `parPerfil` fica oculto — tratamos aqui mesmo
    // tanto com conta escolhida quanto em "Padrão automático" (`selConta.value === ''`, omitindo `perfil`).
    const envioDiretoComContas = !agendandoAgora && !roteadoAgora && !parConta.hidden;
    if (!agendandoAgora && !roteadoAgora && !envioDiretoComContas) return false;

    v.erroComp('');
    elAgendou.hidden = true;
    const ger = estado.geracaoArea;
    const area = estado.areaAtiva;

    // 0. Modo Direto com contas EP10-09 Fase B (com conta_id explícita ou Padrão automático sem perfil legado)
    if (envioDiretoComContas) {
      const contaDireta = selConta.value;
      const texto = v.campoTexto.value.trim();
      const no = v.selNo.value;
      const agente = v.selAgente.value;
      const pasta = v.campoPasta.value.trim();
      if (!no || !agente) {
        v.erroComp('Escolha uma máquina conectada e um agente.');
        return true;
      }
      if (!/^(\/|[A-Za-z]:[\\/])/.test(pasta)) {
        v.erroComp('Informe o caminho absoluto da pasta de trabalho.');
        return true;
      }
      if (texto && bytesUtf8(texto) > LIMITE_TEXTO) {
        v.erroComp('O pedido passa do limite de 200.000 bytes.');
        return true;
      }
      let corpo = {
        no,
        agente,
        pasta,
        area,
        modo: { classe: v.selModo.value || 'pergunta_sempre' },
      };
      if (contaDireta) corpo.conta_id = contaDireta;
      if (v.selModelo.value) corpo.modelo = v.selModelo.value;
      if (v.selEsforco.value) corpo.esforco = v.selEsforco.value;
      // com o áudio a caminho o texto só chega no prepararBase: o pedido já leva origem e contexto da tela
      if (texto || (v.ditado && v.ditado.pendente())) {
        corpo.primeiro_pedido = { texto };
        if (v.rascunhoApp) corpo.primeiro_pedido.origem_entrada = 'compartilhar';
        if (v.contextoTelaAnexado) corpo.primeiro_pedido.contexto_tela = v.contextoTelaAnexado;
      }
      corpo = await prepararBase(v, corpo);
      if (!corpo) return true;
      const textoEnviado = txt(corpo.primeiro_pedido && corpo.primeiro_pedido.texto);
      const ass = JSON.stringify(corpo);
      if (ass !== v.assinatura || v.intencao.concluida) {
        v.intencao = new Intencao();
        v.assinatura = ass;
      }
      salvarPastaNo(no, pasta, area);
      st.enviando = true;
      atualizarBotao();
      try {
        const r = await v.intencao.executar('/api/v1/sessoes', { metodo: 'POST', corpo });
        if (!r) return true;
        if (!aindaValido(ger, area)) {
          if (logado()) avisar('O pedido foi aberto na área em que você clicou; ele aparece lá.');
          return true;
        }
        enviadoBase(v);
        if (r.status === 202 || r.dados.em_andamento) {
          v.campoTexto.value = '';
          avisar('Pedido aceito pela máquina; a conversa aparece assim que abrir.');
          return true;
        }
        const res = resultadoDe(r.dados);
        const id = typeof r.dados.sessao === 'string' ? r.dados.sessao : res.sessao;
        v.campoTexto.value = '';
        v.rascunhoApp = null;
        v.contextoTelaAnexado = null;
        v.atualizarPonteApps();
        if (typeof id === 'string') {
          atualizarSessao(id, {
            sessao: id,
            no: corpo.no,
            agente: corpo.agente,
            pasta: corpo.pasta,
            area,
            estado: textoEnviado ? 'rodando' : 'livre',
            modo: res.modo,
            modelo: res.modelo,
            titulo: textoEnviado ? textoEnviado.slice(0, 80) : undefined,
            ultima_atividade: new Date().toISOString(),
          });
          emitir('abrir-sessao', { sessao: id, origem: v.btMandar });
        }
      } catch (e) {
        if (e instanceof ErroApi && e.status === 401) return true;
        if (!aindaValido(ger, area)) return true;
        v.erroComp(`${mensagemAmigavel(e)}${e && e.codigo ? ` (código ${e.codigo})` : ''}${e && e.rede ? ' Tente de novo com a mesma chave.' : ''}`);
      } finally {
        st.enviando = false;
        atualizarBotao();
      }
      return true;
    }

    // 1. Fluxo Agendar inline (vale tanto no modo roteado quanto no modo direto)
    if (agendandoAgora) {
      const q = ctrlQuando.ler();
      if (!q || q.quandoMs <= Date.now()) {
        v.erroComp('Escolha uma data e hora no futuro (ou feche o Agendar para mandar agora).');
        return true;
      }
      if (v.gavetaAnexos && (v.gavetaAnexos.pendentes() || v.gavetaAnexos.ids().length)) {
        v.erroComp('Pedido agendado não leva anexo: remova os anexos ou feche o Agendar para mandar agora.');
        return true;
      }
      if (v.ditado && v.ditado.pendente()) {
        if ((await v.ditado.pararEInserir()) === null) return true;
      }
      const bruto = v.campoTexto.value.trim();
      if (!bruto) {
        v.erroComp('Escreva o pedido que vai sair na hora marcada.');
        v.campoTexto.focus();
        return true;
      }
      if ([...bruto].length > LIMITE_TEXTO_AGENDADO) {
        v.erroComp('O pedido agendado passa do limite de 8.000 caracteres.');
        return true;
      }
      const textoFinal = await protegerSegredos(bruto);
      if (textoFinal === null) return true;

      const f = funcionarioAlvo();
      const corpo = montarCorpoAgendado({
        texto: textoFinal,
        quando: q,
        funcionarioId: f ? f.idNum : null,
        modeloTarefa: selModeloTarefa.value,
        esforcoTarefa: selEsforcoTarefa.value,
        modoDireto: !roteadoAgora,
        area,
      });

      const assAg = JSON.stringify(corpo);
      if (assAg !== st.assinaturaAgendar || st.intencaoAgendar.concluida) {
        st.intencaoAgendar = new Intencao();
        st.assinaturaAgendar = assAg;
      }

      st.enviando = true;
      atualizarBotao();
      try {
        const r = await st.intencaoAgendar.executar('/api/v1/agenda/agendados', { metodo: 'POST', corpo });
        if (!r || !aindaValido(ger, area)) return true;
        const dados = r.dados || {};
        const criado = dados.agendado || dados.resultado || dados;
        v.campoTexto.value = '';
        enviadoBase(v);
        ctrlQuando.limpar();
        fecharAgendar();
        txtAgendou.textContent = `Agendado para ${formatarHoraAgendada(q.quandoMs, Date.now(), q.fuso)}${q.repetir ? `, ${rotuloRepetir(q.repetir)}` : ''}.`;
        btVerAgendados.hidden = false;
        elAgendou.hidden = false;
        avisarComLink(criado, q);
      } catch (e) {
        if (e instanceof ErroApi && e.status === 401) return true;
        if (!aindaValido(ger, area)) return true;
        v.erroComp(`${mensagemAmigavel(e)}${e && e.codigo ? ` (código ${e.codigo})` : ''}${e && e.rede ? ' Tente de novo com a mesma chave.' : ''}`);
      } finally {
        st.enviando = false;
        atualizarBotao();
      }
      return true;
    }

    // 2. Fluxo Caixa Roteada (POST /api/orq/itens)
    const corpoBase = {};
    if (v.rascunhoApp) corpoBase.primeiro_pedido = { origem_entrada: 'compartilhar' };
    if (v.contextoTelaAnexado) corpoBase.primeiro_pedido = { ...(corpoBase.primeiro_pedido || {}), contexto_tela: v.contextoTelaAnexado };
    const prep = await prepararBase(v, corpoBase);
    if (!prep) return true;
    const pp = prep.primeiro_pedido || {};
    const texto = txt(pp.texto).trim();
    const anexosIds = Array.isArray(pp.anexos_ids) ? pp.anexos_ids : [];
    if (!texto) {
      v.erroComp(anexosIds.length
        ? 'Escreva o que é para fazer com o anexo para o roteador escolher a conversa.'
        : 'Escreva o pedido antes de mandar.');
      v.campoTexto.focus();
      return true;
    }
    if (bytesUtf8(texto) > LIMITE_TEXTO) {
      v.erroComp('O pedido passa do limite de 200.000 bytes.');
      return true;
    }

    const f = funcionarioAlvo();
    const corpo = montarCorpoItem({
      texto,
      funcionarioId: f ? f.idNum : null,
      modeloTarefa: selModeloTarefa.value,
      esforcoTarefa: selEsforcoTarefa.value,
      forcarModelo: Boolean(chkForcar.checked),
      onde: selOnde.value,
      pasta: String(campoPastaRoteada.value || '').trim(),
      contaId: selConta.value,
      modo: v.selModo.value && v.selModo.value !== 'pergunta_sempre' ? v.selModo.value : '',
      anexosIds,
      area,
      origemEntrada: pp.origem_entrada,
      auxiliadoPorDitado: Boolean(pp.auxiliado_por_ditado),
      contextoTela: pp.contexto_tela,
    });

    const ass = JSON.stringify(corpo);
    if (ass !== st.assinaturaItem || st.intencaoItem.concluida) {
      st.intencaoItem = new Intencao();
      st.assinaturaItem = ass;
    }

    st.enviando = true;
    atualizarBotao();
    try {
      const r = await st.intencaoItem.executar('/api/orq/itens', { metodo: 'POST', corpo });
      if (!r || !aindaValido(ger, area)) return true;
      v.campoTexto.value = '';
      campoPastaRoteada.value = '';
      v.rascunhoApp = null;
      v.contextoTelaAnexado = null;
      v.atualizarPonteApps();
      enviadoBase(v);
      chkForcar.checked = false;
      st.forcarModelo = false;
      pintarForcar();
      if (selOnde.value.startsWith('pc:')) selOnde.value = '';
      const dados = r.dados || {};
      if (dados.roteador_vivo === false) {
        txtAgendou.textContent = 'Pedido guardado na fila do roteador. Ele será roteado assim que o roteador responder.';
        btVerAgendados.hidden = true;
        elAgendou.hidden = false;
      } else if (dados.sessao || dados.conversa_id) {
        txtAgendou.textContent = 'Pedido enviado ao roteador.';
        btVerAgendados.hidden = true;
        elAgendou.hidden = false;
      }
      await recarregarEstadoCaixa();
      v.campoTexto.focus();
    } catch (e) {
      if (e instanceof ErroApi && e.status === 401) return true;
      if (!aindaValido(ger, area)) return true;
      v.erroComp(`${mensagemAmigavel(e)}${e && e.codigo ? ` (código ${e.codigo})` : ''}${e && e.rede ? ' Tente de novo.' : ''}`);
    } finally {
      st.enviando = false;
      atualizarBotao();
    }
    return true;
  }

  // --- Eventos dos controles ---
  selFunc.addEventListener('change', () => {
    sincronizarLayout();
  });

  selOnde.addEventListener('change', () => {
    if (selOnde.value.startsWith('no:')) {
      const noId = selOnde.value.slice(3);
      if (v.selNo && opcoesDeSelect(v.selNo).some((o) => o.value === noId)) {
        v.selNo.value = noId;
        v.aoTrocarNo();
      }
    }
    atualizarIndicadorOpcoes();
  });

  selModeloTarefa.addEventListener('change', () => {
    const prevModelo = txt(st.orqEstado && st.orqEstado.eu && st.orqEstado.eu.modelo_tarefa);
    const prevEsforco = txt(st.orqEstado && st.orqEstado.eu && st.orqEstado.eu.esforco_tarefa);
    atualizarRotulosModeloEsforco();
    atualizarIndicadorOpcoes();
    if (emModoRoteado() && temRoteadorConfig(st.orqEstado)) {
      salvarConfig(
        { modelo_tarefa: selModeloTarefa.value, esforco_tarefa: selEsforcoTarefa.value },
        { origem: 'barra', prevBarra: { modelo: prevModelo, esforco: prevEsforco } },
      );
    }
  });

  selEsforcoTarefa.addEventListener('change', () => {
    const prevEsforco = txt(st.orqEstado && st.orqEstado.eu && st.orqEstado.eu.esforco_tarefa);
    pintarForcar();
    atualizarIndicadorOpcoes();
    if (emModoRoteado() && temRoteadorConfig(st.orqEstado)) {
      salvarConfig(
        { esforco_tarefa: selEsforcoTarefa.value },
        { origem: 'barra', prevBarra: { esforco: prevEsforco } },
      );
    }
  });

  chkForcar.addEventListener('change', () => {
    st.forcarModelo = chkForcar.checked;
    pintarForcar();
    atualizarIndicadorOpcoes();
  });

  selConta.addEventListener('change', () => atualizarIndicadorOpcoes());
  campoPastaRoteada.addEventListener('input', () => atualizarIndicadorOpcoes());
  if (v.selModo) v.selModo.addEventListener('change', () => atualizarIndicadorOpcoes());

  v.campoTexto.addEventListener('input', () => {
    if (!selFunc.value) {
      pintarAvatarFunc();
      atualizarRotulosModeloEsforco();
    }
    atualizarSugestaoMuse();
  });

  selRotModelo.addEventListener('change', () => {
    const val = selRotModelo.value;
    selRotEsforco.disabled = val === 'jev' || val.includes('/');
    salvarConfig({ modelo: val });
  });
  selRotEsforco.addEventListener('change', () => salvarConfig({ esforco: selRotEsforco.value }));
  chkAbertas.addEventListener('change', () => salvarConfig({ considerar_abertas: chkAbertas.checked }));
  chkEntrega.addEventListener('change', () => {
    // Só liga (estadoEntregaServidor): desligar por aqui deixaria todo pedido roteado parado, sem quem entregue.
    if (!chkEntrega.checked) {
      atualizarAjustes({ manterFoco: false });
      return;
    }
    const focado = document.activeElement === chkEntrega;
    const salvo = salvarConfig({ entrega_servidor: true });
    // Ligou e travou com o foco dentro: o foco segue para a opção que acabou de liberar e volta se o salvar falhar
    // (só se a pessoa não levou o foco para outro lugar nesse meio-tempo).
    if (!focado || !chkEntrega.disabled) return;
    chkAutoRetomar.focus();
    salvo.then(() => {
      const ativo = document.activeElement;
      if (!chkEntrega.disabled && (ativo === chkAutoRetomar || ativo === document.body)) chkEntrega.focus();
    });
  });
  chkAutoRetomar.addEventListener('change', () => salvarConfig({ auto_retomar: chkAutoRetomar.checked }));
  chkGancho.addEventListener('change', () => salvarConfig({ gancho_turno: chkGancho.checked }));
  selPermissao.addEventListener('change', () => salvarConfig({ permissao: selPermissao.value }));

  // Eventos globais do portal (A1: emitir('orq-estado') sem payload mantém estado.orqEstado)
  ouvir('orq-estado', (dados) => {
    const fonte = (dados && typeof dados === 'object')
      ? dados
      : (estado.orqEstado && typeof estado.orqEstado === 'object' ? estado.orqEstado : null);
    st.orqEstado = fonte;
    if (fonte) aplicarPreferenciasIniciais(fonte);
    sincronizarLayout();
  });

  ouvir('area-trocada', () => {
    confirmarDesfazeresCaixa();
    st.chaveCarga = '';
    st.museChecadoChave = '';
    st.museDisp = null;
    st.orqEstado = null;
    elAgendou.hidden = true;
    txtAgendou.textContent = '';
    fecharAgendar();
    sincronizarLayout();
    if (logado() && !ehSoApps() && vistaVisivel(v.raiz)) carregarDados(true);
  });

  function zerar() {
    cancelarDesfazeresCaixa();
    st.orqEstado = null;
    st.funcionarios = [];
    st.desktopNos = [];
    st.contas = [];
    st.fila = null;
    st.museDisp = null;
    st.museChecadoChave = '';
    st.carregando = false;
    st.chaveCarga = '';
    st.agendando = false;
    st.enviando = false;
    st.intencaoItem = new Intencao();
    st.assinaturaItem = '';
    st.intencaoAgendar = new Intencao();
    st.assinaturaAgendar = '';
    st.forcarModelo = false;
    st.ultimoSlugAvatar = '';
    st.roteandoIds.clear();
    st.descartandoIds.clear();
    st.descartandoLote = false;
    // W-95: limpa incondicionalmente todos os <select>s e textos residuais (sem pular elemento focado).
    for (const sel of [selFunc, selOnde, selModeloTarefa, selEsforcoTarefa, selConta, selRotModelo, selRotEsforco, selPermissao]) {
      limparSelect(sel);
    }
    campoPastaRoteada.value = '';
    chkForcar.checked = false;
    avFunc.hidden = true;
    avFunc.replaceChildren();
    ctrlQuando.limpar();
    elQuando.hidden = true;
    notaQuandoDireto.hidden = true;
    elAjustes.hidden = true;
    elAjustes.open = false;
    resumoRot.textContent = 'Roteador';
    resumoRot.title = '';
    notaPermissao.hidden = true;
    notaPermissao.textContent = '';
    elAgendou.hidden = true;
    txtAgendou.textContent = '';
    btVerAgendados.hidden = true;
    secItens.hidden = true;
    contItens.textContent = '0';
    btDescartarErros.hidden = true;
    listaItens.replaceChildren();
    erroAjustes.hidden = true;
    erroAjustes.textContent = '';
    elSugestaoMuse.hidden = true;
    elSugestaoMuse.removeAttribute('data-modo-muse');
    limpar(elSugestaoMuse);
    sincronizarLayout({ manterFoco: false });
  }

  function sincronizar() {
    sincronizarLayout();
    if (logado() && !ehSoApps() && vistaVisivel(v.raiz)) carregarDados(false);
  }

  const apiObj = {
    sincronizar,
    carregarDados,
    alternarAgendar,
    fecharAgendar,
    enviar,
    zerar,
    atualizarBotao,
    rotearDeNovo,
    descartarItem,
    confirmarDesfazeres: confirmarDesfazeresCaixa,
    emVooRotear: (id) => st.roteandoIds.has(String(id)),
    emVooDescartar: (id) => st.descartandoIds.has(String(id)) || st.descartandoLote,
    emDesfazer: (id) => st.desfazerPendentes.has(String(id)),
    atualizarItensRoteados,
    temItensVisiveis: () => ultimoTotalItensVisiveis > 0,
    orqEstado: () => st.orqEstado,
    funcionarios: () => st.funcionarios,
    contaSelecionada: () => selConta.value || '',
    emModoRoteado,
    elementos: {
      elEscolhas, selFunc, selOnde, selModeloTarefa, selEsforcoTarefa, chkForcar, wrapForcar,
      selConta, parConta, campoPastaRoteada, elQuando, titQuando, notaQuandoDireto,
      elAjustes, selRotModelo, selRotEsforco, chkAbertas, chkEntrega, wrapEntrega, rotEntrega, notaEntrega,
      chkAutoRetomar, chkGancho, selPermissao, notaPermissao, elAgendou, txtAgendou, secItens, btDescartarErros, listaItens, avFunc,
    },
  };

  v.caixaOrq = apiObj;
  sincronizar();
  return apiObj;
}
