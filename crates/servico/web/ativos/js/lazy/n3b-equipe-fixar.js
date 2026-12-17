// Equipe › Modelos e reservas: fixar em 1º um modelo que ainda não está no ranking (pedido do Leo,
// orquestrador 7).
// O servidor já aceitava qualquer motor e modelo (PUT /api/v1/equipe/modelos/{slug} com { fixar });
// a tela só oferecia "Pôr em 1º" nas linhas que já estavam listadas. A lista do diálogo junta o
// que a instalação conhece: modelos medidos nas contas do agente escolhido, catálogo, rankings e
// os que a equipe já usa. Modelo fora dessas fontes entra pelo id, como o agente anuncia.
// O diálogo avisa quando o agente escolhido não está em nenhuma máquina à vista, ou quando as
// contas da pessoa não têm uma dele que a conversa aberta pela equipe consiga usar.

import { estado } from '../estado.js';
import { abrirDialogo } from '../dialogos.js';
import {
  h, botao, limpar, txt, avisar, ler, listaDe, T, mandar, pegar, enc, acaoIdem, seletor, rotulado, campoTexto,
} from './n3b-base.js';
import { nomeDoAgente } from './simbolos-agentes.js';

/** Motores que o servidor aceita num ranking (HARNESSES em crates/equipe/src/benchmarks.rs). */
export const MOTORES = Object.freeze(['claude', 'antigravity', 'grok', 'codex', 'opencode', 'deepseek']);
/** Tamanho máximo do id do modelo no servidor (definir_benchmark_manual). */
export const MAX_ID_MODELO = 80;
/** Valor da opção "digitar o id" (nenhum agente anuncia um modelo com este id). */
export const OUTRO = '::outro::';
const MAX_CONTAS_POR_MOTOR = 8;

/**
 * Modelos que a tela conhece, sem repetir o par motor + modelo: `medidos` (anunciados pelo próprio
 * agente nas contas), catálogo, rankings de todas as especialidades e os que a equipe usa hoje.
 * O nome vem da primeira fonte que tiver um de verdade ("motor/modelo" e o próprio id não contam).
 */
export function modelosConhecidos(equipe, medidos = []) {
  const mapa = new Map();
  const por = (harness, modelo, nome) => {
    const motor = txt(harness).trim();
    const id = txt(modelo).trim();
    if (!motor || !id) return;
    const n = txt(nome).trim();
    const bom = n && n !== id && n !== `${motor}/${id}` ? n : '';
    const k = `${motor}|${id}`;
    const ja = mapa.get(k);
    if (!ja) mapa.set(k, { harness: motor, modelo: id, nome: bom });
    else if (!ja.nome && bom) ja.nome = bom;
  };
  for (const m of medidos) por(m.harness, m.modelo, m.nome);
  for (const c of listaDe(equipe && equipe.bruto, 'catalogo_modelos')) por(ler(c, 'harness'), ler(c, 'modelo'), ler(c, 'nome'));
  for (const b of (equipe && equipe.benchmarks) || []) {
    for (const e of listaDe(b, 'ranking')) por(ler(e, 'harness', 'motor'), ler(e, 'modelo'), ler(e, 'nome'));
  }
  for (const f of (equipe && equipe.funcionarios) || []) por(f.motor, f.modelo, '');
  return [...mapa.values()];
}

/**
 * Opções `[valor, rótulo]` do seletor de modelo de um motor: "escolhe" no topo, os conhecidos por
 * nome e "digitar o id" no fim. Sem modelo conhecido, sobra só o digitar.
 */
export function opcoesDeModelo(motor, conhecidos) {
  const doMotor = conhecidos.filter((m) => m.harness === motor)
    .map((m) => [m.modelo, m.nome ? `${m.nome} · ${m.modelo}` : m.modelo])
    .sort((a, b) => a[1].localeCompare(b[1], 'pt'));
  if (!doMotor.length) return [[OUTRO, 'Digitar o id do modelo…']];
  return [['', 'Escolhe o modelo…'], ...doMotor, [OUTRO, 'Outro: digitar o id do modelo…']];
}

/** Agentes que alguma máquina à vista anuncia (`ultimo_estado.agentes`). Vazio: não dá pra saber. */
export function agentesNasMaquinas(nos = estado.nos) {
  const s = new Set();
  for (const n of Array.isArray(nos) ? nos : []) {
    const ags = n && n.ultimo_estado && Array.isArray(n.ultimo_estado.agentes) ? n.ultimo_estado.agentes : [];
    for (const a of ags) if (a && a.agente) s.add(txt(a.agente));
  }
  return s;
}

/**
 * O que as contas ao alcance de quem está na tela (as dela e as do time) dizem do agente `motor`
 * para a conversa que a equipe abre sozinha: 'sem_conta' (nenhuma conta dele, fora o "uso sem
 * conta"), 'so_chave' (só conta por chave de API, que o servidor nunca escolhe sozinho:
 * resolver_conta_automatica em crates/servico/src/agentes_contas.rs) ou '' (tem conta que entra
 * sozinha, ou a lista não foi lida). Exceção (7): modelo `<variante>/…` de uma variante
 * de chave (ex.: `lyber/…`) abre sozinho na conta de chave dessa variante
 * (variante_de_chave_do_grupo no servidor), então ela conta como conta que entra.
 */
export function contaDoMotor(motor, contas, modelo = '') {
  if (!Array.isArray(contas)) return '';
  const dele = contas.filter((c) => txt(ler(c, 'provedor')) === motor && txt(ler(c, 'tipo')) !== 'sem_conta');
  if (!dele.length) return 'sem_conta';
  const prefixo = txt(modelo).split('/')[0].toLowerCase();
  const daVariante = (c) => {
    const v = txt(ler(c, 'variante')).toLowerCase();
    return v !== '' && v !== motor && v === prefixo && txt(modelo).includes('/');
  };
  if (dele.some((c) => txt(ler(c, 'tipo')) === 'chave_api' && daVariante(c))) return '';
  return dele.every((c) => txt(ler(c, 'tipo')) === 'chave_api') ? 'so_chave' : '';
}
const AVISOS_CONTA = Object.freeze({
  sem_conta: 'Nenhuma conta deste agente ao teu alcance (tuas ou do time). Sem conta conectada, as conversas desta especialidade podem não abrir nele.',
  so_chave: 'Deste agente só há conta por chave de API ao teu alcance, e este modelo não é da variante dela. Chave de API só entra sozinha no modelo da própria variante (ex.: lyber/…): a conversa que a equipe abre pode nascer nele sem a chave.',
});

// As duas leituras abaixo nunca recusam: conta fora do alcance, rota ausente ou rede caída só
// deixam a lista mais curta, e a pessoa segue com as outras fontes ou com o id digitado. Contas
// que não deu pra ler voltam `null`: sem a lista, o diálogo não afirma nada sobre conta.
const contasDaPessoa = (sinal) => pegar('/api/v1/config/agentes/contas', sinal).then((r) => listaDe(r.dados, 'contas'), () => null);

/** Modelos que o agente `motor` anunciou nas contas dele (GET /config/agentes/contas/{id}/modelos). */
export async function medidosDoMotor(motor, contas, sinal) {
  const ids = [...new Set(contas.filter((c) => txt(ler(c, 'provedor')) === motor).map((c) => txt(ler(c, 'conta_id'))).filter(Boolean))];
  const listas = await Promise.all(ids.slice(0, MAX_CONTAS_POR_MOTOR).map(async (id) => {
    try {
      const { dados } = await pegar(`/api/v1/config/agentes/contas/${enc(id)}/modelos`, sinal);
      return listaDe(dados, 'nos').flatMap((no) => listaDe(no, 'modelos').map((m) => ({ harness: motor, modelo: txt(ler(m, 'id')), nome: txt(ler(m, 'nome')) })));
    } catch {
      return [];
    }
  }));
  return listas.flat();
}

/** Diálogo "Fixar outro modelo" de uma especialidade. Só chega aqui quem pode `equipe_modelos`. */
export function abrirFixarModelo(v, { esp, rotulo, ranking = [] }) {
  const nasMaquinas = agentesNasMaquinas();
  const semAgente = (m) => nasMaquinas.size > 0 && !nasMaquinas.has(m);
  const topo = txt(ler(ranking[0], 'harness', 'motor'));
  const inicial = [topo, ...MOTORES].find((m) => MOTORES.includes(m) && !semAgente(m)) || MOTORES[0];
  const medidos = new Map(); // motor → modelos anunciados nas contas dele
  const buscando = new Set();
  const ctl = new AbortController();
  let contas = null; // a leitura das contas (promessa), feita uma vez
  let listaContas = null; // o que ela trouxe; null enquanto não chega ou se falhou
  let fechado = false;

  const selMotor = seletor(MOTORES.map((m) => [m, `${nomeDoAgente(m)}${semAgente(m) ? ' (sem agente nas máquinas)' : ''}`]), inicial, { 'data-campo': 'motor' });
  const selModelo = seletor([], null, { 'data-campo': 'modelo' });
  const campoId = campoTexto({ maxlength: String(MAX_ID_MODELO), spellcheck: 'false', autocapitalize: 'off', placeholder: 'provedor/nome-do-modelo', 'data-campo': 'id-modelo' });
  const linhaId = rotulado('Id do modelo', campoId, `Como o agente anuncia na lista de modelos dele, com até ${MAX_ID_MODELO} caracteres.`);
  const buscandoLista = h('p.apoio', { role: 'status', hidden: true }, 'Buscando os modelos medidos nas contas deste agente…');
  const avisoAgente = h('div.n3b-faixa.vez', { role: 'status', hidden: true, 'data-aviso': 'sem-agente' },
    h('span', 'Nenhuma máquina à vista tem este agente instalado. Com ele em 1º, as conversas desta especialidade podem não abrir.'));
  const textoConta = h('span');
  const avisoConta = h('div.n3b-faixa.vez', { role: 'status', hidden: true, 'data-aviso': 'conta' }, textoConta);

  const pintarCampos = () => {
    const motor = selMotor.value;
    linhaId.hidden = selModelo.value !== OUTRO;
    buscandoLista.hidden = !buscando.has(motor);
    avisoAgente.hidden = !semAgente(motor);
    // sem o agente na máquina, a conta nem chega a importar: um aviso só
    const modelo = selModelo.value === OUTRO ? campoId.value : selModelo.value;
    const conta = semAgente(motor) ? '' : contaDoMotor(motor, listaContas, modelo);
    avisoConta.hidden = !conta;
    avisoConta.setAttribute('data-conta', conta);
    textoConta.textContent = conta ? AVISOS_CONTA[conta] : '';
  };
  // "Digitar o id" só continua marcado se foi a pessoa que marcou ou se ela já digitou algo: enquanto
  // a lista do agente não chega ele é a única opção, e ficar nele esconderia os modelos que chegam.
  let quisDigitar = false;
  const pintarModelos = () => {
    const motor = selMotor.value;
    const ops = opcoesDeModelo(motor, modelosConhecidos(v.equipe, medidos.get(motor) || []));
    const antes = selModelo.value;
    const manter = ops.some(([valor]) => valor === antes) && (antes !== OUTRO || quisDigitar || txt(campoId.value).trim() !== '');
    limpar(selModelo, ops.map(([valor, rot]) => h('option', { value: valor }, rot)));
    selModelo.value = manter ? antes : ops[0][0];
    pintarCampos();
  };
  const buscar = (motor) => {
    if (medidos.has(motor) || buscando.has(motor)) return;
    buscando.add(motor);
    contas = contas || contasDaPessoa(ctl.signal);
    contas.then((lista) => {
      listaContas = lista;
      return medidosDoMotor(motor, lista || [], ctl.signal);
    }).then((lista) => {
      buscando.delete(motor);
      medidos.set(motor, lista);
      if (fechado) return;
      // a lista chega depois de a pessoa já ter escolhido: a escolha dela fica como está
      if (selMotor.value === motor) pintarModelos();
      else pintarCampos();
    });
  };
  selMotor.addEventListener('change', () => { buscar(selMotor.value); pintarModelos(); });
  // o aviso de conta depende do modelo (variante da chave): o id digitado também conta
  campoId.addEventListener('input', () => pintarCampos());
  selModelo.addEventListener('change', () => {
    quisDigitar = selModelo.value === OUTRO;
    pintarCampos();
    if (quisDigitar) campoId.focus();
  });

  const form = h('form.n3b-form', { 'data-form': 'fixar-modelo', 'data-especialidade': esp },
    h('p', 'Especialidade: ', h('strong', T(rotulo, esp))),
    h('p.apoio', 'O modelo fixado fica em 1º nos dois perfis: quem segue o ranking desta especialidade abre conversa nele. Soltar devolve o ranking padrão.'),
    // um campo por linha: o diálogo fica fora da coluna que dobra o formulário em tela estreita, e
    // o rótulo do modelo (nome · id) é comprido
    rotulado('Agente (motor)', selMotor, 'O programa que roda o modelo na máquina.'),
    rotulado('Modelo', selModelo, 'Medidos nas contas deste agente, do catálogo e os que a equipe já usa.'),
    linhaId,
    buscandoLista,
    avisoAgente,
    avisoConta,
  );
  const btFixar = botao('Fixar em 1º', { classe: 'primario', 'data-acao': 'confirmar-fixar-modelo' });
  const dlg = abrirDialogo({
    titulo: 'Fixar outro modelo em 1º',
    classe: 'n3b-dlg',
    corpo: [form],
    rodape: [botao('Cancelar', {}, () => dlg.close()), btFixar],
    aoFechar: () => { fechado = true; ctl.abort(); },
  });
  const enviar = acaoIdem(btFixar, async (k) => {
    const digitado = selModelo.value === OUTRO;
    const modelo = txt(digitado ? campoId.value : selModelo.value).trim();
    if (!modelo || [...modelo].length > MAX_ID_MODELO) {
      avisar(modelo ? `O id do modelo passa de ${MAX_ID_MODELO} caracteres.` : digitado ? 'Digita o id do modelo.' : 'Escolhe um modelo ou digita o id.', true);
      (digitado ? campoId : selModelo).focus();
      return false;
    }
    await mandar('PUT', `/api/v1/equipe/modelos/${enc(esp)}`, { fixar: { harness: selMotor.value, modelo } }, k);
    dlg.close();
    return true;
  }, { ok: 'Modelo posto em 1º e fixado.', depois: () => v.carregarEquipe(true, true) });
  // Enter no campo do id envia o formulário; o botão fica no rodapé, fora dele.
  form.addEventListener('submit', enviar);
  btFixar.addEventListener('click', enviar);

  buscar(selMotor.value);
  pintarModelos();
  selMotor.focus();
  return dlg;
}
