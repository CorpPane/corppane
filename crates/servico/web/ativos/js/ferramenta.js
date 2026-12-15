// Renderização do evento `ferramenta` (W-22, M-35, M-36, C-29).
// Campos de ferramenta passam pela revelação U+XXXX (W-15 item 4); sinais_texto
// do envelope geram alerta visível.

import { h, botao, limpar } from './dom.js';
import { revelarEm, segmentar, contarOcultos, textoDeTerminal, ROTULO_TIPO } from './revelar.js';
import { ROTULO_FERRAMENTA, txt, bytes } from './util.js';
import { api, ErroApi, mensagemAmigavel } from './api.js';

const TIPOS_TRILHA = ['ler', 'buscar', 'pensar', 'baixar', 'mover', 'apagar', 'trocar_modo', 'outro'];

export function tipoVisual(d) {
  const blocos = Array.isArray(d.conteudo) ? d.conteudo : [];
  if (blocos.some((b) => b && b.tipo === 'mudanca')) return 'diff';
  if (d.tipo === 'executar' || blocos.some((b) => b && b.tipo === 'saida_comando')) return 'terminal';
  if (d.tipo === 'editar') return 'diff';
  return TIPOS_TRILHA.includes(d.tipo) ? 'trilha' : 'trilha';
}

function revelado(sel, texto, conta) {
  const el = h(sel);
  conta.n += revelarEm(el, txt(texto));
  return el;
}

function estadoFer(estado) {
  const classeLed = { pendente: 'estado-dormindo', rodando: 'estado-rodando', concluida: 'estado-livre', falhou: 'estado-erro' }[estado] || 'estado-dormindo';
  return h(`span.fer-estado.${estado || 'pendente'}`, h(`span.led.${classeLed}`, { 'aria-hidden': 'true' }), ROTULO_FERRAMENTA[estado] || txt(estado, 'Pendente'));
}

/**
 * Sinal do motor sobre a saída de comando que só tinha CRLF: eventos
 * gravados antes da correção do motor ainda trazem esse alerta.
 */
function sinalSoDeCrlf(s, d) {
  const m = /^\/conteudo\/(\d+)\/(cauda|prefixo)$/.exec(s.campo);
  if (!m) return false;
  const bloco = Array.isArray(d && d.conteudo) ? d.conteudo[Number(m[1])] : null;
  if (!bloco || bloco.tipo !== 'saida_comando' || typeof bloco[m[2]] !== 'string') return false;
  return contarOcultos(textoDeTerminal(bloco[m[2]])) === 0;
}

function notasSinais(env, conta, d) {
  const out = [];
  if (conta.n > 0) out.push(h('div.perm-nota.alerta', `${conta.n} ${conta.n === 1 ? 'caractere invisível revelado' : 'caracteres invisíveis revelados'} (U+XXXX).`));
  for (const s of Array.isArray(env.sinais_texto) ? env.sinais_texto : []) {
    if (!s || typeof s.campo !== 'string') continue;
    if (sinalSoDeCrlf(s, d)) continue;
    const tipos = (Array.isArray(s.tipos) ? s.tipos : []).map((t) => ROTULO_TIPO[t] || txt(t)).join(', ');
    out.push(h('div.perm-nota.alerta', `Alerta do motor: o campo ${s.campo} contém ${tipos || 'caracteres sinalizados'}.`));
  }
  if (env.mascarado === true) out.push(h('div.perm-nota', 'Trechos com aparência de segredo foram mascarados pelo motor.'));
  return out.length ? h('div.perm-notas', ...out) : null;
}

function listaLocais(locais, conta) {
  if (!Array.isArray(locais) || !locais.length) return null;
  const ul = h('ul.locais');
  for (const l of locais) {
    if (!l) continue;
    const li = h('li');
    conta.n += revelarEm(li, txt(l.caminho));
    if (Number.isInteger(l.linha)) li.append(`:${l.linha}`);
    if (l.fora_da_pasta) li.append(h('span.selo.erro', 'Fora da pasta da sessão'));
    ul.append(li);
  }
  return ul;
}

/** Monta (ou remonta) o elemento de uma chamada de ferramenta. */
export function renderFerramenta(el, item, ctx) {
  const d = item.dados;
  const env = item.env || {};
  const conta = { n: 0 };
  const visual = tipoVisual(d);
  const blocos = Array.isArray(d.conteudo) ? d.conteudo : [];
  let corpo;
  if (visual === 'trilha') {
    // 1ª montagem chega com el === null (conversa.montarItem): cria o <details>
    const det = el && el.tagName === 'DETAILS' ? el : null;
    const aberto = det ? det.open : false;
    const filhos = [
      h('summary', estadoFer(d.estado), revelado('span.trilha-titulo', d.titulo, conta)),
      listaLocais(d.locais, conta),
      ...blocos.filter((b) => b && b.tipo === 'texto').map((b) => revelado('div.raciocinio-texto.apoio', b.texto, conta)),
      ...blocos.filter((b) => b && b.tipo === 'imagem').map((b) => h('div.apoio', `Imagem ${txt(b.mime)}${Number.isFinite(b.tamanho) ? ' · ' + bytes(b.tamanho) : ''}`)),
      ...blocos.filter((b) => b && b.tipo === 'outro').map(() => h('div.apoio', 'Conteúdo de tipo não traduzido pelo motor.')),
    ];
    const notas = notasSinais(env, conta, d);
    if (notas) filhos.push(notas);
    if (!det) {
      const novo = h('details.trilha', { 'data-chamada': d.chamada });
      novo.append(...filhos.filter(Boolean));
      return novo;
    }
    det.open = aberto;
    limpar(det, ...filhos);
    return det;
  }
  if (visual === 'diff') {
    corpo = [
      h('div.bloco-fer-cab', estadoFer(d.estado), revelado('span.trilha-titulo', d.titulo, conta)),
      ...blocos.filter((b) => b && b.tipo === 'mudanca' && b.mudanca).map((b) => blocoMudanca(b.mudanca, conta)),
      listaLocais(blocos.some((b) => b && b.tipo === 'mudanca') ? null : d.locais, conta),
    ];
  } else {
    corpo = [
      h('div.bloco-fer-cab', estadoFer(d.estado), revelado('span.caminho.cmd', d.titulo, conta)),
      ...blocos.filter((b) => b && b.tipo === 'saida_comando').map((b) => blocoSaida(b, d, ctx, conta)),
      ...blocos.filter((b) => b && b.tipo === 'texto').map((b) => revelado('div.dif-aviso', b.texto, conta)),
    ];
  }
  const notas = notasSinais(env, conta, d);
  const alvo = el && el.tagName === 'DIV' ? el : h(`div.bloco-fer${visual === 'terminal' ? '.terminal' : ''}`, { 'data-chamada': d.chamada });
  limpar(alvo, ...corpo, notas ? h('div.dif-aviso', notas) : null);
  return alvo;
}

/** Diff de coluna única com números antigo/novo, sinais +/− e contagem (M-35). */
export function blocoMudanca(m, conta) {
  const linhas = [];
  let mais = 0;
  let menos = 0;
  for (const t of Array.isArray(m.trechos) ? m.trechos : []) {
    for (const l of Array.isArray(t.linhas) ? t.linhas : []) {
      if (l.op === 'posta') mais++;
      else if (l.op === 'tirada') menos++;
    }
  }
  const totMais = Number.isInteger(m.linhas_postas) ? m.linhas_postas : mais;
  const totMenos = Number.isInteger(m.linhas_tiradas) ? m.linhas_tiradas : menos;
  const cab = h('div.bloco-fer-cab',
    revelado('span.caminho', m.caminho, conta),
    m.arquivo_novo ? h('span.selo.ok', 'arquivo novo') : null,
    m.arquivo_apagado ? h('span.selo.erro', 'arquivo apagado') : null,
    m.tipo === 'binario' ? h('span.selo', 'binário') : null,
    m.tipo !== 'binario' ? h('span', h('span.conta-mais', `+${totMais}`), ' ', h('span.conta-menos', `−${totMenos}`)) : null,
  );
  const partes = [cab];
  if (m.tipo === 'binario') {
    const ta = Number.isFinite(m.tamanho_antigo) ? bytes(m.tamanho_antigo) : '—';
    const tn = Number.isFinite(m.tamanho_novo) ? bytes(m.tamanho_novo) : '—';
    partes.push(h('div.dif-aviso', `Arquivo binário: sem diff de texto. Tamanho ${ta} → ${tn}.`));
    return h('div.bloco-fer', ...partes);
  }
  if (m.resumida === true) partes.push(h('div.dif-aviso', 'Diff resumido: a mudança passou do teto de tamanho e só parte dos trechos veio. As contagens são do arquivo inteiro.'));
  const tabela = h('div.dif-tabela', { role: 'table', 'aria-label': `Mudanças em ${txt(m.caminho)}` });
  for (const t of Array.isArray(m.trechos) ? m.trechos : []) {
    tabela.append(h('div.dif-trecho', { role: 'row' }, `@@ −${t.antigo_inicio},${t.antigo_linhas} +${t.novo_inicio},${t.novo_linhas} @@`));
    for (const l of Array.isArray(t.linhas) ? t.linhas : []) {
      const op = l.op === 'posta' ? 'posta' : l.op === 'tirada' ? 'tirada' : 'contexto';
      const sinal = op === 'posta' ? '+' : op === 'tirada' ? '−' : ' ';
      const txtEl = h('span');
      conta.n += revelarEm(txtEl, txt(l.texto));
      tabela.append(h(`div.dif-l.${op}`, { role: 'row' },
        h('span.n', Number.isInteger(l.antiga) ? String(l.antiga) : ''),
        h('span.n', Number.isInteger(l.nova) ? String(l.nova) : ''),
        h('span.s', { 'aria-label': op === 'posta' ? 'linha posta' : op === 'tirada' ? 'linha tirada' : 'contexto' }, sinal),
        txtEl,
      ));
      linhas.push(l);
    }
  }
  if (linhas.length) partes.push(h('div.dif', tabela));
  else if (m.resumida !== true) partes.push(h('div.dif-aviso', 'Sem linhas de texto para mostrar.'));
  return h('div.bloco-fer', ...partes);
}

/** Cauda de saída de comando + "Ver saída completa" via saida_de (M-36, S-43). */
function blocoSaida(b, d, ctx, conta) {
  const pre = h('pre.saida');
  conta.n += revelarEm(pre, textoDeTerminal(txt(b.cauda)));
  const info = h('div.dif-aviso',
    `${bytes(b.total_bytes || 0)} no total${b.completa ? '' : ' · mostrando a cauda'}`);
  const caixa = h('div', pre, info);
  const incompleta = b.completa !== true || (Number.isFinite(b.total_bytes) && b.total_bytes > new TextEncoder().encode(txt(b.cauda)).length);
  if (incompleta && d.chamada && ctx && ctx.sessao) {
    const bt = botao('Ver saída completa', { classe: 'pequeno' }, async () => {
      bt.disabled = true;
      bt.textContent = 'Carregando…';
      try {
        const { dados } = await api.saidaDe(ctx.sessao, d.chamada);
        const s = dados.saida || {};
        const pre2 = h('pre.saida.completa');
        revelarEm(pre2, textoDeTerminal(txt(s.texto)));
        limpar(caixa, pre2, h('div.dif-aviso', `Saída completa · ${bytes(Number(s.total_bytes) || 0)}`));
      } catch (e) {
        bt.disabled = false;
        bt.textContent = 'Ver saída completa';
        info.textContent = e instanceof ErroApi ? `${mensagemAmigavel(e)} (${e.codigo})` : 'Não foi possível carregar a saída.';
      }
    });
    info.append(' ', bt);
  }
  return caixa;
}

export { segmentar };
