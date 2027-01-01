// Renderização do evento `ferramenta` (W-22, M-35, M-36, C-29) — módulo lazy (Faixa 2).
// Campos de ferramenta passam pela revelação U+XXXX (W-15 item 4); sinais_texto
// do envelope geram alerta visível.
// Atualização incremental de <details.trilha> preserva <summary> (foco) e conteúdo expandido (seleção).

import { h, botao, limpar } from '../dom.js';
import { revelarEm, segmentar, contarOcultos, textoDeTerminal, ROTULO_TIPO } from '../revelar.js';
import { ROTULO_FERRAMENTA, txt, bytes } from '../util.js';
import { api, ErroApi, mensagemAmigavel } from '../api.js';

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

function atualizarEstadoFer(el, estado) {
  const est = estado || 'pendente';
  const classeLed = { pendente: 'estado-dormindo', rodando: 'estado-rodando', concluida: 'estado-livre', falhou: 'estado-erro' }[est] || 'estado-dormindo';
  el.className = `fer-estado ${est}`;
  const led = el.firstChild;
  if (led && led.nodeType === 1) led.className = `led ${classeLed}`;
  const rot = ROTULO_FERRAMENTA[est] || txt(est, 'Pendente');
  const txtNo = el.lastChild;
  if (txtNo && txtNo.nodeType === 3) {
    if (txtNo.data !== rot) txtNo.data = rot;
  } else {
    limpar(el, h(`span.led.${classeLed}`, { 'aria-hidden': 'true' }), rot);
  }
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

function assinaturaCorpoTrilha(d, env) {
  return JSON.stringify([d.locais || null, d.conteudo || null, env.sinais_texto || null, !!env.mascarado, d.titulo || '']);
}

/** Monta (ou atualiza in-place) o elemento de uma chamada de ferramenta. */
export function renderFerramenta(el, item, ctx) {
  const d = item.dados;
  const env = item.env || {};
  const conta = { n: 0 };
  const visual = tipoVisual(d);
  const blocos = Array.isArray(d.conteudo) ? d.conteudo : [];

  if (visual === 'trilha') {
    const det = el && el.tagName === 'DETAILS' ? el : null;
    const aberto = det ? det.open : false;
    const titStr = txt(d.titulo);
    const estStr = txt(d.estado, 'pendente');
    const assinCorpo = assinaturaCorpoTrilha(d, env);

    if (det && det._sum && det._sum.parentNode === det) {
      // Preserva <summary> intacto (nunca destrói foco/seleção dentro de <summary>)
      if (det._estStr !== estStr) {
        det._estStr = estStr;
        atualizarEstadoFer(det._estEl, estStr);
      }
      if (det._titStr !== titStr) {
        det._titStr = titStr;
        det._titEl.replaceChildren();
        det._titOcultos = revelarEm(det._titEl, titStr);
      }
      conta.n += det._titOcultos || 0;
      // Só atualiza o corpo expandido se os dados realmente mudaram (preserva seleção interna)
      if (det._assinCorpo !== assinCorpo) {
        det._assinCorpo = assinCorpo;
        const corpoNos = [
          listaLocais(d.locais, conta),
          ...blocos.filter((b) => b && b.tipo === 'texto').map((b) => revelado('div.raciocinio-texto.apoio', b.texto, conta)),
          ...blocos.filter((b) => b && b.tipo === 'imagem').map((b) => h('div.apoio', `Imagem ${txt(b.mime)}${Number.isFinite(b.tamanho) ? ' · ' + bytes(b.tamanho) : ''}`)),
          ...blocos.filter((b) => b && b.tipo === 'outro').map(() => h('div.apoio', 'Conteúdo de tipo não traduzido pelo motor.')),
        ].filter(Boolean);
        const notas = notasSinais(env, conta, d);
        if (notas) corpoNos.push(notas);
        for (const c of [...det.childNodes]) {
          if (c !== det._sum) c.remove();
        }
        if (corpoNos.length) det.append(...corpoNos);
      }
      det.open = aberto;
      return det;
    }

    const estEl = estadoFer(estStr);
    const titEl = h('span.trilha-titulo');
    const titOcultos = revelarEm(titEl, titStr);
    conta.n += titOcultos;
    const sum = h('summary', estEl, titEl);
    const corpoNos = [
      listaLocais(d.locais, conta),
      ...blocos.filter((b) => b && b.tipo === 'texto').map((b) => revelado('div.raciocinio-texto.apoio', b.texto, conta)),
      ...blocos.filter((b) => b && b.tipo === 'imagem').map((b) => h('div.apoio', `Imagem ${txt(b.mime)}${Number.isFinite(b.tamanho) ? ' · ' + bytes(b.tamanho) : ''}`)),
      ...blocos.filter((b) => b && b.tipo === 'outro').map(() => h('div.apoio', 'Conteúdo de tipo não traduzido pelo motor.')),
    ].filter(Boolean);
    const notas = notasSinais(env, conta, d);
    if (notas) corpoNos.push(notas);
    const novo = det || h('details.trilha', { 'data-chamada': d.chamada });
    novo._sum = sum;
    novo._estEl = estEl;
    novo._titEl = titEl;
    novo._estStr = estStr;
    novo._titStr = titStr;
    novo._titOcultos = titOcultos;
    novo._assinCorpo = assinCorpo;
    if (det) {
      det.open = aberto;
      limpar(det, sum, ...corpoNos);
      return det;
    }
    novo.append(sum, ...corpoNos);
    return novo;
  }

  let corpo;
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
  const assinBloco = JSON.stringify([visual, d.estado, d.titulo, d.locais || null, d.conteudo || null, env.sinais_texto || null, !!env.mascarado]);
  if (alvo === el && alvo._assinBloco === assinBloco) return alvo;
  alvo._assinBloco = assinBloco;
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
