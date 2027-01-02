// Cartão de permissão (W-15, W-36, W-38, C-28, C-29) usado na Conversa e em Por ti.

import { h, botao, limpar } from './dom.js';
import { revelarEm, segmentar, lerPonteiro, ROTULO_TIPO } from './revelar.js';
import { criarAvatar } from './avatar.js';
import {
  estado, ouvir, emitir, registrarPermissao, contarPendentes, pendente,
  logado, aindaValido, sinalAreaAtual, ehSoApps, podeEscrever, eventoDeOutraArea, nomeMaquina,
} from './estado.js';
import { Intencao, ErroApi, mensagemAmigavel, enc, api } from './api.js';
import {
  prazo, txt, resumoPasta, ROTULO_ENCERRADA, ROTULO_SEM_EFEITO, MOTIVOS_TERMINAIS,
  MOTIVOS_OPCAO_RECUSADA, MOTIVOS_DIVERGENCIA, TIPOS_OPCAO,
} from './util.js';

const cartoes = new Map(); // pedido → Set<elemento>
const intencoes = new Map(); // `${pedido}|${opcao}` → Intencao

let relogio = null;

function pararRelogio() {
  if (relogio) clearInterval(relogio);
  relogio = null;
}

function podarEContarPendentes() {
  let ativos = 0;
  for (const [id, set] of cartoes) {
    for (const el of [...set]) {
      if (el.isConnected) el._conectadoJa = true;
      if (el._conectadoJa && !el.isConnected) {
        set.delete(el);
        continue;
      }
      if (el._reg && pendente(el._reg)) ativos++;
    }
    if (!set.size) cartoes.delete(id);
  }
  return ativos;
}

function garantirRelogio() {
  if (!podarEContarPendentes()) {
    pararRelogio();
    return;
  }
  if (relogio) return;
  relogio = setInterval(() => {
    let ativos = 0;
    for (const [id, set] of cartoes) {
      for (const el of [...set]) {
        if (el.isConnected) el._conectadoJa = true;
        if (el._conectadoJa && !el.isConnected) {
          set.delete(el);
          continue;
        }
        if (el._reg && pendente(el._reg)) {
          ativos++;
          const p = el.querySelector('.perm-prazo-txt');
          if (p) p.textContent = prazo(el._reg.p.vence_em);
        }
      }
      if (!set.size) cartoes.delete(id);
    }
    if (!ativos) pararRelogio();
  }, 1000);
  if (relogio && typeof relogio.unref === 'function') relogio.unref();
}

export const relogioPermissaoAtivo = () => relogio !== null;

ouvir('estado-limpo', () => {
  cartoes.clear();
  intencoes.clear();
  pararRelogio();
});

ouvir('permissao', (reg) => {
  const set = cartoes.get(reg.p.pedido);
  if (set) {
    for (const el of [...set]) {
      if (el.isConnected) el._conectadoJa = true;
      if (!el.isConnected && el._conectadoJa) {
        set.delete(el);
        continue;
      }
      montar(el, reg);
    }
    if (!set.size) cartoes.delete(reg.p.pedido);
  }
  if (!podarEContarPendentes()) pararRelogio();
  else garantirRelogio();
});

export function opcoesValidas(opcoes) {
  if (!Array.isArray(opcoes)) return [];
  return opcoes.filter((o) => o && typeof o.opcao === 'string' && TIPOS_OPCAO.includes(o.tipo));
}

export function contarRevelados(p) {
  let n = segmentar(p.titulo).total + segmentar(p.conteudo_cru).total;
  for (const c of p.caminhos || []) n += segmentar(c && c.caminho).total;
  return n;
}

export function criarCartaoPermissao(reg, contexto = 'conversa') {
  const el = h('article.permissao', { 'aria-live': 'polite', 'data-pedido': reg.p.pedido });
  el._contexto = contexto;
  el._conectadoJa = false;
  if (!cartoes.has(reg.p.pedido)) cartoes.set(reg.p.pedido, new Set());
  cartoes.get(reg.p.pedido).add(el);
  montar(el, reg);
  if (pendente(reg)) garantirRelogio();
  return el;
}

function rotuloTipoOpcao(t) {
  return { permitir_uma_vez: 'Permitir uma vez', permitir_sempre: 'Permitir sempre', negar_uma_vez: 'Negar uma vez', negar_sempre: 'Negar sempre' }[t] || '';
}

function montar(el, reg) {
  el._reg = reg;
  el._montado = true;
  const p = reg.p;
  const aberto = pendente(reg);
  el.classList.toggle('resolvida', !aberto);
  el.setAttribute('aria-label', `Pedido de permissão: ${txt(p.titulo, 'sem título')}`);

  const sessao = estado.sessoes.get(p.sessao);
  const agenteId = (sessao && txt(sessao.agente)) || p.sessao || p.pedido;
  const agenteNome = (sessao && txt(sessao.agente)) || 'Agente';
  const cab = h('div.perm-cab',
    criarAvatar(agenteId, aberto ? 'esperando_permissao' : (sessao && sessao.estado) || 'livre', 'm', undefined, { animar: false }),
    h('div.perm-id',
      el._contexto === 'porti' ? h('div.perm-sessao',
        h('strong', txt(sessao && sessao.titulo) || resumoPasta(sessao && sessao.pasta) || txt(p.sessao)),
        h('span.agente-nome', agenteNome),
        p.no ? h('span', nomeMaquina(p.no)) : null,
        sessao && sessao.pasta ? h('span.mono', resumoPasta(sessao.pasta)) : null,
      ) : h('div.perm-sessao', h('span.agente-nome', agenteNome)),
      h('div.perm-sessao', h('span.selo', txt(p.tipo_ferramenta, 'ferramenta')), aberto ? h('span.perm-prazo', h('span.led.quadrado.estado-esperando_permissao', { 'aria-hidden': 'true' }), h('span.perm-prazo-txt', prazo(p.vence_em))) : null),
      revelarBloco('div.perm-titulo', p.titulo),
    ),
  );

  const partes = [cab];

  const caminhos = Array.isArray(p.caminhos) ? p.caminhos : [];
  if (p.fora_da_pasta === true) {
    partes.push(h('div.perm-fora', { role: 'alert' },
      h('span.selo-fora', 'Fora da pasta da sessão'),
      listaCaminhos(caminhos.filter((c) => c && c.fora_da_pasta).length ? caminhos.filter((c) => c && c.fora_da_pasta) : caminhos),
    ));
  }
  if (caminhos.length && !(p.fora_da_pasta === true && caminhos.every((c) => c && c.fora_da_pasta))) {
    partes.push(h('div', h('div.apoio', 'Caminhos envolvidos'), listaCaminhos(caminhos)));
  }

  const n = contarRevelados(p);
  const textoCru = txt(p.conteudo_cru);
  const abrirCru = p.fora_da_pasta === true || n > 0;
  const prePreview = h('pre.cru-preview');
  revelarEm(prePreview, textoCru.split('\n').slice(0, 2).join('\n'));
  const pre = h('pre');
  revelarEm(pre, textoCru);
  const detCru = h('details.cru-det', abrirCru ? { open: true } : {},
    h('summary', 'Ver comando completo'),
    pre,
  );
  if (abrirCru) detCru.open = true;
  partes.push(h('section.cru', { 'aria-label': 'Conteúdo cru do agente' }, h('div.cru-cab', 'Conteúdo cru do agente'), prePreview, detCru));

  const notas = h('div.perm-notas');
  if (n > 0) notas.append(h('div.perm-nota.alerta', `${n} ${n === 1 ? 'caractere invisível revelado' : 'caracteres invisíveis revelados'} (marcados como U+XXXX).`));
  for (const s of Array.isArray(p.sinais_texto) ? p.sinais_texto : []) {
    if (!s || typeof s.campo !== 'string') continue;
    const tipos = (Array.isArray(s.tipos) ? s.tipos : []).map((t) => ROTULO_TIPO[t] || txt(t)).filter(Boolean).join(', ');
    notas.append(h('div.perm-nota.alerta', `Alerta do motor: o campo ${s.campo} contém ${tipos || 'caracteres sinalizados'}.`));
  }
  if (p.mascarado === true) notas.append(h('div.perm-nota', 'Trechos com aparência de segredo foram mascarados pelo motor.'));
  if (notas.childNodes.length) partes.push(notas);

  if (reg.aviso) partes.push(h(`div.perm-aviso${reg.aviso.erro ? '.erro' : ''}`, { role: 'alert' }, reg.aviso.texto));

  if (aberto) {

    const leitura = !podeEscrever();
    const ops = h('div.perm-opcoes', { role: 'group', 'aria-label': 'Decisão' });
    const opsValidas = opcoesValidas(p.opcoes);
    for (const o of opsValidas) {
      const negar = o.tipo.startsWith('negar');
      const b = botao(txt(o.nome) || rotuloTipoOpcao(o.tipo), {
        classe: negar ? 'perigo' : o.tipo === 'permitir_uma_vez' ? 'primario' : '',
        'data-opcao': o.opcao,
        'data-tipo': o.tipo,
        title: rotuloTipoOpcao(o.tipo),
        disabled: leitura || reg.situacao !== 'pendente' || reg.recusadas.has(o.opcao),
      }, () => responder(reg, o));
      ops.append(b);
    }
    const opUma = opsValidas.find((o) => o.tipo === 'permitir_uma_vez');
    if (!leitura && estado.eu && estado.eu.tipo_ator === 'pessoa' && estado.eu.papel === 'administrador' && p.tipo_ferramenta !== 'trocar_modo') {
      ops.append(botao('Sempre liberar…', {
        classe: 'fantasma pequeno',
        'data-acao': 'perm-sempre-liberar',
        disabled: reg.situacao !== 'pendente',
      }, () => import('./lazy/n4t-filtros-revisao.js').then((m) => m.abrirModalCriarFiltroDePedido(
        { tipo: 'sessao', ...p, agente: sessao ? txt(sessao.agente) : '' },
        { aoSalvarEAprovar: opUma ? () => responder(reg, opUma) : undefined },
      ))));
    }
    partes.push(ops);
    if (leitura) partes.push(h('div.perm-nota', { 'data-somente-leitura': '1' }, 'Somente leitura nesta área: quem decide é quem opera a área.'));
    if (reg.situacao === 'aguardando') partes.push(h('div.perm-nota', 'Resposta aceita pela máquina; aguardando a confirmação ao vivo.'));
  } else {
    partes.push(resultado(reg));
  }

  if (el._contexto === 'porti' && p.sessao) {
    partes.push(h('div.acoes', botao('Abrir conversa', { classe: 'pequeno', 'data-abrir-sessao': p.sessao }, () => emitir('abrir-sessao', { sessao: p.sessao, origem: el }))));
  }
  limpar(el, ...partes);
}

function resultado(reg) {
  const o = (reg.p.opcoes || []).find((x) => x && x.opcao === reg.opcaoEscolhida);
  const tipo = (o && o.tipo) || reg.tipoEscolhido || '';
  const nomeOp = (o && txt(o.nome)) || rotuloTipoOpcao(tipo) || txt(reg.opcaoEscolhida);
  const negada = tipo.startsWith('negar');
  let frase;
  if (reg.situacao === 'aceita' || (reg.situacao === 'encerrada' && reg.motivo === 'respondida')) {
    const qm = reg.quem && typeof reg.quem === 'object' ? txt(reg.quem.nome) || txt(reg.quem.pessoa) : '';
    const qTxt = qm ? ` · por ${qm}` : reg.quem === 'motor' ? ' · pelo motor' : '';
    frase = `${negada ? 'Negada' : 'Permitida'}: ${nomeOp}${qTxt}`;
  } else {
    frase = `Encerrado: ${ROTULO_ENCERRADA[reg.motivo] || ROTULO_SEM_EFEITO[reg.motivo] || txt(reg.motivo, 'sem efeito')}`;
  }
  return h(`div.perm-resultado${negada ? '.negada' : reg.situacao === 'aceita' || reg.motivo === 'respondida' ? '.permitida' : ''}`, { role: 'status' }, frase);
}

function revelarBloco(sel, texto) {
  const el = h(sel);
  revelarEm(el, txt(texto));
  return el;
}

function listaCaminhos(caminhos) {
  const ul = h('ul.perm-caminhos');
  for (const c of caminhos) {
    if (!c) continue;
    const li = h(`li${c.fora_da_pasta ? '.fora' : ''}`);
    revelarEm(li, txt(c.caminho));
    if (Number.isInteger(c.linha)) li.append(`:${c.linha}`);
    if (c.fora_da_pasta) li.append(' (fora da pasta)');
    ul.append(li);
  }
  return ul;
}

export async function responder(reg, opcao) {
  if (reg.situacao !== 'pendente' || !podeEscrever()) return;
  const chaveInt = `${reg.p.pedido}|${opcao.opcao}`;
  let int = intencoes.get(chaveInt);
  if (!int || int.concluida) {
    int = new Intencao();
    intencoes.set(chaveInt, int);
  }
  reg.situacao = 'enviando';
  reg.aviso = null;
  emitir('permissao', reg);
  const corpo = { sessao: reg.p.sessao, turno: reg.p.turno, pedido: reg.p.pedido, resumo: reg.p.resumo, opcao: opcao.opcao };
  try {
    const r = await int.executar(`/api/v1/permissoes/${enc(reg.p.pedido)}/responder`, { metodo: 'POST', corpo });
    if (!r) return;
    const d = r.dados;
    if (r.status === 202 || d.em_andamento) {
      reg.situacao = 'aguardando';
      reg.opcaoEscolhida = opcao.opcao;
      reg.tipoEscolhido = opcao.tipo;
    } else if (d.situacao === 'aceita') {
      reg.situacao = 'aceita';
      reg.opcaoEscolhida = opcao.opcao;
      reg.tipoEscolhido = opcao.tipo;
      reg.quem = estado.eu ? { pessoa: estado.eu.pessoa, nome: estado.eu.nome } : null;
      reg.decididaEm = new Date().toISOString();
    } else if (d.situacao === 'sem_efeito') {
      tratarSemEfeito(reg, d.motivo, opcao);
    } else {
      reg.situacao = 'pendente';
      reg.aviso = { texto: 'Resposta inesperada do servidor.', erro: true };
    }
  } catch (e) {
    reg.situacao = 'pendente';
    reg.aviso = { texto: e instanceof ErroApi ? mensagemAmigavel(e) + (e.codigo ? ` (${e.codigo})` : '') : 'Falha ao responder.', erro: true };
  }
  emitir('permissao', reg);
  emitir('contador', contarPendentes());
}

function tratarSemEfeito(reg, motivo, opcao) {
  const frase = ROTULO_SEM_EFEITO[motivo] || 'A resposta ficou sem efeito.';
  if (MOTIVOS_TERMINAIS.includes(motivo)) {
    reg.situacao = 'encerrada';
    reg.motivo = motivo;
    reg.aviso = null;
    reg.decididaEm = new Date().toISOString();
  } else if (MOTIVOS_OPCAO_RECUSADA.includes(motivo)) {
    reg.situacao = 'pendente';
    reg.recusadas.add(opcao.opcao);
    reg.aviso = { texto: `${frase} Escolha outra opção.`, erro: false };
  } else if (MOTIVOS_DIVERGENCIA.includes(motivo)) {
    reg.situacao = 'divergente';
    reg.aviso = { texto: `${frase} Recarregando os pedidos pendentes do servidor antes de nova decisão…`, erro: true };
    recarregarPendentes().then(() => {
      if (reg.situacao === 'divergente' || reg.situacao === 'pendente') {
        reg.situacao = 'pendente';
        reg.aviso = { texto: `${frase} Os dados foram recarregados do servidor; confira e decida de novo.`, erro: true };
        emitir('permissao', reg);
      }
    });
  } else {
    reg.situacao = 'encerrada';
    reg.motivo = motivo || 'sem_efeito';
    reg.decididaEm = new Date().toISOString();
  }
}

export function pendenteDaArea(p) {
  if (!p || typeof p.pedido !== 'string' || typeof p.sessao !== 'string' || !p.sessao) return false;
  if (eventoDeOutraArea(p.sessao, p)) return false;
  if (estado.sessoesSituacao === 'ok') return estado.sessoes.has(p.sessao);
  return true;
}

export async function recarregarPendentes() {

  if (!logado() || ehSoApps()) return;
  const area = estado.areaAtiva;
  const ger = estado.geracaoArea;
  try {
    const { dados } = await api.permissoes(area, sinalAreaAtual());
    if (!aindaValido(ger, area)) return;
    const lista = (Array.isArray(dados.permissoes) ? dados.permissoes : []).filter(pendenteDaArea);
    const vistos = new Set();
    for (const p of lista) {
      vistos.add(p.pedido);
      registrarPermissao(p);
    }
    for (const reg of estado.permissoes.values()) {
      if (pendente(reg) && !vistos.has(reg.p.pedido) && reg.situacao !== 'aguardando') {
        reg.situacao = 'encerrada';
        reg.motivo = reg.motivo || 'nao_encontrado';
        if (!reg.decididaEm) reg.decididaEm = new Date().toISOString();
        emitir('permissao', reg);
      }
    }
    estado.permissoesSituacao = 'ok';
    estado.permissoesErro = null;
  } catch (e) {
    if (e && e.name === 'AbortError') return;
    if (!aindaValido(ger, area)) return;
    if (!(e instanceof ErroApi && e.status === 401)) {
      estado.permissoesSituacao = estado.permissoes.size ? 'ok' : 'erro';
      estado.permissoesErro = e;
    }
  }
  emitir('permissoes-lista');
  emitir('contador', contarPendentes());
}

export { lerPonteiro };
