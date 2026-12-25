// N3-A · compositor da Caixa com Anexar, Ditar e Agendar operacionais (W-83), paleta / e @,
// interceptação de segredo (CONV-24) e rascunho vindo do compartilhamento do sistema (W-101,
// /caixa?compartilhado=1), que entra no campo para revisão e nunca é enviado sozinho.
// CSP C-8 / Trusted Types: só h() e textContent.

import { h, botao, limpar, icone } from '../dom.js';
import { avisar } from '../dialogos.js';
import { estado, emitir, ouvir, logado, podeEscrever, ehSoApps, vistaVisivel } from '../estado.js';
import { api, resultadoDe } from '../api.js';
import { VistaCaixa } from '../caixa.js';
import { revelarEm, contarOcultos } from '../revelar.js';
import { txt } from '../util.js';
import { Paleta, Anexos, ligarSoltar, protegerSegredos, dialogoAgendar, dialogoSegredo, ligarAlertaSegredo, garantirCss, inserirAntes } from './n3a-compositor.js';
import { ligarCaixaOrq } from './caixa-orq.js';
import { ligarSimbolos } from './simbolos-agentes.js';
import { ligarCaixaQuadro } from './caixa-quadro.js';
import { listaNoLugar } from './lugar-na-tela.js';

const iconeSeguro = (nome, reserva = 'audio') => (icone(nome).childNodes.length > 0 ? nome : reserva);

/**
 * Envolve VistaCaixa.prototype sem acrescentar 1 byte à Faixa 1 (caixa.js):
 * garante Ditar visível ao carregar, paridade de envio/roteador, sincronia de nós e limpeza W-95.
 */
export function envolverCaixa() {
  if (VistaCaixa.prototype.__caixaParidadeEnvolvida) return;
  VistaCaixa.prototype.__caixaParidadeEnvolvida = true;

  const renderOrig = VistaCaixa.prototype.render;
  const sincronizarNosOrig = VistaCaixa.prototype.sincronizarNos;
  const aoTrocarAgenteOrig = VistaCaixa.prototype.aoTrocarAgente;
  const zerarOrig = VistaCaixa.prototype.zerar;
  const mandarOrig = VistaCaixa.prototype.mandar;
  const ponteOrig = VistaCaixa.prototype.atualizarPonteApps;

  VistaCaixa.prototype.render = function renderParidade() {
    renderOrig.call(this);
    if (logado() && !ehSoApps() && vistaVisivel(this.raiz)) {
      this.n3aFaz((m) => m.sincronizar && m.sincronizar(this));
    }
  };

  VistaCaixa.prototype.atualizarPonteApps = function ponteParidade() {
    ponteOrig.call(this);
    if (logado() && !ehSoApps() && !this.caixaOrq && vistaVisivel(this.raiz)) {
      this.n3aFaz((m) => m.sincronizar && m.sincronizar(this));
    }
  };

  VistaCaixa.prototype.sincronizarNos = function sincronizarNosParidade() {
    sincronizarNosOrig.call(this);
    if (this.caixaOrq) this.caixaOrq.sincronizar();
  };

  VistaCaixa.prototype.aoTrocarAgente = function aoTrocarAgenteParidade() {
    aoTrocarAgenteOrig.call(this);
    if (this.caixaOrq) this.caixaOrq.sincronizar();
  };

  VistaCaixa.prototype.zerar = function zerarParidade() {
    zerarOrig.call(this);
    limparN3aCaixa(this);
    if (this.caixaOrq) this.caixaOrq.zerar();
  };

  VistaCaixa.prototype.mandar = async function mandarParidade() {
    if (logado() && podeEscrever()) {
      await this.n3aFaz(() => {});
      if (this.caixaOrq && await this.caixaOrq.enviar()) return;
    }
    try {
      return await mandarOrig.call(this);
    } finally {
      if (this.caixaOrq) this.caixaOrq.atualizarBotao();
    }
  };

  // L-01: só acorda a instância viva se #vista-caixa estiver realmente visível (fora de #vistas-deposito) e fora de conta so_apps.
  if (logado() && !ehSoApps() && typeof document !== 'undefined') {
    const elCaixa = document.getElementById('vista-caixa');
    if (elCaixa && vistaVisivel(elCaixa)) emitir('app-tela-atualizada');
  }
}

// Sonda respondida vale 10 min (os modelos de um agente não mudam a cada minuto); a que falhou, 1 min.
const SONDA_VALE_MS = 6e5;
const SONDA_FALHOU_MS = 6e4;

/**
 * Modelo e esforço das Opções vêm da sonda do agente, que custa uma ida à máquina. Cada `nos-lista`
 * passa por aqui: com a mesma máquina e o mesmo agente (`v.sonda`, trocado por caixa.js quando um deles
 * ou a conexão muda) só sonda de novo depois do prazo, e com a aba escondida espera ela voltar.
 */
export function sondarOpcoes(v) {
  const s = v.sonda;
  if (!s || !s.no || !s.ag || !v.opcoesAbertas || !logado() || document.hidden || Date.now() < (s.ate || 0)) return;
  s.ate = Infinity; // em voo
  api.sondar(s.no, s.ag).then(({ dados }) => {
    s.ate = Date.now() + SONDA_VALE_MS;
    if (v.sonda === s) preencherOpcoes(v, resultadoDe(dados).anuncio);
  }, () => { s.ate = Date.now() + SONDA_FALHOU_MS; });
}

/** Põe nos seletores o que o agente anunciou; a escolha já feita fica, se ainda existe. */
function preencherOpcoes(v, anuncio) {
  const opcoes = anuncio && Array.isArray(anuncio.opcoes) ? anuncio.opcoes : [];
  for (const [sel, cat] of [[v.selModelo, 'model'], [v.selEsforco, 'thought_level']]) {
    const o = opcoes.find((x) => x && x.categoria === cat && Array.isArray(x.valores));
    const valores = o ? o.valores : [];
    const antes = sel.value;
    limpar(sel, h('option', { value: '' }, 'Padrão do agente'), valores.map((x) => h('option', { value: x.valor }, txt(x.nome) || x.valor)));
    sel.value = valores.some((x) => x.valor === antes) ? antes : '';
  }
}

export function ligar(v) {
  envolverCaixa();
  listaNoLugar(v.lista); // #105383: também quando o renderLista desta Caixa já veio preso ao de antes do lembrete
  if (v.n3a) return;
  ouvir('tela-visivel', () => sondarOpcoes(v));
  garantirCss();
  ligarSimbolos(estado.sessoes);
  v.n3a = { preparar, enviado };
  v.anexosN3a = [];
  v.menuN3a = h('ul.comandos-menu.n3a-pal-caixa', { id: 'caixa-paleta', role: 'listbox', hidden: true, 'aria-label': 'Comandos, skills, prompts e citações' });
  v.campoTexto.setAttribute('aria-autocomplete', 'list');
  v.campoTexto.setAttribute('aria-controls', 'caixa-paleta');
  v.campoTexto.after(v.menuN3a);
  v.paleta = new Paleta(v.campoTexto, v.menuN3a, { comandos: () => [], prefixoId: 'caixa-pal' });
  v.campoTexto.addEventListener('input', () => v.paleta.atualizar());
  // o módulo chega depois do 1º foco: o que já foi digitado ou colado antes disso também abre a paleta
  if (v.campoTexto.value && typeof document !== 'undefined' && document.activeElement === v.campoTexto) v.paleta.atualizar();
  v.campoTexto.addEventListener('keydown', (e) => {
    if (v.paleta.tecla(e)) e.stopImmediatePropagation();
    if (e.key && e.key.toLowerCase() === 'm' && e.ctrlKey && e.shiftKey) {
      e.preventDefault();
      ditar(v);
    } else if (e.key && e.key.toLowerCase() === 'k' && e.ctrlKey && e.shiftKey) {
      e.preventDefault();
      dialogoSegredo({ campo: v.campoTexto });
    }
  }, true);

  v.elAnexosN3a = h('div.anexos.n3a-anexos-caixa', { hidden: true });
  v.menuN3a.after(v.elAnexosN3a);
  v.gavetaAnexos = new Anexos(v.elAnexosN3a, v.anexosN3a, {});
  v.arquivoN3a = h('input', { type: 'file', multiple: true, hidden: true, 'aria-hidden': 'true', tabindex: '-1' });
  v.arquivoN3a.addEventListener('change', () => {
    const fs = [...(v.arquivoN3a.files || [])];
    v.arquivoN3a.value = '';
    anexar(v, fs);
  });
  v.elCompor.append(v.arquivoN3a);
  ligarSoltar(v.elCompor, v.campoTexto, (fs) => anexar(v, fs));

  v.btDitar = botao('Voz', { classe: 'fantasma pequeno n3a-ditar', icone: iconeSeguro('microfone'), 'aria-pressed': 'false', 'data-acao': 'ditar', title: 'Falar (Ctrl+Shift+M)' }, () => ditar(v));
  v.btAnexar.after(v.btDitar);
  v.inputAudioCaixa = h('input', { type: 'file', accept: 'audio/*,.mp3,.wav,.m4a,.ogg,.webm,.flac', hidden: true, 'aria-hidden': 'true', tabindex: '-1' });
  v.inputAudioCaixa.addEventListener('change', async () => {
    const f = v.inputAudioCaixa.files && v.inputAudioCaixa.files[0];
    v.inputAudioCaixa.value = '';
    if (!f) return;
    (await garantirDitado(v)).enviarArquivo(f);
  });
  v.btArquivoAudio = botao('Enviar arquivo', { classe: 'fantasma pequeno n3a-ditado-arquivo', icone: 'anexar', 'data-acao': 'enviar-audio', title: 'Enviar arquivo de áudio para transcrever' }, () => v.inputAudioCaixa.click());
  v.elCompor.append(v.inputAudioCaixa);
  v.btSegredo = botao('Segredo', { classe: 'fantasma pequeno', icone: 'cadeado', 'data-acao': 'inserir-segredo', title: 'Guardar ou citar segredo do cofre (Ctrl+Shift+K)' }, () => dialogoSegredo({ campo: v.campoTexto }));
  v.btDitar.after(v.btSegredo);
  v.btIdeias = botao('Ideias', { classe: 'fantasma pequeno n3a-ideias', icone: 'ideias', 'data-acao': 'abrir-ideias', title: 'Explorar ideias, prompts e rotinas prontas' }, () => emitir('navegar', { vista: 'ideias' }));
  v.btIdeias.hidden = ehSoApps();
  v.btSegredo.after(v.btIdeias);

  ligarCaixaQuadro(v);

  // Atalho sutil no estado vazio da Caixa sem engordar a Faixa 1 (caixa.js).
  const decorarVazio = () => {
    if (v.btIdeias) v.btIdeias.hidden = ehSoApps();
    if (ehSoApps() || !v.corpoLista) return;
    const vazio = v.corpoLista.querySelector('.vazio');
    if (!vazio || vazio.querySelector('[data-acao="vazio-ver-ideias"]')) return;
    vazio.append(botao('Ver ideias', { classe: 'fantasma pequeno', icone: 'ideias', 'data-acao': 'vazio-ver-ideias' }, () => emitir('navegar', { vista: 'ideias' })));
  };
  if (typeof v.renderLista === 'function') {
    const origRenderLista = v.renderLista.bind(v);
    v.renderLista = (...args) => {
      if (v.caixaOrq && typeof v.caixaOrq.atualizarItensRoteados === 'function') {
        v.caixaOrq.atualizarItensRoteados();
      }
      const r = origRenderLista(...args);
      decorarVazio();
      if (v.caixaQuadro) v.caixaQuadro.render();
      return r;
    };
  }
  decorarVazio();
  v.elDitado = h('div.n3a-ditado', { hidden: true, role: 'status', 'aria-live': 'polite' });
  const origReplaceDitado = v.elDitado.replaceChildren.bind(v.elDitado);
  v.elDitado.replaceChildren = (...filhos) => {
    origReplaceDitado(...filhos);
    if (!v.elDitado.hidden && v.elDitado.childNodes.length > 0 && v.elDitado.getAttribute('data-ditado') !== 'transcrevendo') {
      const acoes = v.elDitado.querySelector('.acoes');
      const alvo = acoes || v.elDitado;
      if (v.btArquivoAudio && v.btArquivoAudio.parentNode !== alvo) alvo.append(v.btArquivoAudio);
    }
  };
  inserirAntes(v.campoTexto.parentNode, v.elDitado, v.campoTexto);
  v.n3aAlertaSegredo = ligarAlertaSegredo(v.campoTexto, v.campoTexto.parentNode, { antesDe: v.elDitado });

  const orq = ligarCaixaOrq(v, { prepararBase: preparar, enviadoBase: enviado });
  v.n3a = {
    preparar,
    enviado,
    sincronizar: () => {
      orq.sincronizar();
      if (v.caixaQuadro) v.caixaQuadro.render();
    },
    enviar: () => orq.enviar(),
    zerar: () => {
      limparN3aCaixa(v);
      orq.zerar();
    },
    atualizarBotao: () => orq.atualizarBotao(),
    contaSelecionada: () => orq.contaSelecionada(),
  };
  if (v.caixaQuadro) v.caixaQuadro.render();
  lerCompartilhado(v);
}

export function sincronizar(v) {
  if (v && v.caixaOrq) v.caixaOrq.sincronizar();
  if (v && v.caixaQuadro) v.caixaQuadro.render();
}

export function anexar(v, arquivos) {
  v.erroComp('');
  return v.gavetaAnexos.adicionar(arquivos, (m) => v.erroComp(m));
}

export function escolherArquivos(v) {
  v.arquivoN3a.click();
}

async function garantirDitado(v) {
  if (!v.ditado) {
    const m = await import('./n3a-ditado.js');
    // dois cliques seguidos esperam o mesmo import: só o primeiro cria o controle
    v.ditado ||= m.criarDitado({
      campo: v.campoTexto,
      botao: v.btDitar,
      painel: v.elDitado,
      aoInserir: () => { v.ditadoAux = true; },
      // Mandar com a gravação ativa encerra, transcreve e manda o pedido (preparar → pararEInserir)
      dicaEnvio: 'Mandar já envia o pedido.',
    });
  }
  return v.ditado;
}

async function ditar(v) {
  await (await garantirDitado(v)).alternar();
  if (!v.ditado.estado && v.elDitado && v.elDitado.hidden) {
    v.elDitado.hidden = false;
    v.elDitado.setAttribute('data-ditado', 'arquivo');
    limpar(v.elDitado,
      h('span.n3a-ditado-rot', 'Envie um arquivo de áudio para transcrever:'),
      h('div.acoes',
        v.btArquivoAudio,
        botao('Fechar', { classe: 'fantasma pequeno', 'data-acao': 'ditado-fechar' }, () => {
          v.elDitado.hidden = true;
          v.elDitado.removeAttribute('data-ditado');
          limpar(v.elDitado);
        }),
      ),
    );
  }
}

export function agendar(v) {
  if (v && v.caixaOrq) return v.caixaOrq.alternarAgendar();
  const texto = v.campoTexto.value;
  const corpo = { texto, no: v.selNo.value, agente: v.selAgente.value, perfil: v.selPerfil.value, pasta: v.campoPasta.value.trim() };
  dialogoAgendar(corpo).then((criado) => {
    if (criado && v.campoTexto.value === texto) v.campoTexto.value = '';
  });
}

/** Corpo do POST /api/v1/sessoes: segredo, anexos por id e origem do texto. null = não manda. */
async function preparar(v, corpo) {
  // Mandar com o áudio ainda gravando ou transcrevendo: espera o texto e ele sai como "ditado", sem outro clique
  let semRevisao = false;
  if (v.ditado && v.ditado.pendente()) {
    if ((await v.ditado.pararEInserir()) === null) return null;
    semRevisao = true;
  }
  if (v.gavetaAnexos.pendentes()) {
    v.erroComp('Espere os anexos terminarem de subir (ou remova o que falhou).');
    return null;
  }
  const texto = v.campoTexto.value.trim();
  if (texto) {
    const protegido = await protegerSegredos(texto);
    if (protegido === null) return null;
    if (protegido !== texto) {
      v.campoTexto.value = protegido;
      v.trocadoN3a = protegido;
    }
    corpo.primeiro_pedido = { ...(corpo.primeiro_pedido || {}), texto: protegido };
  }
  const ids = v.gavetaAnexos.ids();
  if (ids.length) corpo.primeiro_pedido = { ...(corpo.primeiro_pedido || { texto: '' }), anexos_ids: ids };
  if (corpo.primeiro_pedido) {
    // EM-T5: texto do compartilhamento sai como "compartilhar"; ditado sem revisão, como "ditado"
    corpo.primeiro_pedido.origem_entrada = v.origemCompartilhar || corpo.primeiro_pedido.origem_entrada === 'compartilhar' ? 'compartilhar' : semRevisao ? 'ditado' : 'app';
    if (v.ditadoAux && !semRevisao) corpo.primeiro_pedido.auxiliado_por_ditado = true;
  }
  return corpo;
}

function enviado(v) {
  if (v.trocadoN3a !== undefined && v.campoTexto.value === v.trocadoN3a) v.campoTexto.value = '';
  v.trocadoN3a = undefined;
  if (v.anexosN3a) v.anexosN3a.length = 0;
  if (v.gavetaAnexos) v.gavetaAnexos.render();
  v.ditadoAux = false;
  v.origemCompartilhar = false;
  if (v.avisoCompartilhado) {
    v.avisoCompartilhado.remove();
    v.avisoCompartilhado = null;
  }
  if (v.n3aAlertaSegredo) v.n3aAlertaSegredo.atualizar();
}

/** W-95: limpa memória e DOM da camada N3-A da Caixa no sair/401 (sem vazar entre pessoas na mesma aba). */
function limparN3aCaixa(v) {
  if (!v) return;
  if (v.paleta && typeof v.paleta.zerar === 'function') v.paleta.zerar();
  if (v.gavetaAnexos && typeof v.gavetaAnexos.limparTudo === 'function') v.gavetaAnexos.limparTudo();
  enviado(v);
  if (v.ditado && typeof v.ditado.descartar === 'function') {
    try { Promise.resolve(v.ditado.descartar(true)).catch(() => {}); } catch { /* noop */ }
  }
  if (v.elDitado) {
    v.elDitado.hidden = true;
    v.elDitado.removeAttribute('data-ditado');
    v.elDitado.textContent = '';
  }
  if (v.caixaQuadro) v.caixaQuadro.zerar();
  if (v.campoTexto && typeof v.campoTexto.removeAttribute === 'function') {
    v.campoTexto.removeAttribute('data-compartilhado');
  }
}

// ---------------------------------------------------------------------------
// W-101: rascunho do Share Target (gravado pelo service worker no IndexedDB)
// ---------------------------------------------------------------------------
async function lerCompartilhado(v) {
  if (!v.compartilhado) return;
  // a marca foi lida no montar (o roteador limpa a URL antes deste módulo chegar)
  const marca = String(v.compartilhado);
  v.compartilhado = false;
  if (/[?&]compartilhado=/.test(location.search) && history.replaceState) history.replaceState(history.state, '', '/caixa');
  // o service worker recusou o que chegou: diz o porquê em vez de abrir a Caixa calada
  if (marca === 'grande') return avisar('O compartilhamento não entrou: até 10 arquivos de 100 MiB cada.', true);
  if (marca !== '1') return avisar('O compartilhamento não chegou. Tente compartilhar de novo.', true);
  let rascunho = null;
  try {
    const m = await import('./n3a-pwa.js');
    rascunho = await m.tirarCompartilhado();
  } catch {
    rascunho = null;
  }
  if (!rascunho) return avisar('O conteúdo compartilhado expirou ou já foi usado.', true);
  const partes = [rascunho.titulo, rascunho.texto, rascunho.url].map((x) => txt(x).trim()).filter(Boolean);
  const texto = [...new Set(partes)].join('\n');
  if (texto) {
    v.campoTexto.value = v.campoTexto.value ? `${v.campoTexto.value}\n${texto}` : texto;
    if (v.n3aAlertaSegredo) v.n3aAlertaSegredo.atualizar();
  }
  v.origemCompartilhar = true;
  const ocultos = contarOcultos(texto) + (rascunho.arquivos || []).reduce((n, a) => n + contarOcultos(txt(a.name)), 0);
  const nota = h('div.faixa.marca.n3a-compartilhado', { role: 'status' },
    // qualquer site pode postar no Share Target: o texto não afirma a origem
    h('span.faixa-tit', 'Texto recebido para um novo pedido'),
    h('span', 'Pode ter vindo de outro app ou site. Revise antes de mandar: nada sai sozinho.'),
    ocultos ? h('span.selo.vez', `${ocultos} caractere${ocultos > 1 ? 's' : ''} oculto${ocultos > 1 ? 's' : ''} no texto recebido`) : null);
  if (ocultos) {
    const previa = h('p.mono.n3a-previa-oculto');
    revelarEm(previa, texto);
    nota.append(previa);
  }
  v.avisoCompartilhado = nota;
  inserirAntes(v.campoTexto.parentNode, nota, v.campoTexto);
  // arquivos recebidos só sobem depois de um toque explícito (nada sai sozinho)
  const arquivos = Array.isArray(rascunho.arquivos) ? rascunho.arquivos : [];
  if (arquivos.length) {
    const lista = h('ul.n3a-compart-arqs', arquivos.map((a) => {
      const li = h('li.mono');
      revelarEm(li, txt(a.name));
      return li;
    }));
    const bt = botao(`Anexar ${arquivos.length} arquivo${arquivos.length > 1 ? 's' : ''} recebido${arquivos.length > 1 ? 's' : ''}`, { classe: 'pequeno', 'data-acao': 'anexar-compartilhados' }, () => {
      bt.disabled = true;
      anexar(v, arquivos);
    });
    nota.append(lista, bt);
  }
  v.campoTexto.focus();
  if (estado.eu) v.campoTexto.setAttribute('data-compartilhado', '1');
}
