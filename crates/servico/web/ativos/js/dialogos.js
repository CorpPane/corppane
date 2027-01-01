// Diálogos modais acessíveis com <dialog> (Escape fecha e o foco volta à origem, TW-14).
// O fechamento por Escape é tratado aqui (keydown) e não só pelo `cancel`
// nativo, que alguns campos (ex.: type="search" preenchido) consomem.

import { h, botao, icone } from './dom.js';

export function abrirDialogo({ titulo, corpo = [], rodape = [], rotulo, aoFechar, classe = '' }) {
  const origem = document.activeElement;
  const idTit = `dlg-${Math.random().toString(36).slice(2, 9)}`;
  const fechar = botao('', { classe: 'fantasma icone', rotuloAria: 'Fechar', icone: 'fechar' }, () => dlg.close());
  const dlg = h(`dialog${classe ? '.' + classe : ''}`, { 'aria-labelledby': idTit, 'aria-label': rotulo },
    h('div.dlg',
      h('div.dlg-cab', h('h2', { id: idTit }, titulo), fechar),
      ...corpo,
      rodape.length ? h('div.dlg-rodape', ...rodape) : null,
    ),
  );
  // Escape fecha já, mesmo com foco num <input type="search"> preenchido: no
  // Chromium o campo consome o Escape (limpa o valor) e o <dialog> não recebe
  // `cancel`. Um componente interno que trate o próprio Escape (menu, lista)
  // chama preventDefault()/stopPropagation() e é respeitado (TW-14, W-5).
  dlg.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape' || e.defaultPrevented || e.isComposing) return;
    if (!dlg.open && !dlg.hasAttribute('open')) return;
    if (e.target && e.target !== dlg && typeof dlg.contains === 'function' && !dlg.contains(e.target)) return;
    e.preventDefault();
    dlg.close();
  });
  dlg.addEventListener('close', () => {
    dlg.remove();
    if (aoFechar) aoFechar(dlg.returnValue);
    if (origem && origem.isConnected && typeof origem.focus === 'function') origem.focus();
  });
  document.body.append(dlg);
  if (typeof dlg.showModal === 'function') dlg.showModal();
  else dlg.setAttribute('open', '');
  return dlg;
}

/** Confirmação explícita. Resolve true/false. */
export function confirmar({ titulo, texto, rotuloOk = 'Confirmar', perigo = false }) {
  return new Promise((resolver) => {
    let ok = false;
    const dlg = abrirDialogo({
      titulo,
      corpo: [h('p', texto)],
      rodape: [
        botao('Cancelar', {}, () => dlg.close()),
        botao(rotuloOk, { classe: perigo ? 'perigo' : 'primario', 'data-confirmar': '' }, () => {
          ok = true;
          dlg.close();
        }),
      ],
      aoFechar: () => resolver(ok),
    });
  });
}

const MAX_TOASTS = 3;
const SAIDA_TOAST_MS = 160;

function removerToastSuave(el) {
  if (!el || el._saindo) return;
  el._saindo = true;
  if (el._timerToast) { clearTimeout(el._timerToast); el._timerToast = null; }
  el.classList.add('saindo');
  const tm = setTimeout(() => el.remove(), SAIDA_TOAST_MS);
  if (tm && typeof tm.unref === 'function') tm.unref();
}

/** Aviso flutuante curto (role=status no contêiner #avisos). Máx. 3 empilhados, fechar, pausa no hover e saída suave. */
export function avisar(texto, erroOuOpcoes = false, extra = null) {
  const caixa = document.getElementById('avisos');
  if (!caixa) return null;
  const opc = erroOuOpcoes && typeof erroOuOpcoes === 'object'
    ? erroOuOpcoes
    : (extra && typeof extra === 'object' ? { ...extra, erro: erroOuOpcoes } : { erro: erroOuOpcoes });
  const erro = Boolean(opc.erro);
  const duracao = Number.isFinite(opc.duracaoMs) && opc.duracaoMs > 0 ? opc.duracaoMs : (erro ? 7000 : 4000);

  while (caixa.children.length >= MAX_TOASTS && caixa.children[0]) {
    caixa.children[0].remove();
  }

  let el = null;
  const filhos = [h('span.aviso-txt', texto)];
  if (opc.acaoRotulo && typeof opc.aoAcao === 'function') {
    filhos.push(botao(opc.acaoRotulo, { classe: 'fantasma pequeno aviso-bt', 'data-acao': 'aviso-acao' }, () => {
      try { opc.aoAcao(); } finally { removerToastSuave(el); }
    }));
  }
  filhos.push(botao('', { classe: 'fantasma pequeno icone aviso-fechar', icone: 'fechar', rotuloAria: 'Fechar aviso', 'data-acao': 'fechar-aviso' }, () => removerToastSuave(el)));
  el = h(`div.aviso-flutua${erro ? '.erro' : ''}`, filhos);
  caixa.append(el);

  let restante = duracao;
  let inicio = Date.now();
  let pausado = false;
  const agendar = () => {
    if (el._saindo || pausado) return;
    if (el._timerToast) clearTimeout(el._timerToast);
    inicio = Date.now();
    el._timerToast = setTimeout(() => removerToastSuave(el), Math.max(200, restante));
    if (el._timerToast && typeof el._timerToast.unref === 'function') el._timerToast.unref();
  };
  const pausar = () => {
    if (el._saindo || pausado) return;
    pausado = true;
    restante = Math.max(200, restante - (Date.now() - inicio));
    if (el._timerToast) { clearTimeout(el._timerToast); el._timerToast = null; }
  };
  const retomar = () => {
    if (el._saindo || !pausado) return;
    pausado = false;
    agendar();
  };
  el.addEventListener('pointerenter', pausar);
  el.addEventListener('pointerleave', retomar);
  el.addEventListener('focusin', pausar);
  el.addEventListener('focusout', retomar);
  agendar();
  return el;
}

export { icone };
