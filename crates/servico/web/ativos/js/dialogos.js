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

/** Aviso flutuante curto (role=status no contêiner #avisos). */
export function avisar(texto, erro = false) {
  const caixa = document.getElementById('avisos');
  if (!caixa) return;
  const el = h(`div.aviso-flutua${erro ? '.erro' : ''}`, texto);
  caixa.append(el);
  setTimeout(() => el.remove(), erro ? 7000 : 4000);
}

export { icone };
