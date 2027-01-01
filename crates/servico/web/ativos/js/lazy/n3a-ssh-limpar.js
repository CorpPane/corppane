// Limpeza em lote de pedidos SSH S-24 antigos em Por ti › Permissões e Por ti › Envios.
// POST /api/v1/servidores/pedidos/limpar-antigos (prévia `dry_run: true` + remoção `estado = 'negado'`).
// CSP C-8 / Trusted Types: só h() e textContent; zero HTML cru ou estilo inline.

import { h, botao, limpar } from '../dom.js';
import { chamar, novaChave, mensagemAmigavel } from '../api.js';
import { abrirDialogo, avisar } from '../dialogos.js';
import { estado, emitir, podeEscrever } from '../estado.js';
import { txt, FMT_NUMERO } from '../util.js';

export const ROTA_LIMPAR_SSH = '/api/v1/servidores/pedidos/limpar-antigos';
export const HORAS_SSH_ANTIGO = 24;

const souPessoa = () => !estado.eu || !estado.eu.tipo_ator || estado.eu.tipo_ator === 'pessoa';

function garantirCssLimparSsh() {
  if (typeof document === 'undefined' || !document.head) return;
  if (document.getElementById('css-lazy-n3a-ssh-limpar')) return;
  const link = h('link', {
    id: 'css-lazy-n3a-ssh-limpar',
    rel: 'stylesheet',
    href: new URL('../../css/lazy/n3a-ssh-limpar.css', import.meta.url).href,
  });
  document.head.append(link);
}

/** Retorna verdadeiro quando o pedido SSH S-24 tem idade >= `horas` (padrão 24 h). */
export function pedidoSshAntigo(e, agoraMs = Date.now(), horas = HORAS_SSH_ANTIGO) {
  if (!e || e.canal !== 'servidor_ssh') return false;
  const raw = Number(e.criado_em);
  if (!Number.isFinite(raw) || raw <= 0) return false;
  const criadoMs = raw < 1e11 ? raw * 1000 : raw;
  return (agoraMs - criadoMs) >= horas * 3600 * 1000;
}

function textoQtd(n) {
  return n === 1 ? '1 pedido SSH' : `${FMT_NUMERO.format(n)} pedidos SSH`;
}

/** Abre o diálogo de prévia e limpeza em lote de pedidos SSH S-24 antigos/pendentes. */
export function abrirDialogoLimparSsh(v, { area = estado.areaAtiva || '', chamarImpl = chamar } = {}) {
  garantirCssLimparSsh();
  const corpo = h('div.limpeza-ssh');
  const erro = h('p.alerta', { role: 'alert', hidden: true });
  const resumoBox = h('div');
  const listaSrvs = h('ul.limpeza-ssh-srvs', { hidden: true });
  const btConfirmar = botao('Remover pedidos SSH', {
    classe: 'perigo',
    disabled: true,
    'data-ssh-limpar-confirmar': '1',
  });
  const btCancelar = botao('Cancelar', { classe: 'fantasma' });

  let modo = 'antigos'; // 'antigos' | 'todos'
  let previaAntigos = null;
  let previaTodos = null;
  let ocup = false;

  const dlg = abrirDialogo({
    titulo: 'Limpar pedidos SSH antigos',
    rotulo: 'Limpar pedidos SSH antigos pendentes',
    classe: 'limpeza-ssh-dlg',
    corpo: [corpo],
    rodape: [btCancelar, btConfirmar],
  });
  btCancelar.addEventListener('click', () => dlg.close());

  const atualizarResumo = () => {
    const atual = modo === 'todos' ? previaTodos : previaAntigos;
    const n = atual ? Number(atual.removidos) || 0 : 0;
    const exp = atual ? Number(atual.expirados_saneados) || 0 : 0;
    const srvs = atual && Array.isArray(atual.por_servidor) ? atual.por_servidor : [];
    limpar(listaSrvs);
    if (srvs.length) {
      for (const s of srvs) {
        listaSrvs.append(h('li',
          h('code.mono', txt(s.slug || s.servidor_id)),
          h('span.num', textoQtd(Number(s.quantidade) || 0))));
      }
      listaSrvs.hidden = false;
    } else {
      listaSrvs.hidden = true;
    }
    btConfirmar.disabled = ocup || (n <= 0 && exp <= 0);
    btConfirmar.textContent = n > 0
      ? `Remover ${textoQtd(n)}`
      : (exp > 0 ? `Limpar ${exp} expirado${exp === 1 ? '' : 's'}` : 'Nada para limpar');
  };

  const montarOpcoes = () => {
    const nAnt = previaAntigos ? Number(previaAntigos.removidos) || 0 : 0;
    const nTot = previaTodos ? Number(previaTodos.removidos) || 0 : 0;
    if (nAnt === 0 && nTot > 0) modo = 'todos';

    const rAnt = h('input', { type: 'radio', name: 'ssh-limpar-modo', value: 'antigos', checked: modo === 'antigos' });
    const rTot = h('input', { type: 'radio', name: 'ssh-limpar-modo', value: 'todos', checked: modo === 'todos' });
    rAnt.addEventListener('change', () => { if (rAnt.checked) { modo = 'antigos'; atualizarResumo(); } });
    rTot.addEventListener('change', () => { if (rTot.checked) { modo = 'todos'; atualizarResumo(); } });

    limpar(resumoBox,
      h('p.apoio', 'Os pedidos removidos são marcados como negados e auditados sem executar nada nos servidores.'),
      h('div.limpeza-ssh-opcoes',
        h('label.limpeza-ssh-op',
          rAnt,
          h('span.limpeza-ssh-op-txt',
            h('span.limpeza-ssh-op-tit', `Somente antigos (mais de ${HORAS_SSH_ANTIGO} h)`),
            h('span.limpeza-ssh-op-sub', `${textoQtd(nAnt)} elegíveis`))),
        h('label.limpeza-ssh-op',
          rTot,
          h('span.limpeza-ssh-op-txt',
            h('span.limpeza-ssh-op-tit', 'Todos os pedidos SSH pendentes'),
            h('span.limpeza-ssh-op-sub', `${textoQtd(nTot)} pendentes no total`)))));
    atualizarResumo();
  };

  corpo.append(h('p.apoio', { 'data-ssh-carregando': '1' }, 'Carregando prévia dos pedidos SSH…'), resumoBox, listaSrvs, erro);

  const pedir = (payload, usarChave = false) => chamarImpl(ROTA_LIMPAR_SSH, {
    metodo: 'POST',
    corpo: area ? { ...payload, area } : payload,
    ...(usarChave ? { chave: novaChave() } : {}),
  });

  Promise.all([
    pedir({ dry_run: true, min_idade_horas: HORAS_SSH_ANTIGO, todos: false }),
    pedir({ dry_run: true, todos: true }),
  ])
    .then(([rAnt, rTot]) => {
      previaAntigos = rAnt && rAnt.dados ? rAnt.dados : { removidos: 0, por_servidor: [] };
      previaTodos = rTot && rTot.dados ? rTot.dados : { removidos: 0, por_servidor: [] };
      const ld = corpo.querySelector('[data-ssh-carregando]');
      if (ld) ld.remove();
      montarOpcoes();
    })
    .catch((e) => {
      const ld = corpo.querySelector('[data-ssh-carregando]');
      if (ld) ld.remove();
      erro.textContent = mensagemAmigavel(e);
      erro.hidden = false;
    });

  btConfirmar.addEventListener('click', async () => {
    if (ocup) return;
    ocup = true;
    erro.hidden = true;
    btConfirmar.disabled = true;
    try {
      const todos = modo === 'todos';
      const { dados } = await pedir({
        dry_run: false,
        todos,
        ...(todos ? {} : { min_idade_horas: HORAS_SSH_ANTIGO }),
      }, true);
      const removidos = dados ? Number(dados.removidos) || 0 : 0;
      const agoraMs = Date.now();
      if (v && v.n3a && v.n3a.dados && Array.isArray(v.n3a.dados.envios)) {
        v.n3a.dados.envios = v.n3a.dados.envios.filter((e) => {
          if (!e || e.canal !== 'servidor_ssh') return true;
          if (area && e.area && e.area !== area) return true;
          return !todos && !pedidoSshAntigo(e, agoraMs, HORAS_SSH_ANTIGO);
        });
      }
      avisar(removidos > 0
        ? `${textoQtd(removidos)} ${removidos === 1 ? 'removido' : 'removidos'}.`
        : 'Pedidos SSH expirados saneados.');
      dlg.close();
      emitir('n3a-porti');
      emitir('contador');
      if (v && typeof v.render === 'function') v.render();
    } catch (e) {
      erro.textContent = mensagemAmigavel(e);
      erro.hidden = false;
      ocup = false;
      atualizarResumo();
    }
  });

  return dlg;
}

/** Faixa compacta exibida acima dos pedidos SSH em Por ti › Permissões e Por ti › Envios. */
export function criarFaixaLimparSsh(v, enviosSsh, { chamarImpl = chamar } = {}) {
  const lista = Array.isArray(enviosSsh) ? enviosSsh.filter((e) => e && e.canal === 'servidor_ssh') : [];
  if (!lista.length || !souPessoa() || !podeEscrever()) return null;
  const agoraMs = Date.now();
  const antigos = lista.filter((e) => pedidoSshAntigo(e, agoraMs, HORAS_SSH_ANTIGO)).length;
  if (antigos === 0 && lista.length < 2) return null;
  garantirCssLimparSsh();
  const rotTotal = lista.length === 1 ? '1 operação SSH pendente' : `${FMT_NUMERO.format(lista.length)} operações SSH pendentes`;
  const texto = antigos > 0
    ? `${rotTotal} · ${FMT_NUMERO.format(antigos)} com mais de ${HORAS_SSH_ANTIGO} h`
    : rotTotal;
  return h(`div.n3a-ssh-faixa${antigos > 0 ? '.com-antigos' : ''}`, {
    'data-ssh-resumo': `${lista.length}:${antigos}`,
  },
    h('span.n3a-ssh-faixa-txt', texto),
    botao(antigos > 0 ? 'Limpar SSH antigos' : 'Limpar pendentes…', {
      classe: 'pequeno',
      'data-acao': 'porti-limpar-ssh',
    }, () => abrirDialogoLimparSsh(v, { area: estado.areaAtiva || '', chamarImpl })));
}
