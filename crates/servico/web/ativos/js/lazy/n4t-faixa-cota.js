// Faixa global de alerta crítico quando nenhuma conta de IA tem cota disponível.
// Espelho do padrão da W-138 (n4t-faixa-rede.js): fica no topo de #casca para qualquer pessoa completa.

import { h, botao, limpar } from '../dom.js';
import { estado, ouvir, ehSoApps, logado, emitir } from '../estado.js';
import { carregarCssN4, ler } from './n4t-comum.js';

const INTERVALO_MS = 60_000;

let estadoCota = null; // { sem_cota_total: boolean, proxima_volta_em: number | null, redefinicao_elegiveis_qtd: number, redefinicao_modo: string }
let el = null;
let timer = null;
let ligada = false;
let soltar = [];
let desenhado = '';

const podeVer = () => logado() && !ehSoApps() && !!estado.eu && estado.eu.tipo_ator === 'pessoa';

function formatarVolta(proximaVoltaEm) {
  if (!proximaVoltaEm) return '';
  const agoraS = Math.floor(Date.now() / 1000);
  if (proximaVoltaEm <= agoraS) return '';
  const min = Math.max(1, Math.ceil((proximaVoltaEm - agoraS) / 60));
  const quando = min >= 60
    ? `${Math.floor(min / 60)} h ${min % 60 ? `${min % 60} min` : ''}`.trim()
    : `${min} min`;
  return ` Próxima volta em ~${quando}.`;
}

async function consultar() {
  if (!podeVer()) { fechar(); return; }
  try {
    const { dados } = await ler('/api/v1/agentes/limites');
    if (dados && typeof dados.sem_cota_total === 'boolean') {
      estadoCota = {
        sem_cota_total: dados.sem_cota_total,
        proxima_volta_em: typeof dados.proxima_volta_em === 'number' ? dados.proxima_volta_em : null,
        redefinicao_elegiveis_qtd: typeof dados.redefinicao_elegiveis_qtd === 'number' ? dados.redefinicao_elegiveis_qtd : 0,
        redefinicao_modo: typeof dados.redefinicao_modo === 'string' ? dados.redefinicao_modo : 'alerta',
      };
      desenhar();
    }
  } catch (e) {
    if (e && (e.status === 403 || e.status === 404 || e.status === 501)) desligar();
  }
}

function fechar() {
  estadoCota = null;
  desenhar();
}

function desligar() {
  if (timer) clearInterval(timer);
  timer = null;
  ligada = false;
  for (const f of soltar) f();
  soltar = [];
  fechar();
}

export function ligarFaixaCota() {
  if (!podeVer()) return;
  carregarCssN4();
  if (!ligada) {
    ligada = true;
    soltar = [
      ouvir('n4t-evento', (ev) => {
        if (!ev) return;
        if (ev.nome === 'cotas.esgotadas' && ev.dados) {
          estadoCota = {
            sem_cota_total: !!ev.dados.sem_cota_total,
            proxima_volta_em: typeof ev.dados.proxima_volta_em === 'number' ? ev.dados.proxima_volta_em : null,
            redefinicao_elegiveis_qtd: estadoCota ? estadoCota.redefinicao_elegiveis_qtd : 0,
            redefinicao_modo: estadoCota ? estadoCota.redefinicao_modo : 'alerta',
          };
          desenhar();
          if (ev.dados.sem_cota_total) consultar();
        } else if (ev.nome === 'limite.atualizado' || ev.nome === 'agente_conta.redefinicao') {
          consultar();
        }
      }),
      ouvir('estado-limpo', () => desligar()),
      ouvir('tela-visivel', () => consultar()),
    ];
    timer = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      consultar();
    }, INTERVALO_MS);
  }
  consultar();
}

function garantirEl() {
  if (el && el.isConnected) return el;
  const casca = document.getElementById('casca') || document.body;
  el = h('div.n4t-faixa-cota', { id: 'n4t-faixa-cota', role: 'alert', 'aria-live': 'assertive', hidden: true });
  const rede = document.getElementById('n4t-faixa-rede');
  if (rede && rede.parentElement === casca) rede.after(el);
  else casca.prepend(el);
  return el;
}

function desenhar() {
  if (typeof document === 'undefined') return;
  const alvo = garantirEl();
  if (!estadoCota || !estadoCota.sem_cota_total || !podeVer()) {
    alvo.hidden = true;
    limpar(alvo);
    desenhado = '';
    return;
  }
  const voltaTexto = formatarVolta(estadoCota.proxima_volta_em);
  const redefQtd = Number(estadoCota.redefinicao_elegiveis_qtd) || 0;
  const redefTexto = redefQtd > 0
    ? (redefQtd === 1 ? ' 1 conta aceita redefinição gratuita de limite.' : ` ${redefQtd} contas aceitam redefinição gratuita de limite.`)
    : '';
  const sig = `1|${voltaTexto}|${redefQtd}`;
  if (sig === desenhado) { alvo.hidden = false; return; }
  desenhado = sig;

  limpar(alvo,
    h('div.n4t-faixa-cota-linha',
      h('strong', 'Sem cota de IA disponível em nenhuma conta.'),
      h('span', `Nenhuma conta habilitada está livre agora.${voltaTexto}${redefTexto}`),
      botao('Ver contas e limites', { classe: 'pequeno' }, () => emitir('navegar', { vista: 'config', subvista: 'agentes' })),
    ),
  );
  alvo.hidden = false;
}

if (typeof window !== 'undefined') {
  ouvir('apps-lista', () => { if (!ligada) ligarFaixaCota(); });
  ligarFaixaCota();
}
