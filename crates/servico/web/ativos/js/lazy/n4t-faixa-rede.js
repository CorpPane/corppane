// W-138 · Faixa global de alteração de rede aberta (C11-19, C11-39), no topo de toda tela do administrador.
// - Contagem regressiva até `confirma_ate`; ao vencer, a volta automática acontece no servidor.
// - `Confirmar` exige gesto novo: nunca é disparado sozinho nem reaproveita o clique que aplicou
//   (o botão fica travado por um instante depois de aparecer, e só aceita clique de verdade).
// - `token_confirmacao` só vive nesta variável de módulo (nunca em storage, URL ou console);
//   vem da resposta 202 que abriu a alteração. Sem ele (outra aba, recarga), resta Desfazer.
// - `exige_prova`: instrução de abrir sessão nova pela porta de emergência, do MESMO endereço
//   e da MESMA família (IPv4 ou IPv6) de onde se vai confirmar, e aviso ao vivo de `prova_vista`.

import { h, botao, limpar } from '../dom.js';
import { estado, ouvir, souAdmin, ehSoApps, logado } from '../estado.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import { carregarCssN4, contagem, ler, mudar, textoErro, enc, obj } from './n4t-comum.js';

const TRAVA_GESTO_MS = 1200;
const INTERVALO_MS = 15000;
const ROTULO_TIPO = {
  gestao: 'gestão do firewall', portas: 'regra de porta', emergencia: 'porta de emergência', banda_raiz: 'classes de banda',
  bloqueio_amplo: 'bloqueio amplo', receita_firewall: 'firewall de base',
};

let aberta = null; // { id, tipo, confirma_ate, exige_prova, prova_vista, resumo }
let token = null; // { id, valor }
let el = null;
let timer = null;
let ligada = false;
let soltar = []; // funções que desfazem os ouvir() desta faixa
let desenhado = ''; // o que está na tela: só redesenha (e o leitor de tela só anuncia) quando muda
let mostradaEm = 0;

const podeVer = () => logado() && souAdmin() && !ehSoApps() && !!estado.eu && estado.eu.tipo_ator === 'pessoa';

/** Chamada pelas telas de rede quando uma mutação devolve `202 { alteracao }`. */
export function registrarAlteracao(alt) {
  const a = obj(alt);
  if (!a.id) return;
  if (a.token_confirmacao) token = { id: String(a.id), valor: String(a.token_confirmacao) };
  aberta = { id: String(a.id), tipo: txt(a.tipo), confirma_ate: a.confirma_ate, exige_prova: !!a.exige_prova, prova_vista: !!a.prova_vista, resumo: txt(a.resumo) };
  mostradaEm = Date.now();
  ligarFaixaRede();
  desenhar();
}

/** Estado atual (para testes e outras telas). */
export function alteracaoAberta() {
  return aberta ? { ...aberta, tem_token: !!(token && token.id === aberta.id) } : null;
}

function fechar() {
  aberta = null;
  token = null;
  desenhar();
}

async function consultar() {
  if (!podeVer()) { fechar(); return; }
  try {
    const { dados } = await ler('/api/v1/rede/estado');
    const alt = obj(dados.alteracao_aberta);
    if (alt.id) {
      const nova = !aberta || aberta.id !== String(alt.id);
      aberta = { ...(nova ? {} : aberta), id: String(alt.id), tipo: txt(alt.tipo), confirma_ate: alt.confirma_ate, exige_prova: !!alt.exige_prova, prova_vista: !!alt.prova_vista };
      if (nova) mostradaEm = Date.now();
      if (token && token.id !== aberta.id) token = null;
    } else if (aberta) {
      fechar();
      return;
    }
    desenhar();
  } catch (e) {
    // 403/404: esta conta ou esta instalação não tem rede gerida; para de perguntar.
    if (e && (e.status === 403 || e.status === 404 || e.status === 501)) desligar();
  }
}

function desligar() {
  if (timer) clearInterval(timer);
  timer = null;
  ligada = false;
  for (const f of soltar) f();
  soltar = [];
  fechar();
}

/** Liga a faixa (uma vez por carga). Só administrador-pessoa. */
export function ligarFaixaRede() {
  if (!podeVer()) return;
  carregarCssN4();
  if (!ligada) {
    ligada = true;
    soltar = [ouvir('n4t-evento', (ev) => {
      if (!ev || ev.nome !== 'rede.alteracao') return;
      const d = obj(ev.dados);
      if (d.estado && d.estado !== 'aberta' && aberta && aberta.id === String(d.id)) {
        if (d.estado === 'revertida_timeout') avisar('A alteração de rede voltou sozinha: o prazo passou sem confirmação.', true);
        fechar();
      } else consultar();
    }),
    ouvir('estado-limpo', () => desligar()),
    ouvir('tela-visivel', () => consultar())];
    // Com alteração aberta, confere a cada 15 s (prova_vista, volta); sem ela, a cada minuto.
    let voltas = 0;
    timer = setInterval(() => {
      if (typeof document !== 'undefined' && document.hidden) return;
      voltas = (voltas + 1) % 4;
      if (aberta || voltas === 0) consultar();
    }, INTERVALO_MS);
  }
  consultar();
}

function garantirEl() {
  if (el && el.isConnected) return el;
  const casca = document.getElementById('casca') || document.body;
  el = h('div.n4t-faixa-rede', { id: 'n4t-faixa-rede', role: 'alert', 'aria-live': 'assertive', hidden: true });
  casca.prepend(el);
  return el;
}

function desenhar() {
  if (typeof document === 'undefined') return;
  const alvo = garantirEl();
  if (!aberta || !podeVer()) {
    alvo.hidden = true;
    limpar(alvo);
    desenhado = '';
    return;
  }
  const id = aberta.id;
  const temToken = !!(token && token.id === id);
  // A consulta de 15 s não reescreve a região role=alert à toa: a contagem anda sozinha.
  const chave = [id, aberta.tipo, aberta.resumo, aberta.confirma_ate, aberta.exige_prova, aberta.prova_vista, temToken].join('|');
  if (chave === desenhado && !alvo.hidden) return;
  desenhado = chave;
  const btConfirmar = botao('Confirmar', { classe: 'primario pequeno', 'data-acao': 'confirmar-alteracao', disabled: temToken ? undefined : true });
  btConfirmar.addEventListener('click', async (e) => {
    // Gesto novo: clique real (isTrusted), depois da trava, nunca o mesmo clique que aplicou.
    if (e && e.isTrusted === false) return;
    if (Date.now() - mostradaEm < TRAVA_GESTO_MS) return;
    if (!token || token.id !== id) return;
    btConfirmar.disabled = true;
    try {
      await mudar('POST', `/api/v1/config/rede/alteracoes/${enc(id)}/confirmar`, { token_confirmacao: token.valor });
      avisar('Alteração de rede confirmada.');
      fechar();
    } catch (err) {
      avisar(textoErro(err), true);
      btConfirmar.disabled = false;
      consultar();
    }
  });
  const btDesfazer = botao('Desfazer agora', { classe: 'perigo pequeno', 'data-acao': 'desfazer-alteracao' }, async () => {
    btDesfazer.disabled = true;
    try {
      await mudar('POST', `/api/v1/config/rede/alteracoes/${enc(id)}/cancelar`, {});
      avisar('Alteração desfeita.');
      fechar();
    } catch (err) { avisar(textoErro(err), true); btDesfazer.disabled = false; }
  });
  limpar(alvo,
    h('div.n4t-faixa-rede-linha',
      h('strong', 'Alteração de rede aberta: '),
      h('span', ROTULO_TIPO[aberta.tipo] || aberta.tipo || 'alteração'),
      aberta.resumo ? h('span.apoio', ` · ${aberta.resumo}`) : null,
      h('span', ' · volta sozinha em '),
      contagem(aberta.confirma_ate, () => consultar()),
    ),
    aberta.exige_prova ? h('p.n4t-faixa-prova', { 'data-prova': aberta.prova_vista ? 'vista' : 'esperando' },
      'Antes de confirmar, abra uma sessão NOVA pela porta de emergência a partir do MESMO endereço e da MESMA família (IPv4 ou IPv6) deste navegador. ',
      h('strong', aberta.prova_vista ? 'Sessão de prova vista.' : 'Ainda não vi a sessão de prova.')) : null,
    !temToken ? h('p.apoio', 'Confirmar só na aba que aplicou a alteração. Aqui dá para desfazer.') : null,
    h('div.acoes', btConfirmar, btDesfazer),
  );
  alvo.hidden = false;
}

// Carregar o módulo já liga a faixa (main.js só o importa para administrador; ligar é idempotente e confere o papel).
// Sair (ou 401) desliga a faixa e o import seguinte vem do cache sem rodar este arquivo de novo: o `apps-lista`,
// que o carregarApps emite em todo login, religa. Fica fora do `soltar` de propósito (dura a página toda).
if (typeof document !== 'undefined') {
  ouvir('apps-lista', () => { if (!ligada) ligarFaixaRede(); });
  ligarFaixaRede();
}
