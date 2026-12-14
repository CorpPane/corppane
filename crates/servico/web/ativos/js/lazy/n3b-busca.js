// Busca N3-B (busca.db): Ctrl+K abre um diálogo que busca em conversas, tarefas, Drive, Wiki,
// memória e arquivos ao mesmo tempo, com grupos por tipo e teclado (setas + Enter).
// Rota que falta: GET /api/v1/busca?q=&limite= (ROTAS-FALTANDO-N3B.md). Resultado com M-73.

import { abrirDialogo } from '../dialogos.js';
import { estado } from '../estado.js';
import { garantirCss, ler, listaDe, T, pegar, qs, ehFaltando, abrirConversa, irPara, quando, h, limpar, icone, txt } from './n3b-base.js';

export const TIPOS_BUSCA = {
  conversa: ['Conversas', 'conversas'],
  tarefa: ['Tarefas', 'agenda'],
  drive: ['Drive', 'pasta'],
  wiki: ['Wiki', 'livro'],
  memoria: ['Memória', 'equipe'],
  arquivo: ['Arquivos', 'arquivo'],
  config: ['Configurações', 'config'],
};

const normBusca = (s) => txt(s).normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase();

/** Atalhos locais para seções de Configurações (Passkeys, 2FA, Conta, etc.). */
export const ATALHOS_CONFIG = [
  {
    tipo: 'config',
    id: 'conta',
    secao: 'conta',
    titulo: 'Conta · Passkeys, 2FA e senha',
    trecho: 'Configurações › Conta — cadastrar e remover Passkeys, verificação em dois passos (2FA), sessões e senha',
    termos: 'conta passkey passkeys webauthn biometria fido 2fa totp dois passos autenticador senha sessoes perfil seguranca',
  },
  {
    tipo: 'config',
    id: 'avisos',
    secao: 'avisos',
    titulo: 'Avisos e aparelhos',
    trecho: 'Configurações › Avisos — parear aparelho, notificações e não perturbe',
    termos: 'avisos notificacoes aparelhos parear qr push',
  },
  {
    tipo: 'config',
    id: 'aparencia',
    secao: 'aparencia',
    titulo: 'Aparência e tema',
    trecho: 'Configurações › Aparência — tema claro/escuro, paleta e cor da marca',
    termos: 'aparencia tema claro escuro paleta cor fonte',
  },
];

/** Filtra os atalhos de Configurações por termo (sem acento e sem diferenciar caixa). */
export function buscarAtalhosConfig(q) {
  const n = normBusca(q).trim();
  if (n.length < 2) return [];
  const palavras = n.split(/\s+/).filter(Boolean);
  return ATALHOS_CONFIG.filter((a) => {
    const alvo = normBusca(`${a.titulo} ${a.trecho} ${a.termos}`);
    return palavras.every((p) => alvo.includes(p));
  });
}

/** Agrupa os resultados por tipo, na ordem de TIPOS_BUSCA. */
export function agrupar(itens) {
  const g = new Map(Object.keys(TIPOS_BUSCA).map((k) => [k, []]));
  for (const it of itens) {
    const t = txt(ler(it, 'tipo', 'fonte'));
    if (g.has(t)) g.get(t).push(it);
  }
  return [...g.entries()].filter(([, l]) => l.length);
}

/** Leva ao destino do resultado (conversa no painel; o resto, na vista dona). */
export function abrirResultado(it) {
  const t = txt(ler(it, 'tipo', 'fonte'));
  const id = txt(ler(it, 'id', 'ref'));
  if (t === 'conversa') return abrirConversa(id);
  if (t === 'tarefa') return irPara('agenda', 'tarefas');
  if (t === 'drive') return irPara('conhecimento', 'drive');
  if (t === 'wiki') return irPara('conhecimento', 'wiki');
  if (t === 'memoria') return irPara('equipe', 'memoria');
  if (t === 'config') return irPara('config', txt(it.secao || id || 'conta'));
  return irPara('arquivos', txt(it.caminho));
}

export function abrirBusca(inicial = '') {
  garantirCss('busca');
  const campo = h('input.campo.n3b-busca-campo', { type: 'search', placeholder: 'Buscar em conversas, tarefas, Drive, Wiki, memória, arquivos e configurações', 'aria-label': 'Buscar em tudo', autocomplete: 'off', role: 'combobox', 'aria-expanded': 'true', 'aria-controls': 'n3b-busca-res' });
  campo.value = inicial;
  const res = h('div.n3b-busca-res', { id: 'n3b-busca-res', role: 'listbox', 'aria-label': 'Resultados' });
  let botoes = [];
  let seq = 0;
  let tmr = null;
  const dlg = abrirDialogo({ titulo: 'Buscar', rotulo: 'Buscar em tudo', classe: 'n3b-dlg-busca', corpo: [h('div.n3b-dlg-corpo', campo, res)] });
  const desenharGrupos = (grupos, aviso = null) => {
    botoes = [];
    const blocos = grupos.map(([tipo, l]) => h('section.n3b-busca-grupo', { 'data-tipo': tipo },
      h('h3', TIPOS_BUSCA[tipo][0], h('span.n3b-seg-n', String(l.length))),
      h('ul', l.map((it) => {
        const b = h('button.n3b-busca-item', { type: 'button', role: 'option', 'data-tipo': tipo },
          icone(TIPOS_BUSCA[tipo][1]),
          h('span.n3b-busca-txt', h('strong', T(ler(it, 'titulo', 'nome'), '—')), it.trecho ? h('span.apoio', T(it.trecho)) : null),
          it.quando || it.atualizado_em ? h('span.apoio', quando(it.quando || it.atualizado_em)) : null);
        b.addEventListener('click', () => { dlg.close(); abrirResultado(it); });
        botoes.push(b);
        return h('li', b);
      }))));
    if (aviso) blocos.push(h('p.apoio', aviso));
    limpar(res, ...(blocos.length ? blocos : [h('p.apoio', 'Nada encontrado.')]));
  };
  const rodar = async () => {
    const q = campo.value.trim();
    const minha = ++seq;
    if (q.length < 2) { limpar(res, h('p.apoio', 'Digite ao menos 2 letras. Dica: @agente, #conversa, Passkey, 2FA.')); botoes = []; return; }
    const atalhos = buscarAtalhosConfig(q);
    limpar(res, h('p.apoio', 'Buscando…'));
    try {
      const { dados } = await pegar(`/api/v1/busca${qs({ q, limite: 40, area: estado.areaAtiva })}`);
      if (minha !== seq) return;
      const grupos = agrupar([...listaDe(dados, 'resultados', 'itens'), ...atalhos]);
      desenharGrupos(grupos);
    } catch (e) {
      if (minha !== seq) return;
      const msg = ehFaltando(e) ? 'A busca geral ainda não está ligada neste servidor.' : txt(e && e.message, 'Não deu pra buscar.');
      if (atalhos.length) desenharGrupos(agrupar(atalhos), msg);
      else { botoes = []; limpar(res, h('p.apoio', msg)); }
    }
  };
  campo.addEventListener('input', () => { clearTimeout(tmr); tmr = setTimeout(rodar, 220); });
  dlg.addEventListener('keydown', (e) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp') return;
    if (!botoes.length) return;
    e.preventDefault();
    const i = botoes.indexOf(document.activeElement);
    const prox = e.key === 'ArrowDown' ? (i + 1) % botoes.length : i <= 0 ? -1 : i - 1;
    if (prox < 0) campo.focus(); else botoes[prox].focus();
  });
  try { campo.focus(); } catch { /* */ }
  if (inicial) rodar(); else limpar(res, h('p.apoio', 'Digite ao menos 2 letras. Dica: @agente, #conversa, Passkey, 2FA.'));
  return dlg;
}
