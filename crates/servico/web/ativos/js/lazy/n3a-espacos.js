// N3-A · espaços de trabalho da tela dividida (W-85): guarda o arranjo de painéis e abas da área
// com nome (até 80 caracteres, 60 espaços por pessoa), sincroniza um resumo de até 40 abas em
// /api/v1/espacos e restaura sem reabrir conversa vazia nem navegador ao vivo. Espaço sem nome
// vence em 14 dias sem abertura. O arranjo em si continua no GerenciadorAbas (abas.js).
// CSP C-8: só h() e textContent.

import { h, botao, limpar } from '../dom.js';
import { chamar, novaChave, ErroApi, mensagemAmigavel, enc } from '../api.js';
import { abrirDialogo, avisar, confirmar } from '../dialogos.js';
import { estado, chaveAbasArea, lerPref, salvarPref, ouvir } from '../estado.js';
import { revelarEm } from '../revelar.js';
import { txt, tempoRelativo } from '../util.js';
import { garantirCss } from './n3a-compositor.js';

export const MAX_ESPACOS = 60;
export const MAX_NOME = 80;
export const MAX_ABAS_RESUMO = 40;
export const VALIDADE_SEM_NOME_MS = 14 * 24 * 3600 * 1000;
const CHAVE_LOCAL = 'n3a.espacos';

/** Tira do arranjo o que não se reabre sozinho (conversa vazia, navegador ao vivo). */
export function limparArranjo(arranjo) {
  if (!arranjo || arranjo.v !== 1 || !Array.isArray(arranjo.paineis)) return null;
  const paineis = arranjo.paineis.map((p) => ({
    ...p,
    abas: (Array.isArray(p.abas) ? p.abas : []).filter((a) => a && a.tipo !== 'navegador' && a.tipo !== 'nova' && !(a.tipo === 'conversa' && !a.sessao)),
  }));
  return { ...arranjo, paineis };
}

/** Resumo para o servidor: só tipo, título e chave de até 40 abas (sem caminho de app nem URL). */
export function resumoArranjo(arranjo) {
  const out = [];
  for (const p of (arranjo && arranjo.paineis) || []) {
    for (const a of p.abas || []) {
      if (out.length >= MAX_ABAS_RESUMO) break;
      out.push({ tipo: a.tipo, titulo: txt(a.titulo).slice(0, 80), chave: txt(a.chave).slice(0, 200) });
    }
  }
  return out;
}

export function podarLocais(lista, agora = Date.now()) {
  return lista.filter((e) => e && (e.nome || agora - Number(e.aberto_em || e.criado_em || 0) < VALIDADE_SEM_NOME_MS)).slice(0, MAX_ESPACOS);
}

// Fonte: o servidor (/api/v1/espacos). Sem a rota (404/501), a lista vive só na memória
// desta aba; nada fica no armazenamento local (regra da casa: só preferências auditadas).
let memoria = [];
let semRota = false;
const ausente = (e) => e instanceof ErroApi && (e.status === 404 || e.status === 501);

async function lerLocais() {
  if (!semRota) {
    try {
      const area = estado.areaAtiva ? `?area=${enc(estado.areaAtiva)}` : '';
      const { dados } = await chamar(`/api/v1/espacos${area}`);
      const l = Array.isArray(dados.espacos) ? dados.espacos : [];
      memoria = podarLocais(l.filter((e) => e && typeof e.id === 'string'));
    } catch (e) {
      if (ausente(e)) semRota = true;
    }
  }
  return podarLocais(memoria);
}

function gravarLocais(l) {
  memoria = podarLocais(l);
}

function arranjoAtual(abas) {
  if (abas && typeof abas.salvar === 'function') abas.salvar();
  const k = chaveAbasArea(estado.eu && estado.eu.pessoa, estado.areaAtiva);
  try {
    return k ? JSON.parse(lerPref(k) || 'null') : null;
  } catch {
    return null;
  }
}

ouvir('estado-limpo', () => {
  memoria = [];
  semRota = false;
});

async function salvarEspaco(abas, nome) {
  const arr = limparArranjo(arranjoAtual(abas));
  if (!arr) throw new Error('Nada para guardar nesta área.');
  const locais = await lerLocais();
  if (locais.length >= MAX_ESPACOS) throw new Error(`Limite de ${MAX_ESPACOS} espaços: apague um antes.`);
  const item = { id: `e-${Date.now().toString(36)}`, nome: nome.slice(0, MAX_NOME), area: estado.areaAtiva, arranjo: arr, criado_em: Date.now(), aberto_em: Date.now() };
  try {
    const { dados } = await chamar('/api/v1/espacos', { metodo: 'POST', corpo: { nome: item.nome || null, area: item.area, abas: resumoArranjo(arr), arranjo: arr }, chave: novaChave() });
    if (dados && dados.espaco && dados.espaco.id) item.id = String(dados.espaco.id);
  } catch (e) {
    if (!ausente(e)) throw e;
    semRota = true; // rota ainda ausente no servidor: fica só nesta aba
  }
  gravarLocais([item, ...locais]);
  return item;
}

function restaurar(abas, item) {
  const k = chaveAbasArea(estado.eu && estado.eu.pessoa, estado.areaAtiva);
  const arr = limparArranjo(item.arranjo);
  if (!k || !arr || !abas) return;
  salvarPref(k, JSON.stringify(arr));
  abas.restaurarParaArea(estado.areaAtiva);
  item.aberto_em = Date.now();
  gravarLocais(memoria.map((x) => (x.id === item.id ? item : x)));
  if (!semRota) chamar(`/api/v1/espacos/${enc(item.id)}`, { metodo: 'PATCH', corpo: { aberto_em: new Date(item.aberto_em).toISOString() }, chave: novaChave() }).catch(() => null);
}

/** Diálogo "Espaços de trabalho" (lista, salvar com nome, abrir, renomear, apagar). */
export function abrir(abas) {
  garantirCss();
  const lista = h('ul.n3a-espacos', { 'aria-label': 'Espaços salvos' });
  const nome = h('input.campo', { type: 'text', maxlength: String(MAX_NOME), placeholder: 'Nome do espaço (opcional)', 'aria-label': 'Nome do espaço' });
  const erro = h('div.alerta', { role: 'alert', hidden: true });
  const desenhar = async () => {
    const daArea = (await lerLocais()).filter((e) => !e.area || e.area === estado.areaAtiva);
    if (!daArea.length) return limpar(lista, h('li.apoio', 'Nenhum espaço salvo nesta área ainda.'));
    limpar(lista, daArea.map((e) => {
      const rot = h('span.n3a-esp-nome');
      revelarEm(rot, e.nome || 'Sem nome (vence em 14 dias sem uso)');
      const n = e.arranjo ? (e.arranjo.paineis || []).reduce((s, p) => s + (p.abas || []).length, 0) : (Array.isArray(e.abas) ? e.abas.length : 0);
      return h('li.n3a-esp', { 'data-espaco': e.id },
        rot, h('span.apoio', `${n} aba${n === 1 ? '' : 's'} · ${tempoRelativo(new Date(e.aberto_em || e.criado_em || Date.now()).toISOString())}`),
        h('div.acoes',
          botao('Abrir', { classe: 'primario pequeno', 'data-acao': 'espaco-abrir' }, () => {
            restaurar(abas, e);
            dlg.close();
          }),
          botao('Apagar', { classe: 'fantasma pequeno perigo', 'data-acao': 'espaco-apagar' }, async () => {
            if (!(await confirmar({ titulo: 'Apagar espaço?', texto: 'As abas abertas agora continuam; só o espaço salvo sai.', rotuloOk: 'Apagar', perigo: true }))) return;
            gravarLocais(memoria.filter((x) => x.id !== e.id));
            if (!semRota) await chamar(`/api/v1/espacos/${enc(e.id)}`, { metodo: 'DELETE', chave: novaChave() }).catch(() => null);
            await desenhar();
          })));
    }));
  };
  const dlg = abrirDialogo({
    titulo: 'Espaços de trabalho',
    classe: 'n3a-dlg-espacos',
    corpo: [h('p.apoio', 'Guarda o arranjo de painéis e abas desta área para voltar depois. Conversas vazias e o navegador ao vivo não reabrem sozinhos.'),
      h('div.n3a-esp-novo', nome, botao('Salvar arranjo atual', { classe: 'primario pequeno', 'data-acao': 'espaco-salvar' }, async () => {
        erro.hidden = true;
        try {
          await salvarEspaco(abas, nome.value.trim());
          nome.value = '';
          avisar('Espaço salvo.');
          await desenhar();
        } catch (e) {
          erro.hidden = false;
          erro.textContent = e instanceof ErroApi ? mensagemAmigavel(e) : txt(e && e.message, 'Não deu para salvar.');
        }
      })), erro, lista],
    rodape: [botao('Fechar', {}, () => dlg.close())],
  });
  desenhar();
  return dlg;
}
