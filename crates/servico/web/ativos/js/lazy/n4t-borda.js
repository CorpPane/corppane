// Rede › Borda (docs/rede-e-borda.md §5): o que fica na frente do servidor.
// A tela lê `GET /api/v1/rede/borda` (tipo, diagnóstico, plano e mudanças) e grava o tipo e o
// alvo com `PUT /api/v1/config/rede/borda`. Gravar não mexe em nada fora do servidor: o plano diz
// o que fazer, e sem token da Cloudflare é um passo a passo para seguir à mão.

import { h, botao } from '../dom.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import { seguro, quando, lista, obj, mudar, textoErro, tabela, cabSecao, seletor } from './n4t-comum.js';

export const ROTA_BORDA = '/api/v1/rede/borda';
export const ROTA_BORDA_CONFIG = '/api/v1/config/rede/borda';

const TOM_NIVEL = { ok: 'ok', aviso: 'vez', erro: 'erro' };
const ROTULO_NIVEL = { ok: 'ok', aviso: 'aviso', erro: 'erro' };
const ROTULO_ONDE = { cloudflare: 'Cloudflare', fora: 'Fora', servidor: 'Servidor' };

/** Campos do alvo, só nos tipos com API (Cloudflare). */
export const CAMPOS_ALVO = [
  ['host', 'Host público', 'portal.exemplo.com'],
  ['nome_tunel', 'Nome do túnel', 'portal'],
  ['origem', 'Origem no servidor', 'unix:/run/orq/proxy.sock'],
  ['app_access', 'Aplicação do Access', 'Portal'],
  ['conta', 'Conta (id)', '32 hexadecimais'],
  ['zona', 'Zona (id)', '32 hexadecimais'],
];

/** Corpo do PUT a partir do formulário: vazio vira null; fora da Cloudflare, sem alvo. */
export function corpoBorda(tipo, valores, versaoBase, temApi) {
  const corpo = { tipo, versao_base: Number(versaoBase) || 0 };
  if (temApi) for (const [k] of CAMPOS_ALVO) { const v = txt(valores[k]).trim(); corpo[k] = v || null; }
  return corpo;
}

function selo(nivel) {
  const n = txt(nivel);
  return h(`span.selo${TOM_NIVEL[n] ? '.' + TOM_NIVEL[n] : ''}`, { 'data-nivel': n }, ROTULO_NIVEL[n] || n || '—');
}

/** Desenha a aba. `recarregar()` relê depois de gravar. */
export function painelBorda(d, { recarregar }) {
  const dados = obj(d);
  const c = obj(dados.config);
  const tipos = lista(dados.tipos);
  const temApi = (t) => !!obj(tipos.find((x) => obj(x).tipo === t)).tem_api;
  const diag = obj(dados.diagnostico);
  const itens = lista(diag.itens);
  const plano = lista(dados.plano);
  const mudancas = lista(dados.mudancas);

  const tipoSel = seletor('Tipo de borda', tipos.map((t) => [txt(t.tipo), txt(t.rotulo, t.tipo)]), txt(c.tipo, 'nenhuma'), { 'data-campo': 'tipo' });
  const entradas = {};
  const blocoAlvo = h('div.n4t-borda-alvo', CAMPOS_ALVO.map(([k, rotulo, exemplo]) => {
    entradas[k] = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', value: txt(c[k]), placeholder: exemplo, 'aria-label': rotulo, 'data-campo': k });
    return h('label.rotulo', rotulo, entradas[k]);
  }));
  const mostrarAlvo = () => { blocoAlvo.hidden = !temApi(tipoSel.value); };
  tipoSel.addEventListener('change', mostrarAlvo);
  mostrarAlvo();

  const gravar = botao('Gravar', { classe: 'primario', 'data-acao': 'gravar-borda' }, async () => {
    const valores = Object.fromEntries(Object.entries(entradas).map(([k, el]) => [k, el.value]));
    try {
      await mudar('PUT', ROTA_BORDA_CONFIG, corpoBorda(tipoSel.value, valores, c.versao, temApi(tipoSel.value)));
      avisar('Borda gravada. Nada muda fora do servidor: siga o plano abaixo.');
    } catch (e) {
      avisar(textoErro(e), true);
    }
    recarregar();
  });

  const acesso = obj(dados.access);
  return [
    h('section.cartao.cfg-bloco', { 'aria-label': 'Tipo de borda' },
      cabSecao('Borda', `O que fica na frente do servidor. Gravado ${c.atualizado_em ? `em ${quando(c.atualizado_em)}` : 'nunca'}.`),
      h('label.rotulo', 'Tipo', tipoSel),
      blocoAlvo,
      h('p.apoio', dados.token_api
        ? 'Com o token da Cloudflare, os passos marcados “pela API” podem ser feitos pelo produto, com confirmação.'
        : 'Sem token da Cloudflare: o plano é um passo a passo para seguir no painel.'),
      h('p.apoio', `Portão do Access: ${txt(acesso.modo, 'desligado')}.`),
      h('div.acoes', gravar),
    ),
    h('section.cartao.cfg-bloco', { 'aria-label': 'Diagnóstico da borda', 'data-pior': txt(diag.pior) },
      h('h2', 'Diagnóstico'),
      tabela('Itens do diagnóstico', ['Situação', 'O que se viu', 'O que fazer'], itens.map((i) => h('tr', { 'data-item': txt(i.codigo) },
        h('td', selo(i.nivel)), h('td', seguro(i.texto)), h('td', seguro(i.fazer, '—'))))),
    ),
    h('section.cartao.cfg-bloco', { 'aria-label': 'Plano da borda' },
      h('h2', 'Plano'),
      plano.length
        ? h('ol.n4t-plano', plano.map((p) => h('li', { 'data-onde': txt(p.onde) },
          h('span.selo', ROTULO_ONDE[txt(p.onde)] || txt(p.onde)), ' ', seguro(p.texto), p.pela_api ? h('span.selo.marca', ' pela API') : null)))
        : h('p.apoio', 'Nada a fazer.'),
    ),
    h('section.cartao.cfg-bloco', { 'aria-label': 'Mudanças na borda' },
      h('h2', 'Mudanças feitas fora'),
      h('p.apoio', 'O que um plano aplicado fez na Cloudflare, e se dá para desfazer.'),
      tabela('Mudanças na borda', ['Quando', 'O que', 'Quem', 'Estado'], mudancas.slice(0, 50).map((m) => h('tr', { 'data-mudanca': txt(m.id) },
        h('td', quando(m.criado_em)), h('td', seguro(m.descricao)), h('td', seguro(m.quem)), h('td', txt(m.estado)))))),
  ];
}
