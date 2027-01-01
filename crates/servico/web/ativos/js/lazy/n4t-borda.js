// Rede › Borda (docs/rede-e-borda.md §5): o que fica na frente do servidor.
// A tela lê `GET /api/v1/rede/borda` (tipo, diagnóstico, plano e mudanças) e grava o tipo e o
// alvo com `PUT /api/v1/config/rede/borda`. Gravar não mexe em nada fora do servidor: o plano diz
// o que fazer, e sem token da Cloudflare é um passo a passo para seguir à mão.

import { h, botao } from '../dom.js';
import { avisar } from '../dialogos.js';
import { txt } from '../util.js';
import { seguro, quando, lista, obj, mudar, textoErro, tabela, cabSecao, seletor } from './n4t-comum.js';
import { botaoPedirIa, pedidoCorrigirBorda } from './pedir-ia.js';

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

const CAMPOS_POR_TIPO = {
  cloudflare_tunel: ['host', 'nome_tunel', 'origem', 'app_access', 'conta', 'zona'],
  cloudflare_proxy: ['host', 'app_access', 'conta', 'zona'],
};

/** Corpo do PUT a partir do formulário: vazio vira null; fora da Cloudflare, sem alvo. */
export function corpoBorda(tipo, valores, versaoBase, temApi) {
  const corpo = { tipo, versao_base: Number(versaoBase) || 0 };
  if (temApi) {
    const visiveis = CAMPOS_POR_TIPO[tipo] || CAMPOS_ALVO.map(([k]) => k);
    for (const [k] of CAMPOS_ALVO) {
      const v = visiveis.includes(k) ? txt(valores[k]).trim() : '';
      corpo[k] = v || null;
    }
  }
  return corpo;
}

function selo(nivel) {
  const n = txt(nivel);
  return h(`span.selo${TOM_NIVEL[n] ? '.' + TOM_NIVEL[n] : ''}`, { 'data-nivel': n }, ROTULO_NIVEL[n] || n || '—');
}

function itemResumo(rotulo, valor, detalhe = null) {
  return h('div.n4t-resumo-item',
    h('span.apoio', rotulo),
    valor,
    detalhe ? h('span.apoio', detalhe) : null,
  );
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
  const tipoAtual = txt(c.tipo, 'nenhuma');
  const tipoObj = obj(tipos.find((x) => obj(x).tipo === tipoAtual));
  const acesso = obj(dados.access);
  const accCont = obj(dados.access_contagem);
  const srvInfo = obj(dados.servidor);

  const tipoSel = seletor('Tipo de borda', tipos.map((t) => [txt(t.tipo), txt(t.rotulo, t.tipo)]), tipoAtual, { 'data-campo': 'tipo' });
  const entradas = {};
  const wrappers = {};
  const blocoAlvo = h('div.n4t-borda-alvo', CAMPOS_ALVO.map(([k, rotulo, exemplo]) => {
    entradas[k] = h('input.campo.mono', { type: 'text', autocomplete: 'off', spellcheck: 'false', value: txt(c[k]), placeholder: exemplo, 'aria-label': rotulo, 'data-campo': k });
    const w = h('label.rotulo', rotulo, entradas[k]);
    wrappers[k] = w;
    return w;
  }));
  const mostrarAlvo = () => {
    const t = tipoSel.value;
    const comApi = temApi(t);
    blocoAlvo.hidden = !comApi;
    if (comApi) {
      const visiveis = CAMPOS_POR_TIPO[t] || CAMPOS_ALVO.map(([k]) => k);
      for (const [k] of CAMPOS_ALVO) wrappers[k].hidden = !visiveis.includes(k);
    }
  };
  tipoSel.addEventListener('change', mostrarAlvo);
  mostrarAlvo();

  const erroBox = h('p.alerta', { role: 'alert', hidden: true, 'data-erro-borda': '1' });

  const gravar = botao('Gravar borda', { classe: 'primario', 'data-acao': 'gravar-borda' }, async () => {
    erroBox.hidden = true;
    const t = tipoSel.value;
    const valores = Object.fromEntries(Object.entries(entradas).map(([k, el]) => [k, el.value]));
    const corpo = corpoBorda(t, valores, c.versao, temApi(t));
    // Validação rápida no cliente (preserva o formulário em caso de erro sem perder o que foi digitado).
    if (temApi(t)) {
      for (const k of ['conta', 'zona']) {
        if (corpo[k] && !/^[0-9a-fA-F]{32}$/.test(corpo[k])) {
          erroBox.hidden = false;
          erroBox.textContent = `${k === 'conta' ? 'Conta' : 'Zona'} da Cloudflare deve ter exatamente 32 caracteres hexadecimais (ou ficar vazia).`;
          return;
        }
      }
    }
    gravar.disabled = true;
    try {
      await mudar('PUT', ROTA_BORDA_CONFIG, corpo);
      avisar('Borda gravada. Nada muda fora do servidor: siga o plano abaixo.');
      recarregar();
    } catch (e) {
      const msg = textoErro(e);
      erroBox.hidden = false;
      erroBox.textContent = msg;
      avisar(msg, true);
    } finally {
      gravar.disabled = false;
    }
  });

  const acessoModo = txt(acesso.modo, 'desligado');
  const aceitosAcc = Number(accCont.aceitos) || 0;
  const recusadosAcc = Number(accCont.recusados) || 0;
  const detalheAcesso = acesso.configurado
    ? (aceitosAcc || recusadosAcc ? `JWT ok: ${aceitosAcc} · recusados: ${recusadosAcc}` : 'Equipe e AUD configurados')
    : 'Não configurado';

  const resumo = h('div.n4t-rede-resumo', { 'aria-label': 'Resumo da borda' },
    itemResumo('Borda atual', h('strong', txt(tipoObj.rotulo, tipoAtual)), c.host ? txt(c.host) : 'Sem host público'),
    itemResumo('Diagnóstico', selo(diag.pior), `${itens.length} item(ns)`),
    itemResumo('Portão Access', h(`span.selo${acesso.configurado && acessoModo !== 'desligado' ? '.ok' : ''}`, acessoModo), detalheAcesso),
    itemResumo('Token Cloudflare', h(`span.selo${dados.token_api ? '.ok' : ''}`, dados.token_api ? 'conectado' : 'ausente'), dados.token_api ? 'CLOUDFLARE_API_TOKEN detectado' : 'Guarde CLOUDFLARE_API_TOKEN no Cofre'),
  );

  const infoSrv = srvInfo.soquete_proxy || srvInfo.cabecalho
    ? h('dl.n4t-meta',
      srvInfo.soquete_proxy ? h('div', h('dt', 'Soquete proxy'), h('dd.mono', seguro(srvInfo.soquete_proxy))) : null,
      srvInfo.cabecalho ? h('div', h('dt', 'Cabeçalho IP'), h('dd.mono', seguro(srvInfo.cabecalho))) : null,
    )
    : null;

  const diagTemProblema = diag.pior === 'erro' || diag.pior === 'aviso';
  const abrirDiag = diagTemProblema || tipoAtual !== 'nenhuma';
  const abrirPlano = plano.length > 0 && tipoAtual !== 'nenhuma';
  const abrirMud = mudancas.length > 0 && tipoAtual !== 'nenhuma';

  return [
    resumo,
    h('section.cartao.cfg-bloco', { 'aria-label': 'Tipo de borda' },
      cabSecao('Borda', `O que fica na frente do servidor. Gravado ${c.atualizado_em ? `em ${quando(c.atualizado_em)}` : 'nunca'}.`),
      h('label.rotulo', 'Tipo', tipoSel),
      blocoAlvo,
      infoSrv,
      h('p.apoio', dados.token_api
        ? 'Com o token da Cloudflare (CLOUDFLARE_API_TOKEN no Cofre), os passos marcados “pela API” podem ser executados após confirmação.'
        : 'Sem token da Cloudflare no Cofre (CLOUDFLARE_API_TOKEN): o plano é um passo a passo para seguir no painel ou delegar à IA.'),
      erroBox,
      h('div.acoes', gravar),
    ),
    h('details.cartao.cfg-bloco.n4t-detalhe-tecnico', { 'aria-label': 'Diagnóstico da borda', 'data-pior': txt(diag.pior), open: abrirDiag ? true : undefined },
      h('summary', `Diagnóstico (${itens.length} verificação${itens.length === 1 ? '' : 'ões'})`),
      h('div.n4t-detalhe-corpo',
        tabela('Itens do diagnóstico', ['Situação', 'O que se viu', 'O que fazer', ''], itens.map((i) => h('tr', { 'data-item': txt(i.codigo) },
          h('td', selo(i.nivel)),
          h('td', seguro(i.texto)),
          h('td', seguro(i.fazer, '—')),
          h('td', txt(i.nivel) !== 'ok' ? botaoPedirIa(() => pedidoCorrigirBorda({ codigo: i.codigo, texto: i.texto, fazer: i.fazer, tipo: tipoAtual, host: c.host }), { origem: 'borda-diag' }) : null))))),
    ),
    h('details.cartao.cfg-bloco.n4t-detalhe-tecnico', { 'aria-label': 'Plano da borda', open: abrirPlano ? true : undefined },
      h('summary', plano.length ? `Plano (${plano.length} passo${plano.length === 1 ? '' : 's'})` : 'Plano (nada pendente)'),
      h('div.n4t-detalhe-corpo',
        plano.length
          ? h('ol.n4t-plano', plano.map((p) => h('li', { 'data-onde': txt(p.onde) },
            h('span.selo', ROTULO_ONDE[txt(p.onde)] || txt(p.onde)), ' ', seguro(p.texto), p.pela_api ? h('span.selo.marca', ' pela API') : null)))
          : h('p.apoio', 'Borda alinhada — nada pendente.')),
    ),
    h('details.cartao.cfg-bloco.n4t-detalhe-tecnico', { 'aria-label': 'Mudanças na borda', open: abrirMud ? true : undefined },
      h('summary', `Mudanças feitas fora (${mudancas.length})`),
      h('div.n4t-detalhe-corpo',
        tabela('Mudanças na borda', ['Quando', 'O que', 'Quem', 'Estado'], mudancas.slice(0, 50).map((m) => h('tr', { 'data-mudanca': txt(m.id) },
          h('td', quando(m.criado_em)), h('td', seguro(m.descricao)), h('td', seguro(m.quem)), h('td', txt(m.estado)))))),
    ),
  ];
}
