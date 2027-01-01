// Testes unitários, DOM falso e auditoria de orçamento para os cartões de recusa de turno
// e troca de conta (`n3a-eventos-turno.js` + `conversa.js` + `n3a-conversa.js`).
// Uso: node --test portal-testes/visual-recusa-troca-conta.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { instalarDomFalso } from './dom-falso.mjs';
import { WEB, medirModulosLazy, auditar, ORCAMENTO_LAZY_KIB } from './medir.mjs';

const RAIZ_WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const JS = (rel) => new URL(`../crates/servico/web/ativos/js/${rel}`, import.meta.url).href;

test('formatarRotuloPerfil prioriza apelido explicito, mapa local e encurta ID tecnico', async () => {
  const { formatarRotuloPerfil } = await import(JS('lazy/n3a-eventos-turno.js'));

  const r1 = formatarRotuloPerfil('c10-ct_d1018250660fcf595c275146', 'alonso40 (Ultra 1)');
  assert.equal(r1.texto, 'alonso40 (Ultra 1)');
  assert.equal(r1.dica, 'c10-ct_d1018250660fcf595c275146');
  assert.equal(r1.tecnico, false);

  const r2 = formatarRotuloPerfil('c10-ct_8977b069be4504be2b69f046', '', {
    ct_8977b069be4504be2b69f046: 'alonso (Ultra 3)',
  });
  assert.equal(r2.texto, 'alonso (Ultra 3)');
  assert.equal(r2.tecnico, false);

  const r3 = formatarRotuloPerfil('c10-ct_d1018250660fcf595c275146', '', null);
  assert.equal(r3.texto, 'Conta d101…5146');
  assert.equal(r3.dica, 'c10-ct_d1018250660fcf595c275146');
  assert.equal(r3.tecnico, true);

  const r4 = formatarRotuloPerfil('padrao', '', null);
  assert.equal(r4.texto, 'padrao');
  assert.equal(r4.tecnico, false);
});

test('descreverPerfilTrocado resolve provedor, modelo curto e status de continuidade', async () => {
  const { descreverPerfilTrocado } = await import(JS('lazy/n3a-eventos-turno.js'));

  const desc = descreverPerfilTrocado(
    {
      perfil_anterior: 'c10-ct_d1018250660fcf595c275146',
      perfil_novo: 'c10-ct_8977b069be4504be2b69f046',
      perfil_anterior_rotulo: 'alonso40 (Ultra 1)',
      perfil_novo_rotulo: 'alonso (Ultra 3)',
      reiniciou_processo: false,
      sessao_acp_renovada: true,
    },
    { agente: 'antigravity', modelo: 'gemini-4-neon' },
    [],
    null,
    '2027-01-01T05:58:46Z',
  );

  assert.equal(desc.agente, 'antigravity');
  assert.equal(desc.provedorNome, 'Antigravity');
  assert.equal(desc.modeloRotulo, 'neon');
  assert.equal(desc.de.texto, 'alonso40 (Ultra 1)');
  assert.equal(desc.para.texto, 'alonso (Ultra 3)');
  assert.equal(desc.estadoTipo, 'renovada');
  assert.match(desc.estadoNota, /Nova sessão interna.*contexto preservado/i);
  assert.equal(desc.faltaApelido, false);
});

test('descreverDivisorEspecial cobre recusa e limite com modelo, tokens e custo', async () => {
  const { descreverDivisorEspecial } = await import(JS('lazy/n3a-eventos-turno.js'));

  const rec = descreverDivisorEspecial(
    { motivo: 'recusa', tokens: 4912300, hora: '2027-01-01T05:59:10Z' },
    { agente: 'antigravity', modelo: 'gemini-4-neon' },
    { modelo: 'gemini-4-neon', custo_usd: 0.42, origem_custo: 'estimado' },
    [],
  );
  assert.equal(rec.variante, 'recusa');
  assert.equal(rec.titulo, 'O agente recusou o pedido');
  assert.equal(rec.modeloRotulo, 'neon');
  assert.match(rec.subtitulo, /Reformule o pedido/i);
  assert.ok(rec.metaPartes.some((p) => p.includes('tokens')));
  assert.ok(rec.metaPartes.some((p) => p.includes('US$')));

  const lim = descreverDivisorEspecial(
    { motivo: 'limite_de_tokens', tokens: 120000 },
    { agente: 'claude', modelo: 'claude-opus-4-6' },
    null,
    [],
  );
  assert.equal(lim.variante, 'limite');
  assert.equal(lim.titulo, 'Parou no limite de tokens');
  assert.equal(lim.modeloRotulo, 'Opus 4.6');
});

test('renderPerfilTrocado e renderDivisorTurnoEspecial montam DOM sem estilo inline e com icone SVG', async () => {
  const limparDom = instalarDomFalso();
  try {
    const { renderPerfilTrocado, renderDivisorTurnoEspecial } = await import(JS('lazy/n3a-eventos-turno.js'));

    const c = {
      sessao: 's-vis-1',
      info: {
        agente: 'antigravity',
        modelo: 'gemini-4-neon',
        gasto: {
          por_turno: {
            't-rec': { modelo: 'gemini-4-neon', custo_usd: 0.18, origem_custo: 'estimado' },
          },
        },
      },
      _mapaContasCarregado: true,
      _mapaContas: {},
    };

    const elTroca = document.createElement('div');
    const itTroca = {
      el: elTroca,
      hora: '2027-01-01T05:58:46Z',
      d: {
        perfil_anterior: 'c10-ct_d1018250660fcf595c275146',
        perfil_novo: 'c10-ct_8977b069be4504be2b69f046',
        perfil_anterior_rotulo: 'alonso40 (Ultra 1)',
        perfil_novo_rotulo: 'alonso (Ultra 3)',
        reiniciou_processo: true,
        sessao_acp_renovada: false,
      },
    };
    renderPerfilTrocado(c, itTroca);

    const cardTroca = elTroca.querySelector('.n3a-ev-troca-conta');
    assert.ok(cardTroca, 'deve renderizar .n3a-ev-troca-conta');
    assert.ok(cardTroca.querySelector('svg.sim-ag'), 'deve exibir SVG oficial do provedor');
    assert.equal(cardTroca.querySelector('.n3a-ev-conta-de').textContent, 'alonso40 (Ultra 1)');
    assert.equal(cardTroca.querySelector('.n3a-ev-conta-para').textContent, 'alonso (Ultra 3)');
    assert.equal(cardTroca.querySelector('.n3a-ev-mod-txt').textContent, 'neon');
    assert.match(cardTroca.querySelector('.n3a-ev-nota').textContent, /Agente reiniciou/i);
    assert.equal(elTroca.querySelector('[style]'), null, 'zero estilo inline (CSP C-8)');

    const elDiv = document.createElement('div');
    elDiv.className = 'divisor-turno';
    const itDiv = {
      el: elDiv,
      tipo: 'divisor',
      turno: 't-rec',
      motivo: 'recusa',
      tokens: 4900000,
      hora: '2027-01-01T05:59:10Z',
    };
    renderDivisorTurnoEspecial(c, itDiv);

    assert.ok(elDiv.classList.contains('divisor-cartao'));
    assert.equal(elDiv.getAttribute('role'), 'alert');
    const cardRec = elDiv.querySelector('.n3a-ev-recusa');
    assert.ok(cardRec, 'deve renderizar .n3a-ev-recusa');
    assert.equal(cardRec.querySelector('.n3a-ev-tit').textContent, 'O agente recusou o pedido');
    const pillRec = cardRec.querySelector('.n3a-ev-mod-pill');
    assert.ok(pillRec && pillRec.querySelector('svg.sim-ag'), 'deve exibir icone do provedor no pill de modelo');
    assert.equal(cardRec.querySelector('.n3a-ev-mod-txt').textContent, 'neon');
    assert.match(cardRec.querySelector('.n3a-ev-meta').textContent, /4,9 mi tokens/i);
    assert.equal(elDiv.querySelector('[style]'), null, 'zero estilo inline (CSP C-8)');
  } finally {
    limparDom();
  }
});

test('auditoria de orcamento Faixa 1, Faixa 2 e sem import estatico de lazy', () => {
  const res = auditar(WEB);
  assert.equal(res.violacoes.length, 0, `auditoria falhou: ${JSON.stringify(res.violacoes)}`);
  const lazys = medirModulosLazy(WEB);
  const novoJs = lazys.arquivos.find((x) => x.arquivo === 'ativos/js/lazy/n3a-eventos-turno.js');
  const novoCss = lazys.arquivos.find((x) => x.arquivo === 'ativos/css/lazy/n3a-eventos-turno.css');
  assert.ok(novoJs && novoJs.dentro, 'n3a-eventos-turno.js dentro do teto lazy');
  assert.ok(novoCss && novoCss.dentro, 'n3a-eventos-turno.css dentro do teto lazy');
  assert.ok(novoJs.gzip <= ORCAMENTO_LAZY_KIB * 1024, 'JS lazy dentro de 60 KiB');
  assert.ok(novoCss.gzip <= ORCAMENTO_LAZY_KIB * 1024, 'CSS lazy dentro de 60 KiB');

  const srcJs = readFileSync(`${RAIZ_WEB}/ativos/js/lazy/n3a-eventos-turno.js`, 'utf8');
  assert.equal(/innerHTML|outerHTML|insertAdjacentHTML|style\s*=/.test(srcJs), false, 'sem HTML cru nem style inline');
});
