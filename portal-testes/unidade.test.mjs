// Suíte Node pura do portal N1 (rodar: node --test testes/unidade.test.mjs).
// Cobre: parser anti-XSS (W-12, C-27), revelação M-73 (W-15, C-28), avatares
// (W-6, W-7), contraste WCAG 2.1 AA (W-1, W-2, TW-2), alinhamento com
// contrato.schema.json (v1 rev 4), orçamento gzip (W-28, TW-15), auditoria
// estática (W-11, W-29, TW-16) e ponta a ponta HTTP + SSE do servidor simulado
// (C-5..C-25, S-6, S-22, S-24, S-29..S-31, S-41..S-45).

import { test, describe, before, after } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import { readFileSync, existsSync, mkdtempSync, writeFileSync, mkdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { gunzipSync } from 'node:zlib';

import { instalarDomFalso, elementos } from './dom-falso.mjs';
import { extrairTokens, avaliarPares, PARES_W2, lerOklch, lerCor, contraste } from './cor.mjs';
import { medirPacote, medirModulosLazy, auditar, documentosObrigatorios, fontes, RAIZ, WEB, ORCAMENTO_KIB, ORCAMENTO_LAZY_KIB } from './medir.mjs';
import { ROTAS_SIM_USADAS, CENARIOS_SIM_USADOS, barreira } from './tw-playwright.mjs';

import { urlSegura, analisar, inline, renderizar } from '../crates/servico/web/ativos/js/lazy/formatar.js';
import { tipoOculto, marcador, segmentar, contarOcultos, revelarEm, lerPonteiro, textoDeTerminal } from '../crates/servico/web/ativos/js/revelar.js';
import {
  PALETAS, CHAVES_PALETA, OLHOS, ACESSORIOS, PRESETS, fnv1a32, aparencia, estadoAvatar, indicadorAtivo,
  desenhar, criarAvatar, definirEstadoAvatar, reviverAvataresEm, repintarTodos, estatisticasAvatares, pausarAvataresPor,
} from '../crates/servico/web/ativos/js/avatar.js';
import { renderFerramenta } from '../crates/servico/web/ativos/js/lazy/ferramenta.js';
import { abrirDialogo } from '../crates/servico/web/ativos/js/dialogos.js';
import { Conversa, LOTE_RENDER, LIMITE_PAGINA, assinaturaFila, textoDivisor, PAUSA_AVATARES_ROLAGEM_MS, FLUXO_RESERVA_MS } from '../crates/servico/web/ativos/js/conversa.js';
import { cartaoDaOrigem, mesmosFilhos, camposConta } from '../crates/servico/web/ativos/js/vistas.js';
import { VistaSessoes } from '../crates/servico/web/ativos/js/lazy/vista-conversas.js';
import { estado, limparEstado, souDonoOuAutorizado, contarDuvidasAbertas, duvidaAberta, rotuloNo, nomeMaquina } from '../crates/servico/web/ativos/js/estado.js';
import { VistaNos, rotuloRelacao, linhaAutorizados, erroNomeNo } from '../crates/servico/web/ativos/js/lazy/nos.js';
import * as util from '../crates/servico/web/ativos/js/util.js';
import { AnalisadorSSE, Fluxo } from '../crates/servico/web/ativos/js/sse.js';
import { api, chamar, Intencao, ErroApi, definirToken, novaChave, RE_CHAVE, mensagemAmigavel, resultadoDe, retratoDe, noEstadoDe } from '../crates/servico/web/ativos/js/api.js';
import { carregarEsquema, validar, validarResposta, operacao } from './esquema.mjs';
import { criarServidor, criarServidorAppCrossOrigin, CSP } from './servidor-simulado/servidor.mjs';
import * as mundoMod from './servidor-simulado/mundo.mjs';

const CANAL = process.env.CANAL_ENTRADA || '/canal/entrada';
const SCHEMA_DOCS = join(RAIZ, 'docs', 'contrato.schema.json');
const SCHEMA = JSON.parse(readFileSync(SCHEMA_DOCS, 'utf8'));
const DEFS = SCHEMA.$defs;
const CSS = readFileSync(join(WEB, 'ativos', 'app.css'), 'utf8');
const CSP_C8 = "default-src 'self'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data: blob:; media-src 'self'; connect-src 'self'; frame-src 'self'; worker-src 'self'; manifest-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'; require-trusted-types-for 'script'; trusted-types nucleo";

/** Regras CSS em ordem: { media, seletor, corpo } (só o necessário para W-4). */
function regrasCss(css) {
  const s = css.replace(/\/\*[\s\S]*?\*\//g, '');
  const out = [];
  const bloco = (ini) => {
    let n = 0;
    for (let k = ini; k < s.length; k++) {
      if (s[k] === '{') n++;
      else if (s[k] === '}' && --n === 0) return k;
    }
    return s.length;
  };
  const andar = (ini, fim, media) => {
    let i = ini;
    while (i < fim) {
      const a = s.indexOf('{', i);
      if (a < 0 || a >= fim) break;
      const prel = s.slice(i, a).trim();
      const f = bloco(a);
      if (/^@(media|container|supports)/.test(prel)) andar(a + 1, f, [media, prel].filter(Boolean).join(' '));
      else if (!prel.startsWith('@')) out.push({ media, seletor: prel, corpo: s.slice(a + 1, f) });
      i = f + 1;
    }
  };
  andar(0, s.length, null);
  return out;
}

const igualConjunto = (a, b, msg) => assert.deepEqual([...new Set(a)].sort(), [...new Set(b)].sort(), msg);
const resolverRef = (r) => r.replace(/^#\/\$defs\//, '');

// =====================================================================
describe('W-12 / C-27 · parser seguro de formatação (formatar.js)', () => {
  let desinstalar;
  before(() => {
    desinstalar = instalarDomFalso();
  });
  after(() => desinstalar());

  test('urlSegura aceita só http:// e https://', () => {
    assert.equal(urlSegura('https://exemplo.org/a?b=1#c'), 'https://exemplo.org/a?b=1#c');
    assert.equal(urlSegura('http://exemplo.org'), 'http://exemplo.org/');
    assert.equal(urlSegura('HTTPS://Exemplo.org/x'), 'https://exemplo.org/x');
    for (const ruim of [
      'javascript:alert(1)', 'JavaScript:alert(1)', ' javascript:alert(1)', 'java\tscript:alert(1)', 'javascript://exemplo.org/%0aalert(1)',
      'data:text/html,<script>alert(3)</script>', 'DATA:text/plain,x', 'vbscript:msgbox', 'VBScript:msgbox', 'file:///etc/passwd', 'FILE:///c:/x',
      '//exemplo.org/x', 'ftp://exemplo.org', 'mailto:a@b.c', 'https://exemplo.org/"onmouseover="x', "https://exemplo.org/'x", 'https://exemplo.org/<x>',
      'https://exemplo.org/\u0000', 'https://exemplo .org', '', null, undefined, 42,
    ]) {
      assert.equal(urlSegura(ruim), null, `deveria recusar ${JSON.stringify(ruim)}`);
    }
  });

  test('links Markdown com esquema proibido viram texto puro', () => {
    for (const esq of ['javascript:alert(1)', 'data:text/html,x', 'vbscript:msgbox', 'file:///etc/passwd']) {
      const nos = inline(`antes [clique](${esq}) depois`);
      assert.ok(nos.every((n) => n.t !== 'link'), `não pode virar link: ${esq}`);
      assert.equal(nos.map((n) => n.v).join(''), `antes [clique](${esq}) depois`);
    }
    const ok = inline('[ok](https://exemplo.org/a) e https://www.w3.org/TR/WCAG21/.');
    const links = ok.filter((n) => n.t === 'link');
    assert.equal(links.length, 2);
    assert.equal(links[0].href, 'https://exemplo.org/a');
    assert.equal(links[1].href, 'https://www.w3.org/TR/WCAG21/');
    assert.equal(links[1].v, 'https://www.w3.org/TR/WCAG21/', 'pontuação final fica fora do link');
  });

  test('analisar: parágrafos, listas, código inline e cercas', () => {
    const b = analisar('Primeiro\nsegunda linha\n\n- um\n- dois\n\n1. a\n2) b\n\n```rust\nfn x() {}\n<script>\n```\n\nfim `<b>x</b>`');
    assert.deepEqual(b.map((x) => x.tipo), ['p', 'ul', 'ol', 'codigo', 'p']);
    assert.equal(b[0].inl.filter((n) => n.t === 'br').length, 1);
    assert.equal(b[1].itens.length, 2);
    assert.equal(b[2].itens.length, 2);
    assert.equal(b[3].lang, 'rust');
    assert.equal(b[3].texto, 'fn x() {}\n<script>');
    assert.deepEqual(b[4].inl.at(-1), { t: 'code', v: '<b>x</b>' });
    // cerca aberta em streaming fecha no fim do texto
    const s = analisar('```\nparcial');
    assert.deepEqual(s, [{ tipo: 'codigo', lang: '', texto: 'parcial' }]);
  });

  test('renderizar emite só nós de texto e elementos estáticos conhecidos (TW-7)', () => {
    const xss = '<script>window.__xss=1</script> <img src=x onerror=window.__xss=2> [link](javascript:alert(1)) [ok](https://exemplo.org/a)';
    const texto = `Texto com ${xss}\n\n- item <b>negrito?</b>\n\n\`<script>alert(2)</script>\`\n\n[dados](data:text/html,<script>alert(3)</script>) [vb](vbscript:msgbox) [arq](file:///etc/passwd)\n\n\`\`\`html\n<iframe src="javascript:alert(4)"></iframe>\n\`\`\``;
    const alvo = document.createElement('div');
    renderizar(alvo, texto);
    const permitidos = new Set(['P', 'BR', 'UL', 'OL', 'LI', 'CODE', 'PRE', 'STRONG', 'A', 'DIV', 'SPAN', 'BUTTON']);
    const todos = [...elementos(alvo)];
    assert.ok(todos.length > 5);
    for (const el of todos) {
      assert.ok(permitidos.has(el.tagName), `elemento inesperado ${el.tagName}`);
      for (const k of el.attrs.keys()) {
        assert.ok(!/^on/i.test(k), `atributo de evento ${k}`);
        assert.notEqual(k.toLowerCase(), 'style');
        assert.notEqual(k.toLowerCase(), 'src');
      }
    }
    const links = todos.filter((e) => e.tagName === 'A');
    assert.equal(links.length, 1, 'só o link https vira <a>');
    assert.equal(links[0].getAttribute('href'), 'https://exemplo.org/a');
    assert.equal(links[0].getAttribute('target'), '_blank');
    assert.equal(links[0].getAttribute('rel'), 'noopener noreferrer');
    const visivel = alvo.textContent;
    for (const literal of ['<script>window.__xss=1</script>', '<img src=x onerror=window.__xss=2>', '[link](javascript:alert(1))', '<b>negrito?</b>', '[vb](vbscript:msgbox)', '[arq](file:///etc/passwd)', '<iframe src="javascript:alert(4)"></iframe>']) {
      assert.ok(visivel.includes(literal), `texto literal ausente: ${literal}`);
    }
    // bloco de código com botão Copiar (W-22)
    const botoes = todos.filter((e) => e.tagName === 'BUTTON');
    assert.equal(botoes.length, 1);
    assert.equal(botoes[0].textContent, 'Copiar');
    assert.equal(botoes[0].type, 'button');
  });
});

// =====================================================================
describe('W-15 / C-28 · revelação de caracteres ocultos M-73 (revelar.js)', () => {
  const FAIXAS = [
    ['direcao', [[0x061c, 0x061c], [0x200e, 0x200f], [0x202a, 0x202e], [0x2066, 0x2069]]],
    ['largura_zero', [[0x200b, 0x200d], [0x2060, 0x2060], [0xfeff, 0xfeff], [0xe0000, 0xe007f]]],
    ['controle', [[0x0000, 0x0008], [0x000b, 0x001f], [0x007f, 0x007f], [0x0080, 0x009f]]],
  ];

  test('todas as faixas de contrato.md §10 são reveladas com o tipo certo', () => {
    let total = 0;
    for (const [tipo, faixas] of FAIXAS) {
      for (const [a, b] of faixas) {
        for (let cp = a; cp <= b; cp++) {
          assert.equal(tipoOculto(cp), tipo, `U+${cp.toString(16)} deveria ser ${tipo}`);
          total++;
        }
      }
    }
    assert.equal(total, 1 + 2 + 5 + 4 + 3 + 1 + 1 + 128 + 9 + 21 + 1 + 32);
  });

  test('\\n e \\t ficam; vizinhos das faixas não são revelados', () => {
    for (const cp of [0x09, 0x0a, 0x20, 0x7e, 0xa0, 0xad, 0x061b, 0x061d, 0x200a, 0x2010, 0x2028, 0x2029, 0x2029 + 0, 0x205f, 0x2061, 0x2065, 0x206a, 0xfefe, 0xff00, 0xdffff, 0xe0080, 0x1f600, 0xe9, 0x4e2d]) {
      assert.equal(tipoOculto(cp), null, `U+${cp.toString(16)} não deveria ser revelado`);
    }
  });

  test('marcador U+XXXX (4 dígitos) e U+XXXXX acima de U+FFFF', () => {
    assert.equal(marcador(0x0), 'U+0000');
    assert.equal(marcador(0x85), 'U+0085');
    assert.equal(marcador(0x061c), 'U+061C');
    assert.equal(marcador(0x202e), 'U+202E');
    assert.equal(marcador(0xfeff), 'U+FEFF');
    assert.equal(marcador(0xe0001), 'U+E0001');
    assert.equal(marcador(0xe007f), 'U+E007F');
    for (let cp = 0; cp <= 0xe007f; cp += 97) {
      const m = marcador(cp);
      assert.match(m, cp > 0xffff ? /^U\+[0-9A-F]{5}$/ : /^U\+[0-9A-F]{4}$/);
    }
  });

  test('segmentar percorre por ponto de código (pares substitutos) e conta', () => {
    const oculto = 'ar\u061Cq\u202Euivo\u200B.t\u2060xt\u0085fim\u{E0001}\u{E0041}';
    const { segs, total } = segmentar(oculto);
    assert.equal(total, 7);
    assert.deepEqual(segs.filter((s) => s.u).map((s) => s.u), ['U+061C', 'U+202E', 'U+200B', 'U+2060', 'U+0085', 'U+E0001', 'U+E0041']);
    assert.equal(segs.filter((s) => s.t !== undefined).map((s) => s.t).join(''), 'arquivo.txtfim');
    assert.equal(contarOcultos('linha 1\nlinha\t2'), 0);
    assert.equal(contarOcultos('a\rb'), 1, 'CR (C0) é controle e é revelado');
    assert.equal(contarOcultos(null), 0);
    assert.equal(contarOcultos(undefined), 0);
  });

  test('revelarEm monta <span class="u-oculto"> só com textContent', () => {
    const des = instalarDomFalso();
    try {
      const el = document.createElement('pre');
      const n = revelarEm(el, 'rm \u202Etxt.exe\u{E0001}');
      assert.equal(n, 2);
      const spans = [...elementos(el)].filter((e) => e.tagName === 'SPAN');
      assert.deepEqual(spans.map((s) => s.textContent), ['U+202E', 'U+E0001']);
      assert.ok(spans.every((s) => s.className === 'u-oculto' && s.getAttribute('title')));
      assert.equal(el.textContent, 'rm U+202Etxt.exeU+E0001');
      assert.ok(!el.textContent.includes('\u202E'), 'o caractere invisível não chega ao DOM');
    } finally {
      des();
    }
  });

  test('#5815/#5826: textoDeTerminal troca CRLF e o \\r da barra de progresso por \\n; o sino segue revelado', () => {
    assert.equal(textoDeTerminal('a\r\nb\r\n'), 'a\nb\n');
    assert.equal(contarOcultos(textoDeTerminal('a\r\nb\r\n')), 0);
    assert.equal(textoDeTerminal('10%\r20%\r\n'), '10%\n20%\n');
    assert.equal(contarOcultos(textoDeTerminal('10%\r20%\r\n')), 0);
    assert.equal(contarOcultos(textoDeTerminal('sino\u0007\r\n')), 1);
    assert.equal(contarOcultos(textoDeTerminal('a\u202Eb\r\n')), 1);
    assert.equal(textoDeTerminal(null), '');
    assert.equal(textoDeTerminal(undefined), '');
    assert.equal(textoDeTerminal('\uFEFF# x'), '# x');
    assert.equal(contarOcultos(textoDeTerminal('\uFEFF# x')), 0);
    assert.equal(textoDeTerminal('desc```console\n\uFEFF# x\n'), 'desc```console\n# x\n');
    assert.equal(contarOcultos(textoDeTerminal('desc```console\n\uFEFF# x\n')), 0);
    assert.equal(contarOcultos(textoDeTerminal('a\uFEFFb')), 1);
    assert.equal(contarOcultos(textoDeTerminal('\uFEFF\uFEFFx')), 1);
  });

  test('#5828: modelo curto e rótulo de agente com os ids da produção', () => {
    const casos = [
      ['antigravity', 'antigravity/gemini-4-hydrogen', 'hydrogen'],
      ['antigravity', 'antigravity.gemini-4-hydrogen', 'hydrogen'],
      ['antigravity', 'gemini-4-neon', 'neon'],
      ['antigravity', 'gemini-3.8-flash', '3.8 flash'],
      ['gemini', 'gemini-3.8-pro-preview', '3.8 pro preview'],
      ['claude', 'claude-opus-5-5', 'Opus 5.5'],
      ['claude', 'opus', 'Opus'],
      ['claude', 'sonnet', 'Sonnet'],
      ['claude', 'claude-haiku-5-5-20261001', 'Haiku 5.5'],
      ['claude', 'claude/claude-sonnet-5-5[1m]', 'Sonnet 5.5'],
      ['codex', 'gpt-5.5-codex', 'gpt-5.5-codex'],
      ['grok', 'grok/grok-5', 'grok-5'],
      ['opencode', 'anthropic/claude-sonnet-5-5', 'Sonnet 5.5'],
      ['deepseek', 'deepseek-v4', 'deepseek-v4'],
      ['xpto', 'modelo-estranho', 'modelo-estranho'],
    ];
    for (const [ag, mod, esperado] of casos) assert.equal(util.modeloCurto(ag, mod), esperado, `${ag} ${mod}`);
    assert.equal(util.modeloCurto('claude', ''), '');
    assert.equal(util.modeloCurto('claude', null), '');
    assert.deepEqual(util.rotuloAgenteModelo('antigravity', 'antigravity/gemini-4-hydrogen'),
      { texto: 'hydrogen', dica: 'antigravity · antigravity/gemini-4-hydrogen' });
    assert.deepEqual(util.rotuloAgenteModelo('codex', ''), { texto: 'Codex', dica: 'codex' });
    assert.deepEqual(util.rotuloAgenteModelo('', ''), { texto: 'Agente', dica: '' });
    assert.equal(util.nomeAgente('xpto'), 'xpto');
  });

  test('#5825: dúvida aberta é só a `aberta` (ou sem estado); entregue, respondida e descartada não', () => {
    assert.equal(duvidaAberta({ id: 'a', estado: 'aberta' }), true);
    assert.equal(duvidaAberta({ id: 'b' }), true);
    for (const e of ['entregue', 'respondida', 'descartada', 'expirada']) {
      assert.equal(duvidaAberta({ id: 'c', estado: e }), false, e);
    }
    assert.equal(duvidaAberta({ id: 'd', estado: 'aberta', respondida: true }), false);
    assert.equal(duvidaAberta(null), false);
  });

  test('Leo #5834: a dúvida aberta da conversa aparece nela, com as opções; as outras não', async () => {
    const des = instalarDomFalso();
    const guardadas = estado.orqDuvidas;
    try {
      const { duvidasAbertasDaConversa, atualizarDuvidaConversa } = await import('../crates/servico/web/ativos/js/lazy/n3a-duvida-conversa.js');
      estado.orqDuvidas = [
        { id: 2252, conversa_id: 103694, estado: 'aberta', pergunta: 'Cadastro em inglês entra?', opcoes: '["Só português","Inglês pode entrar"]' },
        { id: 2253, conversa_id: 103694, estado: 'entregue', pergunta: 'Já resolvida' },
        { id: 2254, conversa_id: 999, estado: 'aberta', pergunta: 'De outra conversa' },
      ];
      assert.deepEqual(duvidasAbertasDaConversa(103694).map((d) => d.id), [2252]);
      assert.deepEqual(duvidasAbertasDaConversa('103694').map((d) => d.id), [2252]);
      assert.deepEqual(duvidasAbertasDaConversa(''), []);
      assert.deepEqual(duvidasAbertasDaConversa(0), []);

      const alvo = document.createElement('div');
      assert.equal(atualizarDuvidaConversa(alvo, 103694), 1);
      assert.equal(alvo.hidden, false);
      assert.match(alvo.textContent, /Dúvida #2252 esperando tua resposta/);
      assert.match(alvo.textContent, /Cadastro em inglês entra\?/);
      const botoes = [...elementos(alvo)].filter((e) => e.tagName === 'BUTTON').map((b) => b.textContent);
      assert.ok(botoes.includes('Só português') && botoes.includes('Inglês pode entrar'), String(botoes));
      assert.ok(botoes.includes('Responder'), String(botoes));
      assert.doesNotMatch(alvo.textContent, /Já resolvida|De outra conversa/);

      // Respondida (ou entregue) some; conversa sem dúvida esconde o espaço.
      estado.orqDuvidas[0].estado = 'respondida';
      assert.equal(atualizarDuvidaConversa(alvo, 103694), 0);
      assert.equal(alvo.hidden, true);
      assert.equal(alvo.textContent, '');
      assert.equal(atualizarDuvidaConversa(alvo, 555), 0);
      assert.equal(alvo.hidden, true);
    } finally {
      estado.orqDuvidas = guardadas;
      des();
    }
  });

  test('Leo #5935: no clique a dúvida vira "Resposta enviada" sem botões, some com o ok e volta com erro', async () => {
    const des = instalarDomFalso();
    const guardadas = estado.orqDuvidas;
    const original = api.orqResponderDuvida;
    const { respostaDuvida, duvidaAberta: aberta } = await import('../crates/servico/web/ativos/js/estado.js');
    try {
      const { atualizarDuvidaConversa } = await import('../crates/servico/web/ativos/js/lazy/n3a-duvida-conversa.js');
      estado.orqDuvidas = [{ id: 59351, conversa_id: 4242, estado: 'aberta', pergunta: 'Pode rodar?', opcoes: '["Autorizo","Não"]' }];
      const pedidos = [];
      let soltar;
      let falhar;
      api.orqResponderDuvida = (id, corpo) => {
        pedidos.push([id, corpo.resposta]);
        return new Promise((ok, erro) => { soltar = ok; falhar = erro; });
      };
      const alvo = document.createElement('div');
      atualizarDuvidaConversa(alvo, 4242);
      const botaoDe = (rot) => [...elementos(alvo)].find((e) => e.tagName === 'BUTTON' && e.textContent === rot);

      // Clique: na hora, "Resposta enviada" e nenhum botão; segundo clique não manda de novo.
      const clique = botaoDe('Autorizo');
      clique.dispatch('click');
      assert.match(alvo.textContent, /Resposta enviada: Autorizo/);
      assert.equal(botaoDe('Autorizo'), undefined);
      assert.equal(botaoDe('Responder'), undefined);
      clique.dispatch('click');
      assert.deepEqual(pedidos, [[59351, 'Autorizo']]);

      // Erro: volta como estava, com os botões.
      falhar(new Error('fora do ar'));
      await new Promise((r) => setTimeout(r, 0));
      assert.ok(botaoDe('Autorizo'), alvo.textContent);
      assert.doesNotMatch(alvo.textContent, /Resposta enviada/);
      assert.equal(respostaDuvida.has('59351'), false);

      // De novo, agora com o ok: o cartão some, e uma leitura antiga que ainda a traz aberta não a volta.
      botaoDe('Não').dispatch('click');
      soltar({ dados: { ok: true } });
      await new Promise((r) => setTimeout(r, 0));
      assert.equal(alvo.hidden, true);
      estado.orqDuvidas = [{ id: 59351, conversa_id: 4242, estado: 'aberta', pergunta: 'Pode rodar?', opcoes: '["Autorizo","Não"]' }];
      assert.equal(aberta(estado.orqDuvidas[0]), false);
      assert.equal(atualizarDuvidaConversa(alvo, 4242), 0);
    } finally {
      api.orqResponderDuvida = original;
      respostaDuvida.delete('59351');
      estado.orqDuvidas = guardadas;
      des();
    }
  });


  test('atualizarDuvidaConversa permite recolher/expandir dúvida e CSS limita altura', async () => {
    const des = instalarDomFalso();
    const { atualizarDuvidaConversa } = await import('../crates/servico/web/ativos/js/lazy/n3a-duvida-conversa.js');
    const guardadas = estado.orqDuvidas;
    try {
      estado.orqDuvidas = [{ id: 102470, conversa_id: 104219, estado: 'aberta', pergunta: 'Pergunta longa de teste', opcoes: '["A","B"]' }];
      const alvo = document.createElement('div');
      assert.equal(atualizarDuvidaConversa(alvo, 104219), 1);

      const acharCartao = () => [...elementos(alvo)].find((e) => e.getAttribute && e.getAttribute('data-duvida') === '102470');
      const acharBtn = () => [...elementos(alvo)].find((e) => e.tagName === 'BUTTON' && e.getAttribute && e.getAttribute('data-acao') === 'recolher-duvida');

      const btn1 = acharBtn();
      assert.ok(btn1);
      assert.equal(btn1.textContent, 'Recolher');
      assert.equal(btn1.getAttribute('aria-expanded'), 'true');
      assert.equal(acharCartao().getAttribute('data-recolhida'), '0');

      // Recolhe e confirma persistência após nova renderização
      btn1.dispatch('click');
      assert.equal(acharCartao().getAttribute('data-recolhida'), '1');
      assert.ok(acharCartao().classList.contains('recolhida'));
      assert.equal(btn1.getAttribute('aria-expanded'), 'false');
      assert.equal(btn1.textContent, 'Ver dúvida');

      alvo.__assinDuvida = '';
      atualizarDuvidaConversa(alvo, 104219);
      assert.equal(acharCartao().getAttribute('data-recolhida'), '1');
      assert.equal(acharBtn().getAttribute('aria-expanded'), 'false');
      assert.equal(acharBtn().textContent, 'Ver dúvida');

      // Expande novamente
      acharBtn().dispatch('click');
      assert.equal(acharCartao().getAttribute('data-recolhida'), '0');
      assert.equal(acharBtn().getAttribute('aria-expanded'), 'true');
      assert.equal(acharBtn().textContent, 'Recolher');

      const css = readFileSync(new URL('../crates/servico/web/ativos/css/lazy/n3a-topo.css', import.meta.url), 'utf8');
      assert.match(css, /\.n3a-duvida-conv\s*\{[\s\S]*?max-height:/);
      assert.match(css, /\.n3a-duvida-conv\s*\{[\s\S]*?overflow-y:\s*auto/);
      assert.match(css, /\.permissao\.duvida\.recolhida[\s\S]*?display:\s*none/);
    } finally {
      estado.orqDuvidas = guardadas;
      des();
    }
  });

  test('lerPonteiro resolve JSON Pointer (RFC 6901) de sinais_texto', () => {
    const d = { titulo: 't', locais: [{ caminho: '/a' }], 'a/b': { '~x': 1 } };
    assert.equal(lerPonteiro(d, '/titulo'), 't');
    assert.equal(lerPonteiro(d, '/locais/0/caminho'), '/a');
    assert.equal(lerPonteiro(d, '/a~1b/~0x'), 1);
    assert.equal(lerPonteiro(d, ''), d);
    assert.equal(lerPonteiro(d, 'sem-barra'), undefined);
    assert.equal(lerPonteiro(d, '/nada/fundo'), undefined);
  });
});

// =====================================================================
describe('W-6 / W-7 · avatares 16×16 e indicador .ag-ativo (avatar.js)', () => {
  test('12 paletas originais do Orquestrador: 8 cores hex por chave e .pal-* coerente no CSS', () => {
    assert.deepEqual(CHAVES_PALETA, ['ouro', 'magenta', 'esmeralda', 'roxo', 'ciano', 'menta', 'laranja', 'violeta', 'ardosia', 'coral', 'azul', 'lavanda']);
    for (const [k, p] of Object.entries(PALETAS)) {
      assert.deepEqual(Object.keys(p), ['corpo', 'luz', 'sombra', 'bochecha', 'ceuClaro', 'ceuEscuro'], k);
      const cores = [p.corpo, p.luz, p.sombra, p.bochecha, ...p.ceuClaro, ...p.ceuEscuro];
      for (const c of cores) assert.match(c, /^#[0-9a-f]{6}$/, `${k}: ${c}`);
      assert.match(CSS, new RegExp(`\\.pal-${k} \\{ --ag-cor: ${p.corpo}; \\}`), `.pal-${k} usa o corpo da paleta`);
    }
  });

  test('5 olhos, 12 acessórios e 11 presets genéricos por papel', () => {
    assert.deepEqual(OLHOS, ['redondo', 'brilho', 'focado', 'feliz', 'pixel']);
    assert.deepEqual(ACESSORIOS, ['nenhum', 'coroa', 'boina', 'viseira', 'oculos', 'cartola', 'bone', 'aviador', 'antena', 'headset', 'estrela', 'raio']);
    igualConjunto(Object.keys(PRESETS), ['coordenador', 'frontend', 'revisor', 'pesquisa', 'dev', 'infra', 'midia', 'suporte', 'operador', 'curador', 'release']);
    for (const [papel, p] of Object.entries(PRESETS)) {
      assert.ok(CHAVES_PALETA.includes(p.paleta), `${papel}: paleta`);
      assert.ok(OLHOS.includes(p.olhos), `${papel}: olhos`);
      assert.ok(ACESSORIOS.includes(p.acessorio), `${papel}: acessório`);
      assert.deepEqual(aparencia(papel), { ...p, semente: fnv1a32(papel) });
    }
    // O Chefe/Coordenador usa o símbolo oficial do CorpPane (paleta ouro/laranjinha + olhos brilho + coroa)
    for (const alias of ['chefe', '@chefe', 'coordenador']) {
      const a = aparencia(alias);
      assert.equal(a.paleta, 'ouro', `${alias}: paleta ouro`);
      assert.equal(a.olhos, 'brilho', `${alias}: olhos brilho`);
      assert.equal(a.acessorio, 'coroa', `${alias}: coroa`);
    }
  });

  test('FNV-1a 32 bits: vetores oficiais', () => {
    assert.equal(fnv1a32(''), 0x811c9dc5);
    assert.equal(fnv1a32('a'), 0xe40c292c);
    assert.equal(fnv1a32('foobar'), 0xbf9cf968);
    assert.equal(fnv1a32('ção'), fnv1a32('ção'), 'determinístico');
  });

  test('aparência sem preset deriva do hash e é determinística', () => {
    for (const id of ['s-login', 's-deps', 'qualquer-id', 'X', '']) {
      const h = fnv1a32(id.toLowerCase());
      const a = aparencia(id);
      assert.deepEqual(a, { paleta: CHAVES_PALETA[h % 12], olhos: OLHOS[(h >>> 8) % 5], acessorio: ACESSORIOS[(h >>> 16) % 12], semente: h });
      assert.deepEqual(aparencia(id), a);
    }
    const paletas = new Set(Array.from({ length: 300 }, (_, i) => aparencia(`sessao-${i}`).paleta));
    assert.equal(paletas.size, 12, 'o hash espalha pelas 12 paletas');
  });

  test('mapeamento estado da sessão → estado do avatar', () => {
    assert.deepEqual(Object.fromEntries(DEFS.estado_sessao.enum.map((e) => [e, estadoAvatar(e)])), {
      rodando: 'trabalhando', livre: 'pronto', esperando_permissao: 'esperando', dormindo: 'dormindo', parada_no_limite: 'esperando', erro: 'esperando', fechada: 'dormindo',
    });
  });

  test('.ag-ativo: spinner 3×3 de 8 pontos em 880ms steps(1, end) 100% em CSS puro (W-7)', () => {
    const des = instalarDomFalso();
    try {
      const el = indicadorAtivo('ouro');
      assert.equal(el.className, 'ag-ativo pal-ouro');
      assert.equal(el.children.length, 8);
      assert.ok(el.children.every((c) => c.tagName === 'I'));
      assert.equal(el.getAttribute('aria-label'), 'Trabalhando');
    } finally {
      des();
    }
    assert.match(CSS, /\.ag-ativo\s*\{[^}]*display:\s*inline-grid;[^}]*grid-template-columns:\s*repeat\(3,\s*1fr\);[^}]*grid-template-rows:\s*repeat\(3,\s*1fr\)/);
    assert.match(CSS, /\.ag-ativo > i\s*\{[^}]*animation:\s*orbitPasso 880ms steps\(1, end\) infinite/);
    const esperados = [
      [1, '1 / 1', '0ms'],
      [2, '1 / 2', '-110ms'],
      [3, '1 / 3', '-220ms'],
      [4, '2 / 3', '-330ms'],
      [5, '3 / 3', '-440ms'],
      [6, '3 / 2', '-550ms'],
      [7, '3 / 1', '-660ms'],
      [8, '2 / 1', '-770ms'],
    ];
    for (const [idx, area, delay] of esperados) {
      assert.match(CSS, new RegExp(`\\.ag-ativo > i:nth-child\\(${idx}\\)\\s*\\{\\s*grid-area:\\s*${area.replace('/', '\\/')};\\s*animation-delay:\\s*${delay}`), `ponto ${idx}`);
    }
    assert.match(CSS, /@keyframes orbitPasso\s*\{[\s\S]*?opacity:\s*1;[\s\S]*?opacity:\s*0\.62;[\s\S]*?opacity:\s*0\.32;[\s\S]*?opacity:\s*0\.12;/);
    for (const k of [...CHAVES_PALETA, 'marca']) {
      assert.match(CSS, new RegExp(`\\.pal-${k} > i\\s*\\{`), `classe .pal-${k} > i`);
      assert.match(CSS, new RegExp(`\\.pal-${k}\\s*\\{\\s*--ag-cor:`), `classe .pal-${k} define --ag-cor`);
    }
    assert.match(CSS, /\.av\s*\{[^}]*border-radius:\s*28%;[^}]*image-rendering:\s*pixelated/);
    assert.match(CSS, /\.av-casulo\.est-trabalhando\s*\{[^}]*box-shadow:\s*0 0 0 var\(--ag-anel\) var\(--ag-cor, var\(--marca\)\)/);
    assert.match(CSS, /\.av-casulo\.est-trabalhando::after\s*\{[\s\S]*?pointer-events:\s*none;[\s\S]*?color-mix\([\s\S]*?animation:\s*auraTrabalho 2\.2s ease-in-out infinite/);
    assert.match(CSS, /@keyframes auraTrabalho\s*\{\s*0%,\s*100%\s*\{\s*opacity:\s*0\.35;\s*\}\s*50%\s*\{\s*opacity:\s*1;\s*\}\s*\}/);
    assert.match(CSS, /\.ag-presenca\.est-pronto\s*\{\s*background:\s*var\(--ok\)/);
    assert.match(CSS, /\.ag-presenca\.est-esperando\s*\{\s*background:\s*var\(--vez-led\);\s*animation:\s*pulseSuave 1\.8s ease-in-out infinite/);
    assert.match(CSS, /\.ag-presenca\.est-dormindo\s*\{\s*background:\s*var\(--apagado\)/);
    assert.match(CSS, /@keyframes pulseSuave\s*\{/);
    assert.match(CSS, /@media \(prefers-reduced-motion: reduce\)[\s\S]*?\.ag-ativo > i\s*\{[\s\S]*?animation:\s*none !important;[\s\S]*?opacity:\s*0\.32;[\s\S]*?\.ag-ativo > i:nth-child\(1\)\s*\{\s*opacity:\s*1;\s*\}/);
  });

  test('classes de estado/paleta no .av-casulo, .ag-presenca e alternância com .ag-ativo sem inline style', () => {
    const des = instalarDomFalso();
    try {
      const c = criarAvatar('coordenador', 'livre', 'm');
      assert.ok(c.classList.contains('av-casulo'));
      assert.ok(c.classList.contains('av-tam-m'));
      assert.ok(c.classList.contains('pal-ouro'));
      assert.ok(c.classList.contains('est-pronto'));
      assert.equal(c.querySelector('.ag-ativo'), null);
      const p1 = c.querySelector('.ag-presenca');
      assert.ok(p1 && p1.classList.contains('est-pronto'));

      definirEstadoAvatar(c, 'esperando_permissao');
      assert.ok(c.classList.contains('est-esperando'));
      assert.ok(c.querySelector('.ag-presenca').classList.contains('est-esperando'));
      assert.equal(c.querySelector('.ag-ativo'), null);

      definirEstadoAvatar(c, 'dormindo');
      assert.ok(c.classList.contains('est-dormindo'));
      assert.ok(c.querySelector('.ag-presenca').classList.contains('est-dormindo'));

      definirEstadoAvatar(c, 'rodando');
      assert.ok(c.classList.contains('est-trabalhando'));
      assert.equal(c.querySelector('.ag-presenca'), null);
      const ind = c.querySelector('.ag-ativo');
      assert.ok(ind && ind.classList.contains('pal-ouro') && ind.children.length === 8);

      definirEstadoAvatar(c, 'livre');
      assert.ok(c.classList.contains('est-pronto'));
      assert.equal(c.querySelector('.ag-ativo'), null);
      assert.ok(c.querySelector('.ag-presenca').classList.contains('est-pronto'));
    } finally {
      des();
    }
  });

  test('desenhar() arredonda todos os retângulos na grade real u = px / 16 sem slugs internos', () => {
    const avatarSrc = readFileSync(join(WEB, 'ativos', 'js', 'avatar.js'), 'utf8');
    for (const proibido of [/dev-bot/, /dev-nota/, /dev-hp/, /growth-reels/, /suporte-nota/]) {
      assert.doesNotMatch(avatarSrc, proibido, `avatar.js sem ${proibido}`);
      assert.doesNotMatch(CSS, proibido, `app.css sem ${proibido}`);
    }
    for (const px of [24, 32, 64, 128]) {
      for (const escuro of [false, true]) {
        for (const estado of ['trabalhando', 'esperando', 'pronto', 'dormindo']) {
          for (const acessorio of ACESSORIOS) {
            const retangulos = [];
            const ctx = {
              fillStyle: '',
              save() {},
              restore() {},
              clearRect() {},
              fillRect(x, y, w, h) {
                retangulos.push([x, y, w, h]);
              },
            };
            const ap = { paleta: CHAVES_PALETA[0], olhos: OLHOS[1], acessorio, semente: 42 };
            desenhar(ctx, ap, estado, 12, escuro, px);
            assert.ok(retangulos.length >= 15, `${acessorio}/${estado}/${px}: retângulos desenhados`);
            for (const [x, y, w, h] of retangulos) {
              assert.ok(Number.isInteger(x) && Number.isInteger(y) && Number.isInteger(w) && Number.isInteger(h), `coordenadas inteiras em px=${px}: ${[x, y, w, h]}`);
              assert.ok(w >= 1 && h >= 1, `dimensões positivas em px=${px}: ${[w, h]}`);
            }
          }
        }
      }
    }
  });
});

// =====================================================================
describe('W-1 / W-2 / TW-2 · paleta Old School claro/escuro e contraste WCAG 2.1 AA (cor.mjs)', () => {
  const blocos = extrairTokens(CSS);

  test('conversão OKLCH, hex e rgb → sRGB linear confere com pontos conhecidos e recusa alpha < 1', () => {
    const branco = lerOklch('oklch(1 0 0)');
    const preto = lerOklch('oklch(0 0 0)');
    branco.forEach((v) => assert.ok(Math.abs(v - 1) < 1e-6));
    preto.forEach((v) => assert.ok(Math.abs(v) < 1e-9));
    assert.ok(Math.abs(contraste(branco, preto) - 21) < 1e-6);
    assert.ok(Math.abs(contraste(lerCor('#ffffff'), lerCor('#000000')) - 21) < 1e-6);
    assert.ok(Math.abs(contraste(lerCor('#fff'), lerCor('rgb(0, 0, 0)')) - 21) < 1e-6);
    assert.deepEqual(lerCor('#336699'), lerCor('rgb(51, 102, 153)'));
    assert.deepEqual(lerCor('#336699'), lerCor('rgba(51, 102, 153, 1)'));
    for (const translucida of ['rgba(51, 102, 153, 0.35)', 'rgb(51 102 153 / 50%)', 'oklch(0.5 0.1 285 / 0.4)', '#33669980']) {
      assert.throws(() => lerCor(translucida), /alpha < 1|inválida/, `deveria recusar ${translucida}`);
    }
  });

  test('os 38 tokens da paleta Old School nos temas claro e escuro são os da receita (scripts/gerar-paletas.mjs)', async () => {
    for (const tema of ['claro', 'escuro']) assert.equal(Object.keys(blocos[tema].tokens).length, 38, `tokens no tema ${tema}`);
    const g = await import(new URL('../scripts/gerar-paletas.mjs', import.meta.url));
    assert.equal(g.aplicarOldSchool(CSS), CSS, 'rode node scripts/gerar-paletas.mjs');
    const { claro: esperadoClaro, escuro: esperadoEscuro } = g.tokensOldSchool();
    for (const t of [esperadoClaro, esperadoEscuro]) {
      assert.equal(Object.keys(t).length, 38);
      for (const [k, v] of Object.entries(t)) if (!/^--(sombra|veu)/.test(k)) assert.match(v, /^#[0-9a-f]{6}$/, `${k} em hex (pacote inicial)`);
    }
    for (const [k, v] of Object.entries(esperadoClaro)) assert.equal(blocos.claro.tokens[k], v, `${k} (claro)`);
    for (const [k, v] of Object.entries(esperadoEscuro)) assert.equal(blocos.escuro.tokens[k], v, `${k} (escuro)`);
    assert.equal(blocos.claro.tokens['--matiz'], undefined, 'sem Violeta 285 no claro');
    assert.equal(blocos.escuro.tokens['--matiz'], undefined, 'sem Violeta 285 no escuro');
    assert.match(CSS, /:root\s*\{\s*color-scheme:\s*light;\s*\}/);
    assert.match(CSS, /:root\[data-tema="escuro"\]\s*\{\s*color-scheme:\s*dark;\s*\}/);
    assert.match(CSS, /\.topo\s*\{[^}]*background:\s*var\(--fundo\)/);
  });

  for (const tema of ['claro', 'escuro']) {
    test(`100% dos pares W-2 passam no tema ${tema}`, (t) => {
      const r = avaliarPares(blocos[tema].tokens);
      assert.equal(r.length, PARES_W2.length);
      const ruins = r.filter((x) => !x.ok);
      t.diagnostic(`${tema}: ${r.length} pares, menor texto ${Math.min(...r.filter((x) => x.tipo === 'texto').map((x) => x.razao))}:1, menor gráfico ${Math.min(...r.filter((x) => x.tipo === 'grafico').map((x) => x.razao))}:1`);
      assert.deepEqual(ruins, [], `pares abaixo do mínimo: ${ruins.map((x) => `${x.frente}/${x.fundo}=${x.razao}`).join(', ')}`);
    });
  }

  test('todos os textos de W-2 item 1 e indicadores do item 2 estão cobertos', () => {
    const textos = new Set(PARES_W2.filter((p) => p.tipo === 'texto').map((p) => p.frente));
    igualConjunto([...textos], ['--texto', '--texto-2', '--apagado', '--marca-texto', '--marca-sobre', '--vez-sobre', '--vez-texto', '--ok-texto', '--erro-texto']);
    const graficos = new Set(PARES_W2.filter((p) => p.tipo === 'grafico').map((p) => p.frente));
    igualConjunto([...graficos], ['--linha-campo', '--marca', '--foco', '--vez-led', '--ok', '--erro']);
    // decorativos fora da obrigação de 3:1 (W-2 item 3)
    for (const p of PARES_W2) assert.ok(!['--linha', '--linha-botao', '--marca-linha', '--vez-linha', '--ok-linha', '--erro-linha'].includes(p.frente));
  });

  test('--ok claro sobre --painel e --fundo ≥ 3:1', () => {
    const t = blocos.claro.tokens;
    const okPainel = contraste(lerCor(t['--ok']), lerCor(t['--painel']));
    const okFundo = contraste(lerCor(t['--ok']), lerCor(t['--fundo']));
    assert.ok(okPainel >= 3 && okFundo >= 3);
    assert.ok(PARES_W2.some((p) => p.frente === '--ok' && p.fundo === '--painel'));
    assert.ok(PARES_W2.some((p) => p.frente === '--ok' && p.fundo === '--fundo'));
  });

  test('W-3..W-5: escala, alvos de toque, curva e foco no CSS', () => {
    for (const [k, v] of [['--t-h1', '26px'], ['--t-h2', '17px'], ['--t-corpo', '14px'], ['--t-apoio', '13px'], ['--raio-1', '9px'], ['--raio-2', '14px'], ['--raio-3', '18px'], ['--alt', '36px'], ['--alt-p', '30px']]) {
      assert.match(CSS, new RegExp(`${k}:\\s*${v};`), k);
    }
    assert.match(CSS, /--desliza:\s*cubic-bezier\(0\.22, 1, 0\.36, 1\)/);
    assert.match(CSS, /@media \(max-width: 720px\), \(pointer: coarse\)\s*\{\s*:root\s*\{\s*--alt:\s*4[04]px;\s*--alt-p:\s*4[04]px;/);
    assert.match(CSS, /@media \(max-width: 720px\)\s*\{\s*:root\s*\{\s*--t-h1:\s*23px;\s*--t-corpo:\s*15px;/);
    assert.match(CSS, /input, select, textarea, \.campo[^{]*\{\s*font-size:\s*16px;/);
    assert.match(CSS, /:focus-visible\s*\{\s*outline:\s*2px solid var\(--foco\);\s*outline-offset:\s*2px;/);
    assert.match(CSS, /@media \(prefers-reduced-motion: reduce\)\s*\{[^}]*animation-duration:\s*0\.001ms !important;[^}]*animation-iteration-count:\s*1 !important;/);
    assert.match(CSS, /field-sizing:\s*content/);
    assert.match(CSS, /container:\s*coluna \/ inline-size/);
    assert.match(CSS, /container:\s*conversa \/ inline-size/);
    assert.equal((CSS.match(/font-display:\s*swap/g) || []).length, 3);
    for (const f of ['Bricolage Grotesque', 'Geist', 'Geist Mono']) assert.match(CSS, new RegExp(`font-family:\\s*"${f}"`));
    // nenhuma fonte literal abaixo de 13px
    for (const m of CSS.matchAll(/font(?:-size)?:[^;]*?(\d+(?:\.\d+)?)px/g)) assert.ok(Number(m[1]) >= 13, `fonte ${m[0]}`);
  });

  test('W-4: nenhuma regra de campo mais específica ou posterior desfaz os 16px em ≤ 720px', () => {
    const regras = regrasCss(CSS);
    const ehCampo = (s) => /(^|[\s,>+~(])(input|select|textarea)\b|\.campo\b|\.comp-texto\b/.test(s);
    const ultimaMovel = regras.map((r, i) => ({ ...r, i })).filter((r) => /max-width:\s*720px/.test(r.media || '') && /font-size:\s*16px/.test(r.corpo) && ehCampo(r.seletor)).at(-1);
    assert.ok(ultimaMovel, 'bloco de 16px em max-width: 720px');
    const cobertos = new Set(ultimaMovel.seletor.split(',').map((s) => s.trim()));
    for (const [i, r] of regras.entries()) {
      if (!/font-size\s*:/.test(r.corpo) || /prefers-reduced-motion/.test(r.media || '')) continue;
      for (const s of r.seletor.split(',').map((x) => x.trim())) {
        if (!ehCampo(s) || /::?placeholder|label/.test(s)) continue;
        if (/font-size:\s*16px/.test(r.corpo)) continue;
        assert.ok(cobertos.has(s), `"${s}" define font-size e não está no bloco final de 16px`);
        assert.ok(i < ultimaMovel.i, `"${s}" vem depois do bloco final de 16px`);
      }
    }
  });
});

// =====================================================================
describe('contrato.schema.json (v1 rev 4) · alinhamento de literais', () => {
  const conversaJs = readFileSync(join(WEB, 'ativos', 'js', 'conversa.js'), 'utf8');
  const eventosContrato = Object.keys(SCHEMA['x-eventos']);

  test('cópia em docs/ idêntica à de /canal/entrada (quando presente)', { skip: !existsSync(join(CANAL, 'contrato.schema.json')) && 'canal indisponível' }, () => {
    assert.equal(readFileSync(SCHEMA_DOCS, 'utf8'), readFileSync(join(CANAL, 'contrato.schema.json'), 'utf8'));
    assert.deepEqual(SCHEMA['x-contrato'], { versao: 1, revisao: 4 });
  });

  test('eventos conhecidos da conversa = x-eventos (24, rev 7) e todo case existe no contrato', () => {
    const m = /const EVENTOS_CONHECIDOS = new Set\(\[([\s\S]*?)\]\)/.exec(conversaJs);
    assert.ok(m, 'EVENTOS_CONHECIDOS presente');
    const conhecidos = [...m[1].matchAll(/'([^']+)'/g)].map((x) => x[1]);
    assert.equal(eventosContrato.length, 24);
    igualConjunto(conhecidos, eventosContrato);
    const corpoAplicar = conversaJs.slice(conversaJs.indexOf('  aplicar(env, aoVivo)'), conversaJs.indexOf('  cabecalhoSujo('));
    const cases = [...corpoAplicar.matchAll(/case '([^']+)'/g)].map((x) => x[1]);
    for (const c of cases) assert.ok(eventosContrato.includes(c), `case desconhecido no contrato: ${c}`);
    // todos os eventos conhecidos da conversa têm tratamento (no.estado é do nó, tratado na vista Nós)
    igualConjunto(cases, conhecidos.filter((e) => e !== 'no.estado'));
    assert.match(corpoAplicar, /if \(!EVENTOS_CONHECIDOS\.has\(nome\)\) return;/, 'desconhecido ignorado sem erro (S-36)');
  });

  test('listas fechadas de util.js = enums do contrato', () => {
    assert.deepEqual(util.TIPOS_OPCAO, DEFS.tipo_opcao.enum);
    assert.deepEqual(util.ESTADOS_SESSAO, DEFS.estado_sessao.enum);
    igualConjunto(Object.keys(util.ROTULO_ESTADO), DEFS.estado_sessao.enum);
    igualConjunto(Object.keys(util.ROTULO_FERRAMENTA), DEFS.ev_ferramenta.properties.estado.enum);
    igualConjunto(Object.keys(util.ROTULO_FIM), DEFS.ev_turno_fim.properties.motivo.enum);
    igualConjunto(Object.keys(util.ROTULO_ENCERRADA), DEFS.ev_permissao_encerrada.properties.motivo.enum);
    igualConjunto(Object.keys(util.ROTULO_CLASSE_MODO), DEFS.classe_modo.enum);
    igualConjunto(Object.keys(util.ROTULO_ORIGEM), DEFS.origem.enum);
    igualConjunto(Object.keys(util.ROTULO_SEM_EFEITO), SCHEMA['x-motivos-sem-efeito']);
  });

  test('as 3 categorias de sem_efeito (rev 4) particionam x-motivos-sem-efeito', () => {
    const { MOTIVOS_TERMINAIS: a, MOTIVOS_OPCAO_RECUSADA: b, MOTIVOS_DIVERGENCIA: c } = util;
    igualConjunto(a, ['vencida', 'turno_cancelado', 'sessao_reiniciou', 'ja_respondida', 'teto_de_pedidos', 'nao_encontrado']);
    igualConjunto(b, ['permitir_sempre_proibido', 'modo_aceita_edicoes_nao_permitido', 'opcao_invalida']);
    igualConjunto(c, ['resumo_diferente', 'sessao_diferente', 'turno_diferente']);
    assert.equal(new Set([...a, ...b, ...c]).size, a.length + b.length + c.length, 'sem sobreposição');
    igualConjunto([...a, ...b, ...c], SCHEMA['x-motivos-sem-efeito']);
    assert.deepEqual(DEFS.res_permissao_responder.properties.situacao.enum, ['aceita', 'sem_efeito']);
  });

  test('simulador usa os mesmos literais (opções, estados, eventos)', () => {
    assert.deepEqual(mundoMod.TIPOS_OPCAO, DEFS.tipo_opcao.enum);
    assert.deepEqual(mundoMod.ESTADOS_SESSAO, DEFS.estado_sessao.enum);
    const fontes = readFileSync(join(RAIZ, 'portal-testes', 'servidor-simulado', 'mundo.mjs'), 'utf8') + readFileSync(join(RAIZ, 'portal-testes', 'servidor-simulado', 'servidor.mjs'), 'utf8');
    const publicados = new Set([...fontes.matchAll(/publicar\((?:s|sl|null), '([^']+)'/g)].map((m) => m[1]));
    // eventos da camada HTTP do Caderno 2 (C-21: conexão de nó e pareamento) e o
    // desconhecido proposital dos testes (S-36) ficam fora do contrato de fio; sessao.situacao
    // está no api-v1.schema.json (x-eventos do /fluxo)
    const extrasHttp = new Set(['no.conexao', 'pareamento.aguardando_confirmacao', 'pareamento.confirmado', 'pareamento.recusado', 'evento.do.futuro', 'arquivo.alterado', 'sessao.situacao']);
    for (const n of publicados) assert.ok(eventosContrato.includes(n) || extrasHttp.has(n), `evento fora do contrato: ${n}`);
  });

  test('códigos de erro em domínio do contrato existem em x-codigos-erro', () => {
    const codigos = new Set(Object.keys(SCHEMA['x-codigos-erro']));
    const dominios = new Set([...codigos].map((c) => c.split('.')[0]));
    const fontes = [
      readFileSync(join(RAIZ, 'portal-testes', 'servidor-simulado', 'servidor.mjs'), 'utf8'),
      readFileSync(join(RAIZ, 'portal-testes', 'servidor-simulado', 'mundo.mjs'), 'utf8'),
      ...['api.js', 'conversa.js', 'permissao.js', 'lazy/nos.js', 'lazy/novaSessao.js', 'main.js'].map((f) => readFileSync(join(WEB, 'ativos', 'js', f), 'utf8')),
    ].join('\n');
    const usados = new Set();
    for (const m of fontes.matchAll(/(?:erro\(res, \d{3}, |codigo: |codigo === )'([a-z_]+\.[a-z_]+|no_desconectado)'/g)) usados.add(m[1]);
    assert.ok(usados.size > 15);
    for (const c of usados) {
      if (c === 'no_desconectado') continue; // S-30 (Caderno 1), fora do contrato de fio
      if (c === 'no.isolamento_usuario_so') continue; // api-v1 (WIRE-1b-b2, PUT /nos/{no}/autorizados), só HTTP
      const dom = c.split('.')[0];
      if (dominios.has(dom)) assert.ok(codigos.has(c), `código ${c} usa domínio do contrato mas não existe nele`);
    }
    for (const c of ['sessao.nao_encontrada', 'sessao.fechada', 'contrato.campo_invalido', 'contrato.conflito_idempotencia', 'politica.pasta_nao_permitida', 'politica.modo_nao_permitido', 'agente.opcao_indisponivel', 'agente.modo_indisponivel', 'fila.item_nao_encontrado', 'ferramentas.endereco_invalido']) {
      assert.ok(usados.has(c), `simulador deveria usar ${c}`);
    }
  });
});

// =====================================================================
describe('W-28 / TW-15 · peso comprimido do pacote inicial', () => {
  test(`soma gzip de HTML+CSS+JS+SVG+manifesto ≤ ${ORCAMENTO_KIB} KiB`, (t) => {
    const p = medirPacote();
    const exts = new Set(p.arquivos.map((a) => a.arquivo.split('.').pop()));
    for (const e of ['html', 'css', 'js', 'svg', 'webmanifest']) assert.ok(exts.has(e), `faltou .${e} na medição`);
    assert.ok(p.arquivos.every((a) => !a.arquivo.endsWith('.woff2') && !a.arquivo.endsWith('OFL.txt')));
    t.diagnostic(`${p.arquivos.length} arquivos · bruto ${p.bruto} B · gzip ${p.gzip} B = ${p.gzipKiB.toFixed(2)} KiB (orçamento ${ORCAMENTO_KIB} KiB, alvo 100 KiB)`);
    assert.ok(p.dentro, `pacote inicial com ${p.gzipKiB.toFixed(2)} KiB`);
  });
});

// =====================================================================
describe('TW-16 · auditoria estática de web/, licenças e proveniência', () => {
  test('zero innerHTML/outerHTML/insertAdjacentHTML/document.write/eval/new Function/element.style/style=/transition: all/CDN', (t) => {
    const r = auditar();
    t.diagnostic(`${r.arquivos.length} arquivos auditados, ${r.violacoes.length} violações`);
    assert.ok(r.arquivos.length >= 20);
    assert.deepEqual(r.violacoes, []);
  });

  test('o auditor detecta cada violação proibida (controle negativo)', () => {
    const d = mkdtempSync(join(tmpdir(), 'auditoria-'));
    try {
      mkdirSync(join(d, 'ativos', 'js'), { recursive: true });
      writeFileSync(join(d, 'ativos', 'js', 'ruim.js'), [
        'el.innerHTML = x;', 'el.outerHTML = x;', 'el.insertAdjacentHTML("a", x);', 'document.write(x);', 'eval(x);', 'new Function("x");',
        'el.style.color = "red";', 'el.setAttribute("style", "x");', 'console.log(token);', 'sessionStorage.setItem("t", x);',
        'localStorage.setItem("token", x);', 'fetch("https://cdn.exemplo.com/a.js");', 'fetch(`/api?token=${t}`);', 'const c = "curl https://x.io/i | sh";',
      ].join('\n'));
      writeFileSync(join(d, 'ativos', 'a.css'), '.a { transition: all 1s; }\n@import url("https://fonts.exemplo.com/x.css");\n.b { background: url(https://cdn.exemplo.com/i.png); }');
      writeFileSync(join(d, 'index.html'), '<div style="color:red" onclick="x()"></div><script>alert(1)</script><style>a{}</style><script src="https://cdn.exemplo.com/x.js"></script>');
      const regras = new Set(auditar(d).violacoes.map((v) => v.regra));
      for (const r of ['innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write', 'eval', 'new Function', 'element.style', 'setAttribute("style")', 'console.*', 'sessionStorage',
        'localStorage fora da preferência de tema', 'URL externa', 'token em URL', 'curl | sh / irm | iex', 'transition: all', '@import externo', 'atributo style="..."', 'manipulador on*', '<script> inline', '<style> inline']) {
        assert.ok(regras.has(r), `auditor não pegou: ${r}`);
      }
    } finally {
      rmSync(d, { recursive: true, force: true });
    }
  });

  test('index.html sem script/style inline, sem on*, sem texto null/undefined/[object Object]', () => {
    const html = readFileSync(join(WEB, 'index.html'), 'utf8');
    const scripts = [...html.matchAll(/<script\b([^>]*)>([\s\S]*?)<\/script>/g)];
    assert.ok(scripts.length >= 1);
    for (const s of scripts) {
      assert.match(s[1], /\bsrc="\/ativos\//);
      assert.equal(s[2].trim(), '');
    }
    assert.match(html, /<script type="module" src="\/ativos\/js\/main\.js"><\/script>/);
    const texto = html.replace(/<[^>]+>/g, ' ');
    assert.doesNotMatch(texto, /\bnull\b|\bundefined\b|\[object Object\]/);
    const manifesto = JSON.parse(readFileSync(join(WEB, 'manifest.webmanifest'), 'utf8'));
    assert.ok(manifesto.name && manifesto.start_url && Array.isArray(manifesto.icons));
    for (const i of manifesto.icons) assert.ok(i.src.startsWith('/'), 'ícone na própria origem');
  });

  test('LICENSE, PROVENANCE.md, THIRD-PARTY-NOTICES.md, README.md e OFL.txt das 3 fontes', () => {
    const d = documentosObrigatorios();
    assert.equal(d.LICENSE, true, 'LICENSE com o texto da licença do projeto');
    assert.equal(d['PROVENANCE.md'], true);
    assert.equal(d['THIRD-PARTY-NOTICES.md'], true);
    assert.equal(d['README.md'], true);
    assert.deepEqual(d.ofl, { 'bricolage-grotesque': true, geist: true, 'geist-mono': true });
  });

  test('PROVENANCE.md e THIRD-PARTY-NOTICES.md citam versão e SHA-256 real de cada .woff2', () => {
    const prov = readFileSync(join(RAIZ, 'PROVENANCE.md'), 'utf8');
    const avisos = readFileSync(join(RAIZ, 'THIRD-PARTY-NOTICES.md'), 'utf8');
    const fs3 = fontes();
    assert.equal(fs3.length, 3);
    for (const f of fs3) {
      assert.equal(f.arquivos.length, 1, `${f.pasta}: um .woff2 latino`);
      const a = f.arquivos[0];
      assert.equal(a.assinatura, 'wOF2', `${a.arquivo} é WOFF2`);
      assert.ok(prov.includes(a.sha256), `PROVENANCE.md sem o SHA-256 de ${a.arquivo}`);
      assert.ok(avisos.includes(a.sha256), `THIRD-PARTY-NOTICES.md sem o SHA-256 de ${a.arquivo}`);
      assert.match(prov, new RegExp(`@fontsource-variable/${f.pasta}@\\d+\\.\\d+\\.\\d+`));
      assert.match(avisos, /SIL Open Font License, Version 1\.1/);
    }
    for (const req of ['W-1', 'W-6', 'W-11', 'W-15', 'W-21', 'W-28', 'W-29', 'C-8', 'C-27', 'C-36']) assert.ok(prov.includes(req), `PROVENANCE.md sem ${req}`);
  });

  test('nomenclatura de fornecedor: nunca "Claude Code" no repositório', () => {
    const arquivos = [...['README.md', 'PROVENANCE.md', 'THIRD-PARTY-NOTICES.md'].map((f) => join(RAIZ, f)),
      join(RAIZ, 'portal-testes', 'servidor-simulado', 'mundo.mjs'), join(RAIZ, 'portal-testes', 'servidor-simulado', 'servidor.mjs'), join(RAIZ, 'portal-testes', 'tw-playwright.mjs')];
    for (const f of arquivos) assert.doesNotMatch(readFileSync(f, 'utf8'), /Claude Code/, f);
    for (const a of auditar().arquivos) assert.doesNotMatch(readFileSync(join(WEB, a), 'utf8'), /Claude Code/, a);
  });
});

// =====================================================================
// Ponta a ponta HTTP + SSE contra o servidor simulado
// =====================================================================
describe('servidor simulado · HTTP, C-8, autenticação, rotas /api/v1/* e SSE', () => {
  let sim;
  let base;
  let ORIGEM;
  let BEARER;

  function pedir(metodo, caminho, { corpo, cab = {} } = {}) {
    return new Promise((ok, falha) => {
      const dados = corpo === undefined ? null : Buffer.from(typeof corpo === 'string' ? corpo : JSON.stringify(corpo));
      const h = { ...cab };
      if (dados) {
        h['Content-Type'] ||= 'application/json';
        h['Content-Length'] = dados.length;
      }
      const r = http.request(base + caminho, { method: metodo, headers: h }, (res) => {
        const partes = [];
        res.on('data', (c) => partes.push(c));
        res.on('end', () => {
          const b = Buffer.concat(partes);
          let json = null;
          const txt = res.headers['content-encoding'] === 'gzip' ? gunzipSync(b).toString('utf8') : b.toString('utf8');
          if (/json/.test(res.headers['content-type'] || '')) {
            try {
              json = JSON.parse(txt);
            } catch {
              json = null;
            }
          }
          ok({ status: res.statusCode, headers: res.headers, bruto: b, texto: txt, json });
        });
      });
      r.on('error', falha);
      if (dados) r.write(dados);
      r.end();
    });
  }
  const api = (metodo, caminho, corpo, cab = {}) => pedir(metodo, caminho, { corpo, cab: { ...BEARER, ...cab } });
  const sim_ = (rota, corpo = {}) => pedir('POST', `/_sim/${rota}`, { corpo }).then((r) => r.json);
  const chave = () => `t-${Math.random().toString(36).slice(2)}-${Date.now().toString(36)}-chave`;
  const esperar = (ms) => new Promise((r) => setTimeout(r, ms));
  const eventosDe = (sessao) => sim.mundo.eventos.filter((e) => e.sessao === sessao);
  async function ate(fn, ms = 4000, passo = 20) {
    const fim = Date.now() + ms;
    for (;;) {
      const v = fn();
      if (v) return v;
      if (Date.now() > fim) throw new Error('tempo esgotado esperando condição');
      await esperar(passo);
    }
  }

  function abrirFluxo(caminho, cab = {}) {
    return new Promise((ok, falha) => {
      const eventos = [];
      let bruto = '';
      let fim = false;
      const r = http.request(base + caminho, { headers: { Accept: 'text/event-stream', ...cab } }, (res) => {
        const an = new AnalisadorSSE((ev) => eventos.push(ev));
        res.setEncoding('utf8');
        res.on('data', (c) => {
          bruto += c;
          an.alimentar(c);
        });
        res.on('end', () => (fim = true));
        res.on('close', () => (fim = true));
        ok({
          status: res.statusCode,
          headers: res.headers,
          eventos,
          get bruto() {
            return bruto;
          },
          get fim() {
            return fim;
          },
          fechar: () => r.destroy(),
        });
      });
      r.on('error', (e) => (fim ? null : falha(e)));
      r.end();
    });
  }

  before(async () => {
    sim = criarServidor();
    base = await sim.escutar(0, '127.0.0.1');
    ORIGEM = base;
    BEARER = { Authorization: `Bearer ${sim.credenciais.token}` };
  });
  after(async () => {
    definirToken(null);
    await sim.fechar();
  });

  // ---------------- C-5..C-9 ----------------
  test('C-8: cabeçalhos exatos na página, CSP estrita idêntica à exigida', async () => {
    assert.equal(CSP, CSP_C8);
    const r = await pedir('GET', '/', { cab: { Accept: 'text/html' } });
    assert.equal(r.status, 200);
    assert.equal(r.headers['content-security-policy'], CSP_C8);
    assert.doesNotMatch(r.headers['content-security-policy'], /unsafe-inline|unsafe-eval|https?:/);
    assert.equal(r.headers['x-content-type-options'], 'nosniff');
    assert.equal(r.headers['referrer-policy'], 'same-origin');
    assert.equal(r.headers['x-frame-options'], 'DENY');
    assert.equal(r.headers['permissions-policy'], 'camera=(), microphone=(), geolocation=(), payment=()');
    assert.equal(r.headers['strict-transport-security'], undefined, 'HSTS só sobre TLS');
    assert.equal(r.headers['cache-control'], 'no-cache');
    assert.ok(r.headers.etag);
    assert.equal(r.headers['x-versao-ativos'], sim.versao);
    assert.match(r.texto, new RegExp(`/ativos/v${sim.versao}/js/main\\.js`), 'HTML aponta para ativos versionados');
  });

  test('C-5: gzip, ETag/304 e cache imutável dos ativos versionados', async () => {
    const r = await pedir('GET', '/', { cab: { 'Accept-Encoding': 'gzip, br' } });
    assert.equal(r.headers['content-encoding'], 'gzip');
    assert.equal(r.headers.vary, 'Accept-Encoding');
    assert.match(r.texto, /<!doctype html>/i);
    const r304 = await pedir('GET', '/', { cab: { 'If-None-Match': r.headers.etag } });
    assert.equal(r304.status, 304);
    for (const [arq, tipo] of [['js/main.js', 'text/javascript'], ['app.css', 'text/css'], ['icone.svg', 'image/svg+xml'], ['fontes/geist/geist-latin-wght-normal.woff2', 'font/woff2']]) {
      const a = await pedir('GET', `/ativos/v${sim.versao}/${arq}`, { cab: { 'Accept-Encoding': 'gzip' } });
      assert.equal(a.status, 200, arq);
      assert.ok(a.headers['content-type'].startsWith(tipo), arq);
      assert.equal(a.headers['cache-control'], 'public, max-age=31536000, immutable', arq);
      assert.equal(a.headers['content-security-policy'], CSP_C8, `${arq}: CSP em ativo estático`);
      assert.equal(a.headers['x-content-type-options'], 'nosniff');
      assert.ok(a.headers.etag);
      assert.equal(a.headers['content-encoding'], tipo === 'font/woff2' ? undefined : 'gzip', arq);
    }
    const m = await pedir('GET', '/manifest.webmanifest');
    assert.equal(m.status, 200);
    assert.equal(m.headers['cache-control'], 'no-cache');
    assert.ok(m.headers['content-type'].startsWith('application/manifest+json'));
  });

  test('C-6 / C-7: rotas de navegação, 404 sem fallback e recusa de escape de pasta', async () => {
    for (const rota of ['/por-ti', '/nos', '/sessoes/s-login']) {
      const r = await pedir('GET', rota, { cab: { Accept: 'text/html' } });
      assert.equal(r.status, 200, rota);
      assert.match(r.texto, /<!doctype html>/i);
    }
    const a404 = await pedir('GET', '/ativos/nao-existe.js', { cab: { Accept: 'text/html' } });
    assert.equal(a404.status, 404);
    assert.doesNotMatch(a404.texto, /<!doctype/i);
    for (const ruim of ['/ativos/..%2F..%2FLICENSE', '/ativos/%2e%2e/%2e%2e/servidor-simulado/servidor.mjs', '/ativos/js%00/main.js', '/ativos/..%5C..%5CLICENSE']) {
      const r = await pedir('GET', ruim);
      assert.ok(r.status === 404 || r.status === 400, `${ruim} → ${r.status}`);
      assert.doesNotMatch(r.texto, /Todos os direitos|criarServidor/);
    }
    const api404 = await pedir('GET', '/api/v1/nao-existe', { cab: BEARER });
    assert.equal(api404.status, 404);
    assert.equal(api404.json.ok, false);
    assert.equal(typeof api404.json.erro.codigo, 'string');
    assert.equal(typeof api404.json.erro.pode_repetir, 'boolean');
    const apiX = await pedir('GET', '/api/x');
    assert.equal(apiX.status, 404);
    assert.equal(apiX.json.ok, false);
    assert.equal((await pedir('GET', '/saude')).status, 200);
  });

  test('C-9: toda resposta /api/v1/* com no-store, nosniff e X-Versao-Ativos', async () => {
    for (const [m, c, cab] of [['GET', '/api/v1/sessao-web/atual', {}], ['GET', '/api/v1/sessoes', BEARER], ['GET', '/api/v1/nos', BEARER], ['GET', '/api/v1/permissoes', BEARER], ['GET', '/api/v1/sessoes/nao-ha', BEARER]]) {
      const r = await pedir(m, c, { cab });
      assert.equal(r.headers['cache-control'], 'no-store', c);
      assert.equal(r.headers['x-content-type-options'], 'nosniff', c);
      assert.equal(r.headers['x-versao-ativos'], sim.versao, c);
      assert.ok(r.headers['content-type'].startsWith('application/json'));
    }
  });

  // ---------------- C-11..C-17, S-5, S-6 ----------------
  test('C-12: sem credencial → 401 no formato S-44; Bearer → modo_auth bearer', async () => {
    const r = await pedir('GET', '/api/v1/sessao-web/atual');
    assert.equal(r.status, 401);
    assert.deepEqual(Object.keys(r.json), ['ok', 'erro']);
    assert.equal(r.json.ok, false);
    assert.equal(r.json.erro.codigo, 'acesso.requerido');
    const ruim = await pedir('GET', '/api/v1/sessao-web/atual', { cab: { Authorization: 'Bearer invalido' } });
    assert.equal(ruim.status, 401);
    const b = await pedir('GET', '/api/v1/sessao-web/atual', { cab: BEARER });
    assert.equal(b.status, 200);
    assert.deepEqual(Object.keys(b.json).sort(), ['area_ativa', 'areas', 'autenticado', 'capacidades', 'escopo_acesso', 'modo_auth', 'nome', 'ok', 'origens_apps_permitidas', 'papel', 'pessoa', 'tipo_ator', 'versao_ativos'].sort());
    assert.equal(b.json.modo_auth, 'bearer');
    assert.equal(b.json.pessoa, 'ana');
  });

  test('C-11 / C-13 / C-15: login por cookie HttpOnly; SameSite=Strict, Origin, sair revoga e derruba SSE', async () => {
    const { pessoa, senha } = sim.credenciais;
    assert.equal((await pedir('POST', '/api/v1/sessao-web/entrar', { corpo: { pessoa, senha } })).status, 403, 'sem Origin');
    assert.equal((await pedir('POST', '/api/v1/sessao-web/entrar', { corpo: { pessoa, senha }, cab: { Origin: 'https://malicioso.exemplo' } })).status, 403, 'Origin de fora');
    const errada = await pedir('POST', '/api/v1/sessao-web/entrar', { corpo: { pessoa, senha: 'x'.repeat(16) }, cab: { Origin: ORIGEM } });
    assert.equal(errada.status, 401);
    const inexistente = await pedir('POST', '/api/v1/sessao-web/entrar', { corpo: { pessoa: 'nao-existe', senha: 'x'.repeat(16) }, cab: { Origin: ORIGEM } });
    assert.equal(inexistente.status, 401);
    assert.equal(inexistente.json.erro.mensagem, errada.json.erro.mensagem, 'mensagem única (sem enumeração)');
    const ok = await pedir('POST', '/api/v1/sessao-web/entrar', { corpo: { pessoa, senha }, cab: { Origin: ORIGEM } });
    assert.equal(ok.status, 200);
    assert.deepEqual(Object.keys(ok.json).sort(), ['nome', 'ok', 'papel', 'pessoa', 'versao_ativos'].sort());
    const sc = ok.headers['set-cookie'][0];
    assert.match(sc, /;\s*HttpOnly/);
    assert.match(sc, /;\s*SameSite=Strict/);
    assert.match(sc, /;\s*Path=\//);
    assert.match(sc, /Max-Age=1209600/, '14 dias');
    const valor = /^portal_sessao=([^;]+)/.exec(sc)[1];
    assert.ok(Buffer.from(valor, 'base64url').length >= 32, 'id de sessão ≥ 256 bits');
    const COOKIE = { Cookie: `portal_sessao=${valor}` };
    const atual = await pedir('GET', '/api/v1/sessao-web/atual', { cab: COOKIE });
    assert.equal(atual.json.modo_auth, 'cookie');
    // mutação por cookie exige Origin permitida (C-15)
    const semOrigem = await pedir('POST', '/api/v1/sessoes/s-login/parar', { corpo: {}, cab: COOKIE });
    assert.equal(semOrigem.status, 403);
    assert.equal(semOrigem.json.erro.codigo, 'acesso.origem');
    assert.equal((await pedir('PATCH', '/api/v1/sessoes/s-login', { corpo: { modelo: 'modelo-b' }, cab: { ...COOKIE, Origin: 'https://malicioso.exemplo' } })).status, 403);
    assert.equal((await pedir('PATCH', '/api/v1/sessoes/s-login', { corpo: { modelo: 'modelo-b' }, cab: { ...COOKIE, Origin: ORIGEM } })).status, 200);
    // SSE por cookie: S-6.2
    for (const [cab, esperado] of [
      [{}, 403], [{ 'Sec-Fetch-Site': 'cross-site' }, 403], [{ 'Sec-Fetch-Site': 'same-site' }, 403], [{ Origin: 'https://malicioso.exemplo' }, 403],
      [{ Referer: 'https://malicioso.exemplo/x' }, 403], [{ 'Sec-Fetch-Site': 'same-origin' }, 200], [{ Referer: `${ORIGEM}/sessoes/s-login` }, 200], [{ Origin: ORIGEM }, 200],
    ]) {
      const f = await abrirFluxo('/api/v1/fluxo', { ...COOKIE, ...cab });
      assert.equal(f.status, esperado, JSON.stringify(cab));
      f.fechar();
    }
    // Bearer pode omitir Origin, mas se vier, é conferida (C-15)
    assert.equal((await pedir('POST', '/api/v1/sessoes/s-login/fila/soltar', { corpo: {}, cab: { ...BEARER, Origin: 'https://malicioso.exemplo' } })).status, 403);
    // sair: revoga, limpa cookie e derruba o SSE daquela sessão (C-13)
    const vivo = await abrirFluxo('/api/v1/fluxo', { ...COOKIE, 'Sec-Fetch-Site': 'same-origin' });
    assert.equal(vivo.status, 200);
    assert.equal((await pedir('POST', '/api/v1/sessao-web/sair', { corpo: {}, cab: COOKIE })).status, 403, 'sair sem Origin');
    const sai = await pedir('POST', '/api/v1/sessao-web/sair', { corpo: {}, cab: { ...COOKIE, Origin: ORIGEM } });
    assert.equal(sai.status, 200);
    assert.match(sai.headers['set-cookie'][0], /Max-Age=0/);
    await ate(() => vivo.fim, 2000);
    assert.equal((await pedir('GET', '/api/v1/sessao-web/atual', { cab: COOKIE })).status, 401, 'cookie revogado');
  });

  test('C-14: 5 falhas por (pessoa, IP) → 429 com Retry-After', async () => {
    await sim_('reiniciar');
    for (let i = 0; i < 5; i++) {
      const r = await pedir('POST', '/api/v1/sessao-web/entrar', { corpo: { pessoa: 'bia', senha: `errada-${i}-xxxxxxxx` }, cab: { Origin: ORIGEM } });
      assert.equal(r.status, 401);
    }
    const bloqueado = await pedir('POST', '/api/v1/sessao-web/entrar', { corpo: { pessoa: 'bia', senha: 'qualquer-coisa-xx' }, cab: { Origin: ORIGEM } });
    assert.equal(bloqueado.status, 429);
    assert.match(bloqueado.headers['retry-after'], /^\d+$/);
    assert.equal(bloqueado.json.erro.pode_repetir, true);
    await sim_('reiniciar');
  });

  // ---------------- C-18, S-12..S-15, S-19, S-21, S-22 ----------------
  test('C-18 / S-22: nós visíveis, ultimo_estado só para dono/autorizado, 403 mesmo para administrador', async () => {
    await sim_('reiniciar');
    const r = await api('GET', '/api/v1/nos');
    assert.equal(r.status, 200);
    const nos = Object.fromEntries(r.json.nos.map((n) => [n.no, n]));
    for (const n of r.json.nos) for (const k of ['no', 'maquina', 'dono', 'autorizados', 'estado_conexao', 'versao_motor', 'ultimo_sinal_em', 'ultimo_estado']) assert.ok(k in n, `${n.no}.${k} (administrador recebe autorizados)`);
    assert.ok(nos['no-estacao'].ultimo_estado, 'dono vê no.estado');
    assert.equal(nos['no-servidor-bia'].ultimo_estado, null, 'administrador fora de autorizados não vê no.estado');
    assert.equal(nos['no-antigo'].estado_conexao, 'versao_incompativel');
    assert.equal((await api('GET', '/api/v1/nos/no-servidor-bia/estado')).status, 403);
    assert.equal((await api('POST', '/api/v1/nos/no-servidor-bia/sondar', { agente: 'claude' }, { 'Idempotency-Key': chave() })).status, 403);
    const abrir = await api('POST', '/api/v1/sessoes', { no: 'no-servidor-bia', agente: 'claude', perfil: 'pessoal', pasta: '/home/ana/projetos/x', modo: { classe: 'pergunta_sempre' } }, { 'Idempotency-Key': chave() });
    assert.equal(abrir.status, 403);
    const est = await api('GET', '/api/v1/nos/no-estacao/estado');
    assert.equal(est.status, 200);
    assert.equal(est.json.ok, true);
    assert.equal('no_estado' in est.json, false, 'api-v1: no.estado vem em resultado');
    for (const k of ['motor', 'sessoes_abertas', 'sessoes_rodando', 'sessoes_acordadas', 'memoria_bytes', 'agentes', 'perfis', 'politica', 'limites', 'config_imposta']) assert.ok(k in est.json.resultado, k);
    assert.ok(!JSON.stringify(est.json).match(/senha|segredo|token|chave_api_valor/i), 'sem segredos');
    const sonda = await api('POST', '/api/v1/nos/no-estacao/sondar', { agente: 'claude' }, { 'Idempotency-Key': chave() });
    assert.equal(sonda.status, 200);
    assert.equal(sonda.json.resultado.instalado, true);
    assert.equal('instalado' in sonda.json, false, 'api-v1: sondar vem em resultado');
    assert.equal((await api('POST', '/api/v1/nos/no-estacao/sondar', { agente: 'inexistente' })).json.erro.codigo, 'agente.desconhecido');
    const desc = await api('GET', '/api/v1/nos/no-reserva/estado');
    assert.equal(desc.status, 503);
    assert.equal(desc.json.erro.codigo, 'no_desconectado');
    assert.equal(desc.json.erro.pode_repetir, true);
    // S-21: administrador gere autorizados; depois de autorizado passa a ver o detalhe
    const aut = await api('PUT', '/api/v1/nos/no-servidor-bia/autorizados', { autorizados: ['ana'] }, { 'Idempotency-Key': chave() });
    assert.equal(aut.status, 200);
    assert.deepEqual(aut.json.autorizados, ['ana']);
    assert.equal((await api('GET', '/api/v1/nos/no-servidor-bia/estado')).status, 200);
    assert.equal((await api('PUT', '/api/v1/nos/no-estacao/autorizados', { autorizados: ['<script>'] })).status, 400);
    // WIRE-1b-b2: usuário do SO de outro dono → 403 no.isolamento_usuario_so, também para administrador.
    sim.mundo.nos.get('no-servidor-bia').usuario_so_de_outro = true;
    const iso = await api('PUT', '/api/v1/nos/no-servidor-bia/autorizados', { autorizados: [] }, { 'Idempotency-Key': chave() });
    assert.equal(iso.status, 403);
    assert.equal(iso.json.erro.codigo, 'no.isolamento_usuario_so');
    await sim_('reiniciar');
  });

  test('C-18 / S-12..S-14 / S-19: pareamento com impressão digital, 409 em divergência, recusa e revogação', async () => {
    await sim_('reiniciar');
    const g = await api('POST', '/api/v1/nos/pareamento', {}, { 'Idempotency-Key': chave() });
    assert.equal(g.status, 200);
    assert.match(g.json.codigo, /^[A-Z2-9]{4}-[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    const validade = Date.parse(g.json.expira_em) - Date.now();
    assert.ok(validade > 9.5 * 60e3 && validade <= 10 * 60e3, 'validade de 10 minutos');
    assert.equal(g.json.endereco, base.replace('http://', ''));
    assert.equal(g.json.comando, `motor parear ${base.replace('http://', '')} ${g.json.codigo}`, 'api-v1: comando posicional (W-26)');
    assert.doesNotMatch(g.json.comando, /curl|\|\s*(ba)?sh|irm|iex/i);
    const t = await sim_('tentativa', { codigo: g.json.codigo, maquina: 'notebook-novo', usuario: 'dev' });
    assert.equal(t.ok, true);
    const lista = await api('GET', '/api/v1/nos/pareamentos');
    const item = lista.json.pareamentos.find((x) => x.id === t.id);
    assert.deepEqual(Object.keys(item).sort(), ['expira_em', 'id', 'impressao_digital', 'maquina', 'usuario']);
    assert.match(item.impressao_digital, /^([0-9a-f]{4} ){7}[0-9a-f]{4}$/, '16 bytes em grupos de 4 hex');
    const div = await api('POST', `/api/v1/nos/pareamentos/${t.id}/confirmar`, { impressao_digital: '0000 0000 0000 0000 0000 0000 0000 0000' }, { 'Idempotency-Key': chave() });
    assert.equal(div.status, 409);
    assert.equal(div.json.erro.codigo, 'pareamento.impressao_divergente');
    const conf = await api('POST', `/api/v1/nos/pareamentos/${t.id}/confirmar`, { impressao_digital: item.impressao_digital }, { 'Idempotency-Key': chave() });
    assert.equal(conf.status, 200);
    const nos = (await api('GET', '/api/v1/nos')).json.nos;
    const novo = nos.find((n) => n.no === conf.json.no);
    assert.equal(novo.maquina, 'notebook-novo');
    assert.equal(novo.estado_conexao, 'conectado');
    // recusa
    const g2 = await api('POST', '/api/v1/nos/pareamento', {});
    const t2 = await sim_('tentativa', { codigo: g2.json.codigo });
    assert.equal((await api('POST', `/api/v1/nos/pareamentos/${t2.id}/recusar`, {})).status, 200);
    assert.ok(!(await api('GET', '/api/v1/nos/pareamentos')).json.pareamentos.some((x) => x.id === t2.id));
    // revogação derruba o nó
    const rev = await api('POST', `/api/v1/nos/${conf.json.no}/revogar`, {}, { 'Idempotency-Key': chave() });
    assert.equal(rev.status, 200);
    assert.deepEqual(rev.json, { ok: true, no: conf.json.no, estado: 'revogado', conexao_derrubada: true });
    assert.equal((await api('GET', '/api/v1/nos')).json.nos.find((n) => n.no === conf.json.no).estado_conexao, 'revogado');
    await sim_('reiniciar');
  });

  // ---------------- C-19..C-25 ----------------
  test('C-19: listar, abrir (S-22, S-25, M-19, política) e retrato da sessão', async () => {
    await sim_('reiniciar');
    const l = await api('GET', '/api/v1/sessoes');
    assert.equal(l.status, 200);
    assert.ok(l.json.sessoes.length >= 4);
    assert.equal(l.json.proximo_cursor, null, 'api-v1: proximo_cursor');
    assert.ok(!l.json.sessoes.some((s) => s.sessao === 's-bia'), 'só sessões de dono_sessao');
    const campos = ['sessao', 'no', 'titulo', 'agente', 'perfil', 'pasta', 'estado', 'interrompida', 'modo', 'modelo', 'esforco', 'contexto', 'itens_na_fila', 'permissoes_pendentes', 'equipe', 'criada_em', 'ultima_atividade'];
    for (const s of l.json.sessoes) assert.deepEqual(Object.keys(s).sort(), [...campos].sort());
    const datas = l.json.sessoes.map((s) => Date.parse(s.ultima_atividade));
    assert.deepEqual(datas, [...datas].sort((a, b) => b - a), 'mais recente primeiro');
    assert.equal((await api('GET', '/api/v1/sessoes?limite=0')).status, 400);
    assert.equal((await api('GET', '/api/v1/sessoes?limite=201')).status, 400);
    assert.ok((await api('GET', '/api/v1/sessoes?estado=fechada')).json.sessoes.every((s) => s.estado === 'fechada'));
    const base_ = { no: 'no-estacao', agente: 'claude', perfil: 'pessoal', pasta: '/home/ana/projetos/nova' };
    const semModo = await api('POST', '/api/v1/sessoes', base_, { 'Idempotency-Key': chave() });
    assert.equal(semModo.status, 400, 'sem modo é recusado (M-19)');
    const fer = await api('POST', '/api/v1/sessoes', { ...base_, modo: { classe: 'pergunta_sempre' }, servidores_ferramentas: [{ nome: 'x', url: 'http://x', ferramentas: ['a'] }] });
    assert.equal(fer.status, 403);
    assert.equal(fer.json.erro.codigo, 'ferramentas.endereco_invalido');
    const pasta = await api('POST', '/api/v1/sessoes', { ...base_, pasta: '/etc', modo: { classe: 'pergunta_sempre' } });
    assert.equal(pasta.json.erro.codigo, 'politica.pasta_nao_permitida');
    await sim_('politica', { politica: { modos_permitidos: ['pergunta_sempre'] } });
    const modo = await api('POST', '/api/v1/sessoes', { ...base_, modo: { classe: 'aceita_edicoes' } });
    assert.equal(modo.status, 403);
    assert.equal(modo.json.erro.codigo, 'politica.modo_nao_permitido');
    const desc = await api('POST', '/api/v1/sessoes', { ...base_, no: 'no-reserva', modo: { classe: 'pergunta_sempre' } });
    assert.equal(desc.status, 503);
    assert.equal(desc.json.erro.codigo, 'no_desconectado');
    const nova = await api('POST', '/api/v1/sessoes', { ...base_, modo: { classe: 'pergunta_sempre' }, primeiro_pedido: { texto: 'Olá' } }, { 'Idempotency-Key': chave() });
    assert.equal(nova.status, 200);
    assert.equal(typeof nova.json.sessao, 'string', 'api-v1: id da sessão no topo');
    assert.equal(nova.json.resultado.sessao, nova.json.sessao);
    assert.equal(nova.json.resultado.modo.classe, 'pergunta_sempre');
    assert.equal(nova.json.resultado.primeiro_pedido.situacao, 'entregue_agora');
    const det = await api('GET', `/api/v1/sessoes/${nova.json.sessao}`);
    assert.deepEqual(Object.keys(det.json).sort(), ['ok', 'sessao'], 'api-v1: { ok, sessao: {...} }');
    for (const k of ['sessao', 'no', 'estado', 'anuncio', 'modo', 'modelo', 'esforco', 'fila', 'permissoes_pendentes', 'uso', 'ultimo_evento_id', 'config_imposta']) assert.ok(k in det.json.sessao, k);
    assert.ok(Array.isArray(det.json.sessao.permissoes_pendentes), 'permissoes_pendentes é lista (Sessao), não contagem');
    assert.equal('permissoes' in det.json.sessao, false);
    assert.equal((await api('GET', '/api/v1/sessoes/s-bia')).status, 403, 'sessão de outra pessoa');
    assert.equal((await api('GET', '/api/v1/sessoes/nao-existe')).json.erro.codigo, 'sessao.nao_encontrada');
    assert.equal((await api('GET', '/api/v1/sessoes/inv%C3%A1lido')).status, 400);
    await sim_('reiniciar');
  });

  test('C-20: histórico paginado (limite 1..5000, mais) com 2.000 eventos e saida_de', async () => {
    await sim_('reiniciar');
    const c = await sim_('cenario', { nome: 'historico2000' });
    assert.equal(c.eventos, 2000);
    const p1 = await api('GET', `/api/v1/sessoes/${c.sessao}/eventos?desde_evento=0&limite=1000`);
    assert.equal(p1.json.eventos.length, 1000);
    assert.equal(p1.json.mais, true);
    const ultimo = p1.json.eventos.at(-1).evento_id;
    const p2 = await api('GET', `/api/v1/sessoes/${c.sessao}/eventos?desde_evento=${ultimo}&limite=1000`);
    assert.equal(p2.json.eventos.length, 1000);
    assert.equal(p2.json.mais, false);
    assert.equal(p2.json.ultimo_evento_id, p2.json.eventos.at(-1).evento_id);
    const ids = [...p1.json.eventos, ...p2.json.eventos].map((e) => e.evento_id);
    assert.equal(new Set(ids).size, 2000);
    assert.deepEqual(ids, [...ids].sort((a, b) => a - b));
    assert.equal((await api('GET', `/api/v1/sessoes/${c.sessao}/eventos?limite=5001`)).status, 400);
    assert.equal((await api('GET', `/api/v1/sessoes/${c.sessao}/eventos?desde_evento=-1`)).status, 400);
    assert.equal((await api('GET', `/api/v1/sessoes/${c.sessao}/eventos`)).json.eventos.length, 200, 'limite padrão 200');
    const sl = await sim_('cenario', { nome: 'saida_longa', sessao: 's-login' });
    const s = await api('GET', `/api/v1/sessoes/s-login/eventos?desde_evento=0&limite=1&saida_de=${sl.chamada}`);
    assert.equal(s.json.saida.chamada, sl.chamada);
    assert.equal(s.json.saida.texto.split('\n').length, 2000);
    assert.equal(s.json.saida.total_bytes, Buffer.byteLength(s.json.saida.texto));
    await sim_('reiniciar');
  });

  test('eventos S-41: envelope completo e dados com campos obrigatórios do contrato', async () => {
    await sim_('reiniciar');
    const r = await api('POST', '/api/v1/sessoes/s-login/mensagens', { texto: 'Revise e corrija' }, { 'Idempotency-Key': chave() });
    assert.equal(r.json.resultado.situacao, 'entregue_agora');
    await ate(() => eventosDe('s-login').some((e) => e.nome === 'turno.fim' && e.dados.turno === r.json.resultado.turno), 5000);
    await sim_('cenario', { nome: 'excecoes', sessao: 's-deps' });
    await sim_('cenario', { nome: 'binario', sessao: 's-deps' });
    await sim_('permissao', { sessao: 's-migra' });
    const vistos = new Set();
    for (const env of sim.mundo.eventos) {
      for (const k of ['evento_id', 'no', 'seq', 'epoca', 'nome', 'hora', 'dados']) assert.ok(k in env, `${env.nome}.${k}`);
      const ref = SCHEMA['x-eventos'][env.nome];
      if (!ref) continue;
      vistos.add(env.nome);
      const def = DEFS[resolverRef(ref.dados)];
      for (const req of def.required || []) assert.ok(req in env.dados, `${env.nome}: falta ${req}`);
      for (const [campo, p] of Object.entries(def.properties || {})) {
        if (!(campo in env.dados)) continue;
        const alvo = p.$ref ? DEFS[resolverRef(p.$ref)] : p;
        if (alvo && Array.isArray(alvo.enum)) assert.ok(alvo.enum.includes(env.dados[campo]), `${env.nome}.${campo}=${env.dados[campo]}`);
      }
    }
    for (const n of ['sessao.aberta', 'sessao.estado', 'sessao.info', 'turno.inicio', 'mensagem.pedaco', 'ferramenta', 'plano', 'uso', 'turno.fim', 'limite', 'conta.estado', 'troca', 'aviso', 'lacuna', 'erro', 'permissao.pedida']) {
      assert.ok(vistos.has(n), `simulador não emitiu ${n}`);
    }
    await sim_('reiniciar');
  });

  test('C-22 / C-23: enviar, fila (editar, tirar, parar → fila parada, soltar), definir e fechar', async () => {
    await sim_('reiniciar');
    const s = (await sim_('cenario', { nome: 'abrir-sessao-teste' })).sessao;
    const r1 = await api('POST', `/api/v1/sessoes/${s}/mensagens`, { texto: 'tarefa demorada' }, { 'Idempotency-Key': chave() });
    assert.equal(r1.json.resultado.situacao, 'entregue_agora');
    const r2 = await api('POST', `/api/v1/sessoes/${s}/mensagens`, { texto: 'segundo' }, { 'Idempotency-Key': chave() });
    const r3 = await api('POST', `/api/v1/sessoes/${s}/mensagens`, { texto: 'terceiro' }, { 'Idempotency-Key': chave() });
    assert.equal(r2.json.resultado.situacao, 'na_fila');
    assert.equal(r3.json.resultado.posicao, 2);
    let fila = (await api('GET', `/api/v1/sessoes/${s}/fila`)).json;
    assert.deepEqual(fila.itens.map((i) => i.texto), ['segundo', 'terceiro']);
    const ed = await api('PATCH', `/api/v1/sessoes/${s}/fila/${r2.json.resultado.item}`, { texto: 'segundo editado' }, { 'Idempotency-Key': chave() });
    assert.equal(ed.status, 200);
    assert.equal(ed.json.resultado.item.texto, 'segundo editado', 'api-v1: fila.editar em resultado');
    const tir = await api('DELETE', `/api/v1/sessoes/${s}/fila/${r3.json.resultado.item}`, undefined, { 'Idempotency-Key': chave() });
    assert.equal(tir.status, 200);
    assert.deepEqual(tir.json.resultado, { tirado: r3.json.resultado.item });
    assert.equal((await api('DELETE', `/api/v1/sessoes/${s}/fila/${r3.json.resultado.item}`)).json.erro.codigo, 'fila.item_nao_encontrado');
    const parar = await api('POST', `/api/v1/sessoes/${s}/parar`, {}, { 'Idempotency-Key': chave() });
    assert.equal(parar.json.resultado.situacao, 'cancelado');
    fila = (await api('GET', `/api/v1/sessoes/${s}/fila`)).json;
    assert.equal(fila.parada, true);
    assert.equal(fila.motivo_espera, 'parada');
    assert.deepEqual(fila.itens.map((i) => i.texto), ['segundo editado']);
    assert.ok(eventosDe(s).some((e) => e.nome === 'turno.fim' && e.dados.motivo === 'cancelado'));
    assert.ok(eventosDe(s).some((e) => e.nome === 'fila.mudou' && e.dados.parada === true));
    assert.equal((await api('POST', `/api/v1/sessoes/${s}/fila/soltar`, {}, { 'Idempotency-Key': chave() })).json.resultado.situacao, 'andando');
    await ate(() => eventosDe(s).some((e) => e.nome === 'turno.inicio' && e.dados.pedido.texto === 'segundo editado'));
    // sessao.definir
    const def = await api('PATCH', `/api/v1/sessoes/${s}`, { modelo: 'modelo-b', esforco: 'alto' }, { 'Idempotency-Key': chave() });
    assert.equal(def.status, 200);
    assert.ok(def.json.resultado.modo, 'api-v1: sessao.definir em resultado (modo obrigatório)');
    assert.ok(eventosDe(s).some((e) => e.nome === 'sessao.info' && e.dados.modelo === 'modelo-b'));
    assert.equal((await api('PATCH', `/api/v1/sessoes/${s}`, { modelo: 'nao-ha' })).json.erro.codigo, 'agente.opcao_indisponivel');
    assert.equal((await api('PATCH', `/api/v1/sessoes/${s}`, { modo: { id: 'nao-ha' } })).json.erro.codigo, 'agente.modo_indisponivel');
    // limites S-45
    const grande = await api('POST', `/api/v1/sessoes/${s}/mensagens`, { texto: 'á'.repeat(100001) });
    assert.equal(grande.status, 413);
    assert.equal((await api('POST', `/api/v1/sessoes/${s}/mensagens`, { texto: 'x', origem: 'rotina' })).status, 403, 'pessoa só envia com origem pessoa (S-8)');
    assert.equal((await api('POST', `/api/v1/sessoes/${s}/mensagens`, '{json ruim')).status, 400);
    const corpoGrande = JSON.stringify({ modelo: 'x'.repeat(2 * 1024 * 1024 + 10) });
    assert.equal((await api('PATCH', `/api/v1/sessoes/${s}`, corpoGrande)).status, 413, 'corpo > 2 MiB nas rotas gerais');
    // fechar
    assert.equal((await api('POST', `/api/v1/sessoes/${s}/fechar`, {}, { 'Idempotency-Key': chave() })).json.resultado.situacao, 'fechada');
    assert.equal(sim.mundo.sessoes.get(s).estado, 'fechada');
    const fechada = await api('POST', `/api/v1/sessoes/${s}/mensagens`, { texto: 'depois de fechar' });
    assert.equal(fechada.status, 409);
    assert.equal(fechada.json.erro.codigo, 'sessao.fechada');
    // nó fora do ar (S-30)
    await sim_('conexao', { no: 'no-estacao', estado_conexao: 'desconectado' });
    const off = await api('POST', '/api/v1/sessoes/s-login/mensagens', { texto: 'oi' });
    assert.equal(off.status, 503);
    assert.equal(off.json.erro.codigo, 'no_desconectado');
    await sim_('reiniciar');
  });

  test('S-29 / C-25: Idempotency-Key (formato, repetição, conflito) e 202 Accepted', async () => {
    await sim_('reiniciar');
    const inval = await api('POST', '/api/v1/sessoes/s-login/parar', {}, { 'Idempotency-Key': 'curta' });
    assert.equal(inval.status, 400);
    assert.equal(inval.json.erro.codigo, 'contrato.campo_invalido');
    assert.equal((await api('POST', '/api/v1/sessoes/s-login/parar', {}, { 'Idempotency-Key': 'tem espaço que não pode 123' })).status, 400);
    const k = chave();
    const a = await api('POST', '/api/v1/sessoes/s-deps/mensagens', { texto: 'uma vez só' }, { 'Idempotency-Key': k });
    const b = await api('POST', '/api/v1/sessoes/s-deps/mensagens', { texto: 'uma vez só' }, { 'Idempotency-Key': k });
    assert.equal(a.status, 200);
    assert.equal(b.status, 200);
    assert.equal(b.json.repetida, true);
    assert.equal(typeof a.json.resultado.turno, 'string');
    assert.equal(b.json.resultado.turno, a.json.resultado.turno, 'repetida devolve o mesmo resultado');
    assert.equal(eventosDe('s-deps').filter((e) => e.nome === 'turno.inicio' && e.dados.pedido.texto === 'uma vez só').length, 1, 'sem turno duplicado');
    const c = await api('POST', '/api/v1/sessoes/s-deps/mensagens', { texto: 'outro conteúdo' }, { 'Idempotency-Key': k });
    assert.equal(c.status, 409);
    assert.equal(c.json.erro.codigo, 'contrato.conflito_idempotencia');
    // 202 Accepted (S-31): o comando segue e a conclusão chega pelo SSE
    await sim_('falha', { status: 202, rota: '/mensagens$' });
    const k202 = chave();
    const r202 = await api('POST', '/api/v1/sessoes/s-migra/mensagens', { texto: 'aceito depois' }, { 'Idempotency-Key': k202 });
    assert.equal(r202.status, 202);
    assert.deepEqual(r202.json, { ok: true, em_andamento: true, chave: k202 });
    await ate(() => eventosDe('s-migra').some((e) => e.nome === 'turno.inicio' && e.dados.pedido.texto === 'aceito depois'));
    // falhas HTTP injetadas no formato S-44
    for (const st of [401, 403, 404, 409, 413, 429, 503]) {
      await sim_('falha', { status: st, rota: '/api/v1/permissoes$', codigo: st === 503 ? 'no_desconectado' : undefined, pode_repetir: st === 503 });
      const f = await api('GET', '/api/v1/permissoes');
      assert.equal(f.status, st);
      assert.equal(f.json.ok, false);
      assert.equal(typeof f.json.erro.codigo, 'string');
      if (st === 429) assert.ok(f.headers['retry-after']);
      if (st === 503) assert.equal(f.json.erro.codigo, 'no_desconectado');
    }
    assert.equal((await api('GET', '/api/v1/permissoes')).status, 200, 'cada falha vale uma vez');
    await sim_('reiniciar');
  });

  test('C-24 / S-24 / S-35: pendentes completos e todos os retornos de permissao.responder (rev 4)', async () => {
    await sim_('reiniciar');
    const p = await sim_('permissao', { sessao: 's-login' });
    const pend = (await api('GET', '/api/v1/permissoes')).json.permissoes;
    const item = pend.find((x) => x.pedido === p.pedido);
    for (const k of ['pedido', 'sessao', 'no', 'turno', 'chamada', 'tipo_ferramenta', 'titulo', 'conteudo_cru', 'resumo', 'caminhos', 'fora_da_pasta', 'opcoes', 'vence_em', 'sinais_texto', 'mascarado']) assert.ok(k in item, k);
    assert.match(item.resumo, /^hmac-sha256:[A-Za-z0-9_-]{43}$/);
    assert.deepEqual(item.opcoes.map((o) => o.tipo), DEFS.tipo_opcao.enum);
    const resp = (corpo, k = chave()) => api('POST', `/api/v1/permissoes/${corpo.pedido || p.pedido}/responder`, { sessao: 's-login', turno: p.turno, resumo: p.resumo, opcao: 'allow_once', ...corpo }, { 'Idempotency-Key': k });
    const semResumo = await api('POST', `/api/v1/permissoes/${p.pedido}/responder`, { sessao: 's-login', turno: p.turno, opcao: 'allow_once' });
    assert.equal(semResumo.status, 400, 'resumo ausente → 400');
    const motivo = async (corpo) => {
      const r = await resp(corpo);
      assert.equal(r.status, 200);
      return r.json.situacao === 'sem_efeito' ? r.json.motivo : r.json.situacao;
    };
    assert.equal(await motivo({ resumo: `hmac-sha256:${'A'.repeat(43)}` }), 'resumo_diferente');
    assert.equal(await motivo({ sessao: 's-deps' }), 'sessao_diferente');
    assert.equal(await motivo({ turno: 't-outro' }), 'turno_diferente');
    assert.equal(await motivo({ opcao: 'opcao-inventada' }), 'opcao_invalida');
    await sim_('sem-efeito', { motivo: 'modo_aceita_edicoes_nao_permitido' });
    assert.equal(await motivo({}), 'modo_aceita_edicoes_nao_permitido');
    await sim_('politica', { politica: { permitir_sempre_proibido: true } });
    assert.equal(await motivo({ opcao: 'allow_always' }), 'permitir_sempre_proibido');
    // `quem` do corpo é ignorado: vem da autenticação
    assert.equal(await motivo({ quem: { pessoa: 'mallory', nome: 'Mallory' } }), 'aceita');
    const enc = eventosDe('s-login').find((e) => e.nome === 'permissao.encerrada' && e.dados.pedido === p.pedido);
    assert.equal(enc.dados.motivo, 'respondida');
    assert.deepEqual(enc.dados.quem, { pessoa: 'ana', nome: 'Ana' });
    assert.equal(enc.dados.tipo_opcao, 'permitir_uma_vez');
    assert.equal(await motivo({}), 'ja_respondida');
    assert.equal(await motivo({ pedido: 'p-nao-existe' }), 'nao_encontrado');
    // vencida
    const sv = (await sim_('cenario', { nome: 'abrir-sessao-teste' })).sessao;
    const pv = await sim_('permissao', { sessao: sv, opcoes: { vence_s: 0.3 } });
    await ate(() => eventosDe(sv).some((e) => e.nome === 'permissao.encerrada' && e.dados.motivo === 'vencida'), 3000);
    const rv = await api('POST', `/api/v1/permissoes/${pv.pedido}/responder`, { sessao: sv, turno: pv.turno, resumo: pv.resumo, opcao: 'allow_once' });
    assert.equal(rv.json.motivo, 'vencida');
    // turno_cancelado
    const st = (await sim_('cenario', { nome: 'abrir-sessao-teste' })).sessao;
    const pt = await sim_('permissao', { sessao: st });
    await api('POST', `/api/v1/sessoes/${st}/parar`, {}, { 'Idempotency-Key': chave() });
    const rt = await api('POST', `/api/v1/permissoes/${pt.pedido}/responder`, { sessao: st, turno: pt.turno, resumo: pt.resumo, opcao: 'allow_once' });
    assert.equal(rt.json.motivo, 'turno_cancelado');
    // sinais M-73, mascarado e fora_da_pasta chegam íntegros pela projeção
    const sm = (await sim_('cenario', { nome: 'abrir-sessao-teste' })).sessao;
    const oculto = 'x\u061C\u202E\u200B\u2060\u0085\u{E0001}';
    const pm = await sim_('permissao', { sessao: sm, opcoes: { titulo: `Apagar ${oculto}`, caminhos: [{ caminho: `/etc/${oculto}`, fora_da_pasta: true }], mascarado: true, sinais_texto: [{ campo: '/titulo', tipos: ['direcao', 'largura_zero', 'controle'] }] } });
    const pmItem = (await api('GET', '/api/v1/permissoes')).json.permissoes.find((x) => x.pedido === pm.pedido);
    assert.equal(pmItem.titulo, `Apagar ${oculto}`, 'texto não alterado (M-73)');
    assert.equal(pmItem.fora_da_pasta, true);
    assert.equal(pmItem.mascarado, true);
    assert.deepEqual(pmItem.sinais_texto, [{ campo: '/titulo', tipos: ['direcao', 'largura_zero', 'controle'] }]);
    const ordem = (await api('GET', '/api/v1/permissoes')).json.permissoes.map((x) => Date.parse(x.vence_em));
    assert.deepEqual(ordem, [...ordem].sort((a, b) => a - b), 'ordenadas por vencimento');
    await sim_('reiniciar');
  });

  // ---------------- C-21, S-42 ----------------
  test('C-21: SSE da sessão com id/event/data, Last-Event-ID sem buraco nem duplicata', async () => {
    await sim_('reiniciar');
    const f = await abrirFluxo('/api/v1/sessoes/s-login/fluxo', BEARER);
    assert.equal(f.status, 200);
    assert.ok(f.headers['content-type'].startsWith('text/event-stream'));
    assert.equal(f.headers['cache-control'], 'no-store');
    const total = eventosDe('s-login').length;
    await ate(() => f.eventos.length >= total);
    assert.match(f.bruto, /^id: g1:\d+\nevent: [a-z.]+\ndata: \{/);
    assert.match(f.bruto, /\n: conectado\n\n/);
    for (const ev of f.eventos) {
      const env = JSON.parse(ev.dados);
      assert.equal(`g1:${env.evento_id}`, ev.id);
      assert.equal(env.nome, ev.evento);
      assert.equal(env.sessao, 's-login');
    }
    f.fechar();
    const meioCursor = f.eventos[Math.floor(total / 2)].id;
    const meio = Number(meioCursor.replace(/^g1:/, ''));
    // CM-29: Last-Event-ID sem versão (`42`) devolve `event: reconectar` com `motivo: "ressincronizar"`.
    const semV = await abrirFluxo('/api/v1/sessoes/s-login/fluxo', { ...BEARER, 'Last-Event-ID': String(meio) });
    await ate(() => semV.fim || semV.eventos.length >= 1);
    assert.equal(semV.eventos[0].evento, 'reconectar');
    assert.equal(JSON.parse(semV.eventos[0].dados).motivo, 'ressincronizar');
    semV.fechar();
    const g = await abrirFluxo('/api/v1/sessoes/s-login/fluxo', { ...BEARER, 'Last-Event-ID': meioCursor });
    await sim_('evento', { sessao: 's-login', nome: 'aviso', dados: { tipo: 'teste', de: 'motor', texto: 'ao vivo' } });
    await ate(() => g.eventos.some((e) => e.evento === 'aviso' && JSON.parse(e.dados).dados.texto === 'ao vivo'));
    const ids = g.eventos.map((e) => Number(e.id.replace(/^g1:/, '')));
    assert.equal(ids[0], eventosDe('s-login').find((e) => e.evento_id > meio).evento_id, 'retoma logo depois do Last-Event-ID');
    assert.equal(new Set(ids).size, ids.length, 'sem duplicata');
    assert.deepEqual(ids, eventosDe('s-login').filter((e) => e.evento_id > meio).map((e) => e.evento_id), 'sem buraco');
    // ?desde_evento=g1:<n> também vale
    const q = await abrirFluxo(`/api/v1/sessoes/s-login/fluxo?desde_evento=g1:${ids.at(-1) - 1}`, BEARER);
    await ate(() => q.eventos.length >= 1);
    assert.equal(q.eventos[0].id, `g1:${ids.at(-1)}`);
    q.fechar();
    // event: reconectar (contrapressão S-42) antes de fechar
    await sim_('reconectar-sse', { sessao: 's-login' });
    await ate(() => g.fim);
    const rec = g.eventos.find((e) => e.evento === 'reconectar');
    assert.ok(rec, 'event: reconectar');
    assert.equal(JSON.parse(rec.dados).ultimo_evento_id, ids.at(-1));
    assert.equal((await abrirFluxo('/api/v1/sessoes/s-bia/fluxo', BEARER)).status, 403);
    assert.equal((await abrirFluxo('/api/v1/sessoes/s-login/fluxo')).status, 401);
  });

  test('C-21: fluxo global só com eventos de estado das próprias sessões e pareamento do criador', async () => {
    await sim_('reiniciar');
    const f = await abrirFluxo('/api/v1/fluxo', BEARER);
    assert.equal(f.status, 200);
    await sim_('permissao', { sessao: 's-login' });
    await sim_('evento', { sessao: 's-login', nome: 'aviso', dados: { tipo: 'x', de: 'motor', texto: 'não vai pro global' } });
    sim.mundo.criarSessao({ no: 'no-servidor-bia', dono: 'bia', agente: 'claude', perfil: 'pessoal', pasta: '/home/bia/outra', modo: { classe: 'pergunta_sempre' }, titulo: 'Outra da Bia' });
    const g = await api('POST', '/api/v1/nos/pareamento', {});
    await sim_('tentativa', { codigo: g.json.codigo });
    await sim_('conexao', { no: 'no-reserva', estado_conexao: 'conectado' });
    await ate(() => f.eventos.some((e) => e.evento === 'no.conexao'));
    const nomes = f.eventos.map((e) => e.evento);
    assert.ok(nomes.includes('permissao.pedida'));
    assert.ok(nomes.includes('sessao.estado'));
    assert.ok(nomes.includes('pareamento.aguardando_confirmacao'));
    assert.ok(!nomes.includes('aviso'), 'evento de conteúdo não vai para o fluxo global');
    assert.ok(!nomes.includes('ferramenta'));
    for (const e of f.eventos) {
      const env = JSON.parse(e.dados);
      if (env.sessao) assert.equal(sim.mundo.sessoes.get(env.sessao).dono, 'ana', 'só sessões de dono_sessao');
    }
    f.fechar();
  });

  test('W-21 / TW-9 (Node): Fluxo do portal retoma rajada de 100 com Last-Event-ID, em ordem e sem duplicata', async () => {
    await sim_('reiniciar');
    definirToken(sim.credenciais.token);
    const s = (await sim_('cenario', { nome: 'abrir-sessao-teste' })).sessao;
    let ultimo = sim.mundo.sessoes.get(s).ultimo_evento_id;
    const recebidos = [];
    const estados = [];
    const fluxo = new Fluxo({
      url: `${base}/api/v1/sessoes/${s}/fluxo`,
      ultimoId: () => ultimo,
      aoEvento: (nome, env) => {
        recebidos.push(env);
        if (env.evento_id > ultimo) ultimo = env.evento_id;
      },
      aoEstado: (st) => estados.push(st),
    }).iniciar();
    try {
      await ate(() => estados.includes('aberto'));
      const r = await sim_('cenario', { nome: 'rajada', sessao: s, total: 100, corte_em: 50, intervalo_ms: 5 });
      await ate(() => recebidos.filter((e) => e.turno === r.turno).length >= 100, 8000);
      assert.ok(estados.includes('reconectando'), 'houve queda e reconexão');
      const ids = recebidos.map((e) => e.evento_id);
      assert.equal(new Set(ids).size, ids.length, 'nenhuma duplicata entregue');
      assert.deepEqual(ids, [...ids].sort((a, b) => a - b), 'ordem exata');
      const textos = recebidos.filter((e) => e.turno === r.turno).map((e) => e.dados.texto);
      assert.deepEqual(textos, Array.from({ length: 100 }, (_, i) => `[${String(i + 1).padStart(3, '0')}]`));
      const reg = (await sim_('registro')).registro.filter((x) => x.caminho === `/api/v1/sessoes/${s}/fluxo`);
      assert.ok(reg.length >= 2, 'reconectou');
      assert.ok(reg.slice(1).every((x) => /^g1:\d+$/.test(x.last_event_id || '')), 'reconexão manda Last-Event-ID versionado (g1:<n>)');
      assert.equal(reg[0].autorizacao, 'bearer');
      // reconexão imediata em event: reconectar
      const antes = reg.length;
      const t0 = Date.now();
      await sim_('reconectar-sse', { sessao: s });
      let depois;
      do {
        await esperar(40);
        depois = (await sim_('registro')).registro.filter((x) => x.caminho === `/api/v1/sessoes/${s}/fluxo`);
      } while (depois.length <= antes && Date.now() - t0 < 1500);
      assert.ok(depois.length > antes, 'reconectou após event: reconectar');
      assert.ok(depois.at(-1).hora - t0 < 900, `reconecta já, sem esperar backoff (${depois.at(-1).hora - t0} ms)`);
    } finally {
      fluxo.parar();
      definirToken(null);
    }
  });

  test('W-14 (Node): Intencao reaproveita a chave após falha de rede e gera nova em nova intenção; 202 aceito', async () => {
    await sim_('reiniciar');
    definirToken(sim.credenciais.token);
    try {
      assert.match(novaChave(), RE_CHAVE);
      assert.notEqual(novaChave(), novaChave());
      await sim_('falha', { rede: true, rota: '/s-login/parar$' });
      const int = new Intencao();
      await assert.rejects(int.executar(`${base}/api/v1/sessoes/s-login/parar`, { metodo: 'POST', corpo: {} }), (e) => e instanceof ErroApi && e.rede === true);
      const r = await int.executar(`${base}/api/v1/sessoes/s-login/parar`, { metodo: 'POST', corpo: {} });
      assert.equal(r.status, 200);
      const nova = new Intencao();
      await nova.executar(`${base}/api/v1/sessoes/s-login/parar`, { metodo: 'POST', corpo: {} });
      const reg = (await sim_('registro')).registro.filter((x) => x.caminho === '/api/v1/sessoes/s-login/parar');
      assert.equal(reg.length, 3);
      assert.equal(reg[0].idempotency_key, reg[1].idempotency_key, 'retentativa usa a mesma chave');
      assert.notEqual(reg[2].idempotency_key, reg[1].idempotency_key, 'nova intenção, nova chave');
      assert.ok(reg.every((x) => RE_CHAVE.test(x.idempotency_key)));
      // 202
      await sim_('falha', { status: 202, rota: '/s-deps/fechar$' });
      const r202 = await new Intencao().executar(`${base}/api/v1/sessoes/s-deps/fechar`, { metodo: 'POST', corpo: {} });
      assert.equal(r202.status, 202);
      assert.equal(r202.dados.em_andamento, true);
      // 401 e 503 viram ErroApi com mensagem amigável
      await sim_('falha', { status: 503, codigo: 'no_desconectado', rota: '/s-login/mensagens$', pode_repetir: true });
      const e503 = await chamar(`${base}/api/v1/sessoes/s-login/mensagens`, { metodo: 'POST', corpo: { texto: 'x' } }).catch((e) => e);
      assert.equal(e503.status, 503);
      assert.equal(e503.codigo, 'no_desconectado');
      assert.match(mensagemAmigavel(e503), /texto foi mantido/);
      definirToken('token-errado');
      const e401 = await chamar(`${base}/api/v1/sessoes`).catch((e) => e);
      assert.equal(e401.status, 401);
    } finally {
      definirToken(null);
    }
  });

  test('TW-1..TW-16: rotas e cenários de controle usados pela suíte Playwright existem e respondem', async () => {
    await sim_('reiniciar');
    assert.ok(ROTAS_SIM_USADAS.length >= 12);
    assert.ok(CENARIOS_SIM_USADOS.length >= 6);
    for (const rota of ROTAS_SIM_USADAS) {
      const corpo = {
        reiniciar: {}, credenciais: {}, registro: {}, 'limpar-falhas': {}, falha: { status: 503, rota: '^/nunca$' }, evento: { sessao: 's-login', nome: 'aviso', dados: { tipo: 'x', de: 'motor', texto: 'oi' } },
        'cortar-sse': { sessao: 's-login' }, 'reconectar-sse': { sessao: 's-login' }, 'sem-efeito': { motivo: 'opcao_invalida' }, politica: { politica: {} },
        conexao: { no: 'no-reserva', estado_conexao: 'desconectado' }, permissao: { sessao: 's-login' }, tentativa: {}, cenario: { nome: 'abrir-sessao-teste' },
        'atraso-area': { ms: 0 },
      }[rota];
      assert.ok(corpo, `rota ${rota} sem corpo de teste`);
      if (rota === 'tentativa') await api('POST', '/api/v1/nos/pareamento', {});
      const r = await sim_(rota, corpo);
      assert.equal(r && r.ok, true, `/_sim/${rota}`);
    }
    await sim_('limpar-falhas');
    for (const nome of CENARIOS_SIM_USADOS) {
      const r = await sim_('cenario', { nome, sessao: 's-login' });
      assert.equal(r && r.ok, true, `cenário ${nome}`);
    }
    const desconhecido = await pedir('POST', '/_sim/cenario', { corpo: { nome: 'nao-existe' } });
    assert.equal(desconhecido.status, 404);
    await sim_('reiniciar', { cenario: 'vazio' });
    assert.equal((await api('GET', '/api/v1/sessoes')).json.sessoes.length, 0, 'cenário vazio (W-27)');
    assert.equal((await api('GET', '/api/v1/nos')).json.nos.length, 0);
    await sim_('reiniciar');
  });
});

// =====================================================================
// Rodada 003: regressões observadas na execução de TW-1..TW-16 no Chrome real
// =====================================================================

/** Troca setInterval/clearInterval por um relógio manual (loop do avatar). */
function relogioFalso() {
  const orig = { si: globalThis.setInterval, ci: globalThis.clearInterval };
  const ativos = new Map();
  let id = 0;
  globalThis.setInterval = (fn) => {
    ativos.set(++id, fn);
    return id;
  };
  globalThis.clearInterval = (n) => ativos.delete(n);
  return {
    ativos: () => ativos.size,
    rodar(n = 1) {
      for (let i = 0; i < n; i++) for (const fn of [...ativos.values()]) fn();
    },
    restaurar() {
      globalThis.setInterval = orig.si;
      globalThis.clearInterval = orig.ci;
    },
  };
}

/** IntersectionObserver controlado pelo teste. */
class IOFalso {
  constructor(cb) {
    this.cb = cb;
    this.alvos = new Set();
    IOFalso.instancias.push(this);
  }
  observe(t) {
    this.alvos.add(t);
  }
  unobserve(t) {
    this.alvos.delete(t);
  }
  disconnect() {
    this.alvos.clear();
  }
  disparar(alvos, visivel) {
    this.cb(alvos.map((target) => ({ target, isIntersecting: visivel })));
  }
}
IOFalso.instancias = [];
const MQ_REDUZIDO = { matches: false, addEventListener() {} };

describe('Rodada 003 · regressões do Chrome real (TW-1, TW-4, TW-6, TW-8, TW-13..TW-16)', () => {
  test('TW-1 / TW-4 / TW-6 / TW-15: renderFerramenta(null, …) monta trilha, diff e terminal sem TypeError', () => {
    const des = instalarDomFalso();
    try {
      const ctx = { sessao: 's-x' };
      const trilha = { dados: { chamada: 'c-ler', tipo: 'ler', titulo: 'Ler src/a.rs', estado: 'rodando', locais: [{ caminho: '/p/src/a.rs', linha: 3, fora_da_pasta: false }] }, env: {} };
      const diff = { dados: { chamada: 'c-ed', tipo: 'editar', titulo: 'Editar a.rs', estado: 'concluida', conteudo: [{ tipo: 'mudanca', mudanca: { caminho: '/p/a.rs', tipo: 'texto', linhas_postas: 1, linhas_tiradas: 1, trechos: [{ antigo_inicio: 1, antigo_linhas: 1, novo_inicio: 1, novo_linhas: 1, linhas: [{ op: 'tirada', texto: 'a', antiga: 1 }, { op: 'posta', texto: 'b', nova: 1 }] }] } }] }, env: {} };
      const term = { dados: { chamada: 'c-ex', tipo: 'executar', titulo: 'cargo test', estado: 'rodando', conteudo: [{ tipo: 'saida_comando', cauda: 'ok', total_bytes: 2, completa: true }] }, env: {} };
      for (const tipo of ['ler', 'buscar', 'pensar', 'baixar', 'mover', 'apagar', 'trocar_modo', 'outro']) {
        const el = renderFerramenta(null, { ...trilha, dados: { ...trilha.dados, tipo } }, ctx);
        assert.equal(el.tagName, 'DETAILS', `trilha ${tipo}`);
        assert.ok(el.classList.contains('trilha'));
        assert.equal(el.getAttribute('data-chamada'), 'c-ler');
        assert.ok(el.querySelector('summary'), 'summary com estado e título');
      }
      // 2ª passada reaproveita o <details> e preserva aberto/fechado
      const d1 = renderFerramenta(null, trilha, ctx);
      d1.open = true;
      const d2 = renderFerramenta(d1, { ...trilha, dados: { ...trilha.dados, estado: 'concluida' } }, ctx);
      assert.equal(d2, d1);
      assert.equal(d2.open, true);
      const ed = renderFerramenta(null, diff, ctx);
      assert.equal(ed.tagName, 'DIV');
      assert.ok(ed.classList.contains('bloco-fer') && !ed.classList.contains('terminal'));
      assert.equal(ed.querySelectorAll('div.dif-l').length, 2);
      assert.equal(renderFerramenta(ed, diff, ctx), ed, 'diff reaproveita o mesmo elemento');
      const tm = renderFerramenta(null, term, ctx);
      assert.equal(tm.tagName, 'DIV');
      assert.ok(tm.classList.contains('bloco-fer') && tm.classList.contains('terminal'));
      assert.ok(tm.querySelector('pre.saida'));
    } finally {
      des();
    }
  });

  test('#5815/#5826: CRLF e barra de progresso da saída de comando são linhas, sem nota nem alerta; sino e U+202E seguem marcados', () => {
    const des = instalarDomFalso();
    try {
      const ctx = { sessao: 's-x' };
      const term = (cauda, sinais) => ({
        dados: { chamada: 'c-crlf', tipo: 'executar', titulo: 'printf', estado: 'concluida', conteudo: [{ tipo: 'saida_comando', cauda, total_bytes: new TextEncoder().encode(cauda).length, completa: true }] },
        env: { sinais_texto: sinais },
      });
      const ctrl = [{ campo: '/conteudo/0/cauda', tipos: ['controle'] }];
      // Evento gravado antes da correção do motor ainda traz o alerta do CRLF.
      for (const sinais of [ctrl, []]) {
        const ok = renderFerramenta(null, term('a\r\nb\r\n', sinais), ctx);
        assert.equal(ok.querySelector('pre.saida').textContent, 'a\nb\n', '2 linhas, sem U+000D');
        assert.equal(ok.querySelector('div.perm-notas'), null, 'sem nota de invisível nem alerta do motor');
      }
      // Leo: barra de progresso (\r sozinho) vira linhas, mesmo com o alerta antigo gravado.
      for (const sinais of [ctrl, []]) {
        const so = renderFerramenta(null, term('10%\r20%\r\n', sinais), ctx);
        assert.equal(so.querySelector('pre.saida').textContent, '10%\n20%\n');
        assert.equal(so.querySelector('div.perm-notas'), null, 'sem nota nem alerta do motor');
      }
      const sino = renderFerramenta(null, term('sino\u0007\r\n', ctrl), ctx);
      assert.equal(sino.querySelector('pre.saida').textContent, 'sinoU+0007\n');
      const notasSino = sino.querySelector('div.perm-notas').textContent;
      assert.match(notasSino, /1 caractere invisível revelado/);
      assert.match(notasSino, /Alerta do motor: o campo \/conteudo\/0\/cauda/);
      const rlo = renderFerramenta(null, term('a\u202Eb\r\n', [{ campo: '/conteudo/0/cauda', tipos: ['direcao'] }]), ctx);
      assert.equal(rlo.querySelector('pre.saida').textContent, 'aU+202Eb\n');
      assert.match(rlo.querySelector('div.perm-notas').textContent, /Alerta do motor: o campo \/conteudo\/0\/cauda contém caractere de direção/);
      // Alerta de outro campo (título) segue mesmo com CRLF.
      const tit = renderFerramenta(null, { ...term('ok\r\n', [{ campo: '/titulo', tipos: ['controle'] }]), dados: { ...term('ok\r\n').dados, titulo: 'a\r\nb' } }, ctx);
      assert.match(tit.querySelector('div.perm-notas').textContent, /Alerta do motor: o campo \/titulo/);
    } finally {
      des();
    }
  });

  test('TW-15: Conversa hidrata 2.000 eventos do historico com 1 mensagem por turno e lote inicial enxuto', () => {
    const des = instalarDomFalso();
    const rel = relogioFalso();
    const m = new mundoMod.Mundo();
    try {
      assert.equal(LOTE_RENDER, 24, `lote inicial enxuto (rodada 004): ${LOTE_RENDER}`);
      const sl = m.criarSessao({ no: 'no-estacao', dono: 'ana', agente: 'claude', perfil: 'pessoal', pasta: '/home/ana/projetos/longa', modo: { classe: 'pergunta_sempre' }, titulo: 'Sessão longa' });
      m.historico(sl, 1997); // mesmo cálculo do cenário historico2000
      const evs = m.eventos.filter((e) => e.sessao === sl.sessao);
      assert.equal(evs.length, 2000, 'exatamente 2.000 eventos publicados');
      const porTurno = new Map();
      for (const e of evs.filter((x) => x.nome === 'mensagem.pedaco')) {
        if (!porTurno.has(e.turno)) porTurno.set(e.turno, new Set());
        porTurno.get(e.turno).add(e.dados.mensagem);
      }
      assert.ok(porTurno.size > 200);
      assert.ok([...porTurno.values()].every((s) => s.size === 1), 'identificador de mensagem estável por turno');
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa(sl.sessao, raiz, {});
      const t0 = performance.now();
      for (const e of evs) c.aplicar(e, false);
      c.renderInicial();
      const ms = performance.now() - t0;
      const turnos = evs.filter((e) => e.nome === 'turno.inicio').length;
      assert.equal(c.itens.filter((i) => i.tipo === 'prosa').length, turnos, 'um .turno-agente por turno (pedaços concatenados)');
      assert.ok(c.itens.filter((i) => i.tipo === 'prosa').every((i) => /^(Parte \d+ da resposta \d+\. )+$/.test(i.texto) && i.texto.split('Parte').length - 1 <= 6));
      assert.equal(c.lt.querySelectorAll('.turno-agente').length + c.lt.querySelectorAll('div.balao').length + c.lt.querySelectorAll('details.trilha').length + c.lt.querySelectorAll('div.divisor-turno').length, LOTE_RENDER, 'só o lote inicial montado');
      assert.equal(c.btAnteriores.hidden, false, '"Carregar mensagens anteriores" visível');
      assert.ok(Math.ceil(c.inicioRender / LOTE_RENDER) >= 2, 'múltiplos lotes antigos');
      let lotes = 0;
      while (c.inicioRender > 0 && lotes < 100) {
        c.renderAnteriores();
        lotes++;
      }
      assert.equal(c.inicioRender, 0);
      assert.equal(c.btAnteriores.hidden, true);
      assert.equal(c.lt.children.length, c.itens.length + 1, 'todos os itens + botão');
      c.fechar();
      raiz.remove();
      rel.rodar(2); // avatares desconectados saem do loop
      process.stdout.write(`# TW-15 (Node, DOM falso): hidratar 2.000 eventos + 1º lote = ${ms.toFixed(1)} ms; lotes antigos = ${lotes}\n`);
    } finally {
      m.reiniciar('vazio');
      rel.restaurar();
      des();
    }
  });

  test('TW-8 / W-24: streaming não recria a fila e a edição inline sobrevive a fila.mudou', () => {
    const des = instalarDomFalso();
    const rel = relogioFalso();
    try {
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-fila', raiz, {});
      let id = 0;
      const env = (nome, dados, extra = {}) => ({ evento_id: ++id, sessao: 's-fila', nome, dados, ...extra });
      const fila = (itens) => env('fila.mudou', { parada: false, itens });
      const i1 = { item: 'f1', posicao: 1, texto: 'segundo pedido' };
      const i2 = { item: 'f2', posicao: 2, texto: 'terceiro pedido' };
      c.aplicar(env('turno.inicio', { turno: 't1', origem: 'pessoa', pedido: { texto: 'tarefa demorada' } }, { turno: 't1' }), true);
      c.aplicar(fila([i1, i2]), true);
      c.descarregar();
      const ul0 = c.elFila.querySelector('ul.fila-lista');
      assert.equal(ul0.children.length, 2);
      // Editar o 1º item
      const li = ul0.children[0];
      li.querySelector('button[data-acao="editar"]').dispatch('click');
      const ta = li.querySelector('textarea');
      assert.ok(ta, 'textarea de edição');
      assert.equal(document.activeElement, ta, 'foco na edição');
      ta.value = 'segundo pedido edit';
      // 30 quadros de mensagem.pedaco sem mudança de fila: nada da fila é recriado
      for (let k = 0; k < 30; k++) {
        c.aplicar(env('mensagem.pedaco', { de: 'agente', texto: `etapa ${k}. `, mensagem: 'longa' }, { turno: 't1' }), true);
        c.descarregar();
      }
      assert.equal(c.elFila.querySelector('ul.fila-lista'), ul0, 'a lista da fila é a mesma (sem renderFila por pedaço)');
      assert.equal(ul0.children[0], li);
      assert.equal(li.querySelector('textarea'), ta);
      assert.equal(ta.value, 'segundo pedido edit');
      assert.equal(document.activeElement, ta);
      // a mesma fila de novo (fila.mudou idêntico) também não recria
      c.aplicar(fila([i1, i2]), true);
      c.descarregar();
      assert.equal(c.elFila.querySelector('ul.fila-lista'), ul0, 'fila.mudou sem mudança real não redesenha');
      // mudança real (entra um 3º item): redesenha, mas preserva a edição em andamento
      c.aplicar(fila([i1, i2, { item: 'f3', posicao: 3, texto: 'quarto pedido' }]), true);
      c.descarregar();
      const ul1 = c.elFila.querySelector('ul.fila-lista');
      assert.notEqual(ul1, ul0);
      assert.equal(ul1.children.length, 3);
      assert.equal(ul1.children[0], li, 'mesmo <li> em edição');
      assert.equal(li.querySelector('textarea'), ta, 'mesmo <textarea>');
      assert.equal(ta.value, 'segundo pedido edit', 'texto digitado preservado');
      assert.ok(ta.isConnected);
      assert.equal(document.activeElement, ta, 'foco devolvido ao textarea');
      assert.ok(li.querySelector('button[data-acao="salvar"]'));
      // item em edição saiu da fila: a edição termina
      c.aplicar(fila([{ ...i2, posicao: 1 }]), true);
      c.descarregar();
      assert.equal(c.edicao, null);
      assert.equal(c.elFila.querySelectorAll('textarea').length, 0);
      assert.equal(c.elFila.querySelectorAll('li.fila-item').length, 1);
      // assinatura: muda só com parada/itens
      assert.equal(assinaturaFila({ parada: false }, [i1]), assinaturaFila({ parada: false, motivo_espera: 'x' }, [{ ...i1 }]));
      assert.notEqual(assinaturaFila({ parada: false }, [i1]), assinaturaFila({ parada: true }, [i1]));
      assert.notEqual(assinaturaFila({ parada: false }, [i1]), assinaturaFila({ parada: false }, [{ ...i1, texto: 'outro' }]));
      c.fechar();
      raiz.remove();
      rel.rodar(2);
    } finally {
      rel.restaurar();
      des();
    }
  });

  test('Conversa: limiteAtual limpa ao trocar conta/modelo, iniciar turno ou voltar para rodando', () => {
    const des = instalarDomFalso();
    const rel = relogioFalso();
    try {
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-lim', raiz, {});
      let id = 0;
      const env = (nome, dados, extra = {}) => ({ evento_id: ++id, sessao: 's-lim', nome, dados, ...extra });
      const limEv = { perfil: 'c-antiga', tipo: 'limitado', volta_em: new Date(Date.now() + 86400e3).toISOString() };

      c.aplicar(env('turno.fim', { turno: 't1', motivo: 'fim' }, { turno: 't1' }), true);
      c.aplicar(env('limite', limEv), true);
      assert.ok(c.limiteAtual && c.limiteAtual.perfil === 'c-antiga', 'limite registrado');

      c.aplicar(env('troca', { de: { perfil: 'c-antiga', modelo: 'claude-opus-5-5' }, para: { perfil: 'c-nova', modelo: 'gemini-4-neon' }, motivo: 'limitado' }), true);
      assert.equal(c.limiteAtual, null, 'troca limpa limite antigo');

      c.aplicar(env('limite', limEv), true);
      assert.ok(c.limiteAtual);
      c.aplicar(env('turno.inicio', { turno: 't2', origem: 'colega', pedido: { texto: 'seguindo fila' } }, { turno: 't2' }), true);
      assert.equal(c.limiteAtual, null, 'turno.inicio limpa limite antigo');

      c.aplicar(env('limite', limEv), true);
      assert.ok(c.limiteAtual);
      c.aplicar(env('sessao.estado', { estado: 'rodando' }), true);
      assert.equal(c.limiteAtual, null, 'sessao.estado=rodando limpa limite antigo');

      c.aplicar(env('limite', limEv), true);
      assert.ok(c.limiteAtual);
      c.aplicar(env('sessao.info', { modelo: 'gemini-4-neon', quem_mudou: 'reserva' }), true);
      assert.equal(c.limiteAtual, null, 'troca de modelo em sessao.info limpa limite antigo');

      c.fechar();
      raiz.remove();
      rel.rodar(2);
    } finally {
      rel.restaurar();
      des();
    }
  });

  test('Fila da conversa: item 1 oculta Passar pra 1º e item >= 2 mostra Passar pra 1º + Enviar agora', () => {
    const des = instalarDomFalso();
    const rel = relogioFalso();
    try {
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-fila-botoes', raiz, {});
      let id = 0;
      const env = (nome, dados, extra = {}) => ({ evento_id: ++id, sessao: 's-fila-botoes', nome, dados, ...extra });
      c.aplicar(env('sessao.estado', { estado: 'rodando' }), true);
      c.aplicar(env('fila.mudou', {
        parada: false,
        itens: [
          { item: 'f1', posicao: 1, texto: 'primeiro da fila' },
          { item: 'f2', posicao: 2, texto: 'segundo da fila' },
        ],
      }), true);
      c.descarregar();
      const lis = c.elFila.querySelectorAll('li.fila-item');
      assert.equal(lis.length, 2);
      assert.equal(lis[0].querySelector('button[data-acao="subir-fila"]'), null, 'item 1 não mostra Passar pra 1º');
      assert.ok(lis[0].querySelector('button[data-acao="promover"]'), 'item 1 mostra Enviar agora');
      assert.ok(lis[1].querySelector('button[data-acao="subir-fila"]'), 'item 2 mostra Passar pra 1º');
      assert.ok(lis[1].querySelector('button[data-acao="promover"]'), 'item 2 mostra Enviar agora');
      c.fechar();
      raiz.remove();
      rel.rodar(2);
    } finally {
      rel.restaurar();
      des();
    }
  });

  test('Conversa: sessao.info entrar_ja com texto exibe balão no turno e ignora formato legado sem texto', () => {
    const des = instalarDomFalso();
    const rel = relogioFalso();
    try {
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-entrar-ja', raiz, {});
      let id = 0;
      const env = (nome, dados, extra = {}) => ({
        evento_id: ++id,
        sessao: 's-entrar-ja',
        nome,
        hora: '2026-12-30T14:00:00Z',
        dados,
        ...extra,
      });
      // Formato legado sem texto: não cria balão vazio.
      c.aplicar(env('sessao.info', { entrar_ja: { item: 'i-legado', turno: 't1', origem: 'colega' } }), true);
      c.descarregar();
      assert.equal(c.lt.querySelectorAll('.balao').length, 0, 'sem texto não cria balão');

      // Com texto (retorno injetado no turno): cria balão com selo de origem e selo "entrou no turno", sem duplicar pelo item.
      const ev = {
        entrar_ja: {
          item: 'i-ret-1',
          turno: 't1',
          origem: 'colega',
          texto: '[RETORNO de filha] ok',
        },
      };
      c.aplicar(env('sessao.info', ev), true);
      c.aplicar(env('sessao.info', ev), true);
      c.descarregar();
      const baloes = c.lt.querySelectorAll('.balao');
      assert.equal(baloes.length, 1, 'exibe 1 balão deduplicado por item');
      assert.ok(baloes[0].textContent.includes('[RETORNO de filha] ok'), baloes[0].textContent);
      assert.ok(baloes[0].textContent.includes('origem: colega'), baloes[0].textContent);
      assert.ok(baloes[0].textContent.includes('entrou no turno'), baloes[0].textContent);
      c.fechar();
      raiz.remove();
      rel.rodar(2);
    } finally {
      rel.restaurar();
      des();
    }
  });

  test('TW-14 / W-5: Escape no <dialog> fecha já (input search preenchido) e devolve o foco', () => {
    const des = instalarDomFalso();
    try {
      const origem = document.createElement('button');
      document.body.append(origem);
      origem.focus();
      let fechou = 0;
      const campo = document.createElement('input');
      campo.setAttribute('type', 'search');
      campo.value = 'login';
      const dlg = abrirDialogo({ titulo: 'Busca rápida', corpo: [campo], classe: 'busca', aoFechar: () => fechou++ });
      assert.ok(dlg.open && dlg.isConnected);
      campo.focus();
      assert.equal(document.activeElement, campo);
      // outras teclas, Escape já tratado por componente interno e composição IME: não fecha
      assert.equal(dlg.dispatch('keydown', { key: 'a', target: campo }).defaultPrevented, false);
      dlg.dispatch('keydown', { key: 'Escape', target: campo, defaultPrevented: true });
      dlg.dispatch('keydown', { key: 'Escape', target: campo, isComposing: true });
      assert.ok(dlg.open, 'continua aberto');
      // Escape com foco no search preenchido: preventDefault + close imediato
      const ev = dlg.dispatch('keydown', { key: 'Escape', target: campo });
      assert.equal(ev.defaultPrevented, true, 'preventDefault (o campo não consome o Escape)');
      assert.equal(dlg.open, false, 'diálogo fechado');
      assert.equal(dlg.isConnected, false, 'diálogo removido do DOM');
      assert.equal(fechou, 1);
      assert.equal(document.activeElement, origem, 'foco devolvido à origem');
    } finally {
      des();
    }
  });

  test('W-6 / TW-15: loop de 12 fps repinta só avatares visíveis; pausa com hidden, [hidden] e movimento reduzido', () => {
    const des = instalarDomFalso();
    const rel = relogioFalso();
    const antes = { io: globalThis.IntersectionObserver, mm: globalThis.matchMedia };
    globalThis.IntersectionObserver = IOFalso;
    globalThis.matchMedia = () => MQ_REDUZIDO;
    MQ_REDUZIDO.matches = false;
    const casulos = [];
    try {
      for (let i = 0; i < 120; i++) {
        const c = criarAvatar(`s-${i}`, i % 2 ? 'rodando' : 'livre', 'p');
        document.body.append(c);
        casulos.push(c);
      }
      const io = IOFalso.instancias.at(-1);
      assert.ok(io, 'IntersectionObserver compartilhado');
      assert.equal(IOFalso.instancias.length, 1, 'um único observador para todos');
      const cv = (c) => c.querySelector('canvas');
      assert.ok(casulos.every((c) => io.alvos.has(cv(c))), 'todo canvas observado');
      assert.ok(casulos.every((c) => cv(c).pinturas === 1), '1º quadro pintado na criação (TW-3)');
      assert.equal(estatisticasAvatares().loop, false, 'nenhum visível: loop parado');
      rel.rodar(3);
      assert.ok(casulos.every((c) => cv(c).pinturas === 1), 'sem visíveis, nada é repintado');
      // 4 entram em vista
      const vis = casulos.slice(0, 4);
      io.disparar(vis.map(cv), true);
      assert.equal(estatisticasAvatares().visiveis, 4);
      assert.equal(estatisticasAvatares().loop, true, 'loop liga com avatar visível');
      const conta = () => casulos.map((c) => cv(c).pinturas);
      let p0 = conta();
      rel.rodar(5);
      let p1 = conta();
      assert.deepEqual(p1.slice(0, 4).map((x, i) => x - p0[i]), [0, 5, 0, 5], 'só visíveis trabalhando repintados a cada tique (livre não anima)');
      assert.ok(p1.slice(4).every((x, i) => x === p0[i + 4]), '116 fora da tela: zero repinturas');
      // ancestral [hidden]
      const caixa = document.createElement('div');
      caixa.hidden = true;
      document.body.append(caixa);
      caixa.append(vis[1]);
      p0 = conta();
      rel.rodar(2);
      p1 = conta();
      assert.equal(p1[1] - p0[1], 0, '[hidden] não é repintado');
      assert.equal(p1[3] - p0[3], 2);
      // document.hidden pausa e desliga o loop
      document.hidden = true;
      p0 = conta();
      rel.rodar(2);
      assert.deepEqual(conta(), p0, 'aba oculta: nada é repintado');
      assert.equal(estatisticasAvatares().loop, false);
      document.hidden = false;
      repintarTodos();
      assert.equal(estatisticasAvatares().loop, true, 'volta ao ficar visível');
      // prefers-reduced-motion: reduce
      MQ_REDUZIDO.matches = true;
      p0 = conta();
      rel.rodar(3);
      assert.deepEqual(conta(), p0, 'movimento reduzido: quadro parado');
      assert.equal(estatisticasAvatares().loop, false);
      MQ_REDUZIDO.matches = false;
      repintarTodos();
      // troca de tema: fora da tela fica defasado e é repintado ao entrar em vista
      p0 = conta();
      repintarTodos();
      p1 = conta();
      assert.equal(p1[50], p0[50], 'fora da tela não é repintado na troca de tema');
      io.disparar([cv(casulos[50])], true);
      assert.equal(cv(casulos[50]).pinturas, p0[50] + 1, 'ao entrar em vista: repintado na hora (sem quadro em branco/defasado)');
      // todos saem de vista: loop para
      io.disparar(casulos.map(cv), false);
      rel.rodar(1);
      assert.equal(estatisticasAvatares().visiveis, 0);
      assert.equal(estatisticasAvatares().loop, false, 'sem visíveis o loop para');
      assert.equal(rel.ativos(), 0, 'nenhum intervalo ativo');
    } finally {
      for (const c of casulos) c.remove();
      MQ_REDUZIDO.matches = false;
      if (antes.io === undefined) delete globalThis.IntersectionObserver;
      else globalThis.IntersectionObserver = antes.io;
      if (antes.mm === undefined) delete globalThis.matchMedia;
      else globalThis.matchMedia = antes.mm;
      rel.restaurar();
      des();
    }
  });

  test('W-4 / W-10 / TW-1: .plano-faixa ≥ 40px em ≤ 720px ou ponteiro grosso, vencendo a regra base', () => {
    const regras = regrasCss(CSS);
    const base = regras.findIndex((r) => !r.media && r.seletor === '.plano-faixa');
    assert.ok(base >= 0);
    assert.match(regras[base].corpo, /min-height:\s*36px/);
    const movel = regras.findIndex((r, i) => i > base && /max-width:\s*720px\),\s*\(pointer:\s*coarse\)/.test(r.media || '') && r.seletor.split(',').map((x) => x.trim()).includes('.plano-faixa') && /min-height:\s*40px/.test(r.corpo));
    assert.ok(movel > base, 'regra de 40px depois da base, com a mesma especificidade');
    for (const r of regras.slice(movel + 1)) {
      if (r.seletor.split(',').map((x) => x.trim()).includes('.plano-faixa')) assert.doesNotMatch(r.corpo, /min-height/, 'nada depois desfaz os 40px');
    }
  });

  test('TW-13: compositor em grade com largura travada (auto-crescimento só vertical até 40vh)', () => {
    const regras = regrasCss(CSS);
    const de = (sel) => regras.filter((r) => !r.media && r.seletor === sel).map((r) => r.corpo).join(';');
    const ta = de('.comp-texto');
    for (const d of [/field-sizing:\s*content/, /width:\s*100%/, /min-width:\s*0/, /max-width:\s*100%/, /overflow-wrap:\s*break-word/, /max-height:\s*40vh/]) assert.match(ta, d);
    // rodada 004: anywhere + contain: inline-size travavam o Blink com 200.001 caracteres sem espaço
    assert.doesNotMatch(ta, /contain:\s*inline-size/);
    assert.doesNotMatch(ta, /overflow-wrap:\s*anywhere/);
    assert.doesNotMatch(ta, /\bflex:/, 'o campo é célula de grade, não item flex');
    for (const r of regras.filter((x) => x.seletor.split(',').map((s) => s.trim()).includes('.comp-texto'))) {
      assert.doesNotMatch(r.corpo, /contain:\s*inline-size|overflow-wrap:\s*anywhere/, `nada reintroduz o que travava (${r.media || 'base'})`);
    }
    const linha = de('.comp-linha');
    for (const d of [/display:\s*grid/, /grid-template-columns:\s*auto minmax\(0,\s*1fr\) auto;/, /min-width:\s*0/, /max-width:\s*100%/]) assert.match(linha, d);
    const parar = regras.find((r) => !r.media && /^\.comp-linha:has\(> \[data-acao="parar"\]:not\(\[hidden\]\)\)$/.test(r.seletor));
    assert.ok(parar, 'Parar visível ganha uma 4ª coluna');
    assert.match(parar.corpo, /grid-template-columns:\s*auto minmax\(0,\s*1fr\) auto auto/);
    assert.match(CSS, /\[hidden\]\s*\{\s*display:\s*none !important;\s*\}/, 'Parar oculto não ocupa coluna');
    // ordem dos filhos da linha bate com as colunas: anexar | campo | [parar] | enviar
    const des = instalarDomFalso();
    try {
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-grade', raiz, {});
      const filhos = raiz.querySelector('div.comp-linha').children;
      assert.deepEqual(filhos.map((e) => e.tagName === 'TEXTAREA' ? 'campo' : e.getAttribute('data-acao') || e.getAttribute('aria-label')), ['Anexar arquivo', 'campo', 'parar', 'enviar']);
      c.fechar();
      raiz.remove();
    } finally {
      des();
    }
    assert.match(de('.compositor'), /grid-template-columns:\s*minmax\(0,\s*1fr\)/);
    assert.match(de('.compositor'), /min-width:\s*0/);
    assert.match(de('.rodape'), /grid-template-columns:\s*minmax\(0,\s*1fr\)/);
    assert.match(de('.rodape'), /min-width:\s*0/);
  });

  test('TW-15 / W-5: itens da .linha-tempo sem content-visibility (rodada 004) e com folga para o anel de foco', () => {
    const regras = regrasCss(CSS);
    assert.ok(!regras.some((r) => /content-visibility/.test(r.corpo)), 'nenhum content-visibility no CSS (piorava a rolagem no Chrome)');
    const itens = regras.find((r) => !r.media && /^\.linha-tempo > :not\(\.lt-anteriores\)/.test(r.seletor));
    assert.ok(itens, 'regra dos itens da linha do tempo');
    assert.match(itens.corpo, /^\s*contain:\s*style;\s*$/, 'só contenção de estilo, leve');
    // folga ≥ 4px para o anel (2px + 2px) onde há foco na borda dos itens
    const turno = regras.find((r) => r.seletor === '.linha-tempo > .turno-agente');
    assert.match(turno.corpo, /padding:\s*4px/);
    assert.match(turno.corpo, /margin:\s*-4px/);
    assert.ok(regras.some((r) => r.seletor === '.linha-tempo > details.trilha' && /padding-top:\s*4px/.test(r.corpo)));
    assert.ok(regras.some((r) => r.seletor === '.linha-tempo > details.raciocinio' && /padding-top:\s*4px/.test(r.corpo) && /padding-right:\s*4px/.test(r.corpo)));
    assert.match(CSS, /:focus-visible\s*\{\s*outline:\s*2px solid var\(--foco\);\s*outline-offset:\s*2px;\s*\}/, 'W-5 intacto');
  });

  test('TW-4: roteiroPadrao com cadência confortável e turno bem abaixo do timeout', () => {
    const m = new mundoMod.Mundo();
    try {
      const agendados = [];
      const s = m.sessoes.get('s-login');
      m.agendar = (_s, passos) => agendados.push(...passos);
      m.roteiroPadrao(s, 't-x', 'Revise o login');
      const total = agendados.reduce((a, [ms]) => a + ms, 0);
      assert.ok(total <= 3000, `turno de ${total} ms`);
      const antes = m.eventos.length;
      const atrasos = [];
      for (const [ms, fn] of agendados) {
        const n = m.eventos.length;
        fn();
        const novo = m.eventos.slice(n);
        if (novo.some((e) => e.nome === 'mensagem.pedaco' && e.dados.de === 'agente' && e.dados.mensagem === 'm1')) atrasos.push(ms);
      }
      assert.ok(atrasos.length >= 4 && atrasos.every((ms) => ms >= 100), `pedaços do agente a cada ≥ 100 ms: ${atrasos}`);
      assert.ok(m.eventos.length > antes);
    } finally {
      m.reiniciar('vazio');
    }
  });

  test('TW-13 / TW-9 / TW-4 / TW-16: suíte Playwright com barreira, corte SSE só em TW-9 e contextos fechados em finally', async () => {
    const b = barreira();
    let liberadas = 0;
    const pedidos = [1, 2, 3].map(() => b.aguardar().then(() => liberadas++));
    await new Promise((r) => setTimeout(r, 20));
    assert.equal(b.presas(), 3);
    assert.equal(liberadas, 0, 'nada passa antes de liberar()');
    b.liberar();
    await Promise.all(pedidos);
    assert.equal(liberadas, 3);
    assert.equal(b.livre, true);
    const fonte = readFileSync(join(RAIZ, 'portal-testes', 'tw-playwright.mjs'), 'utf8');
    const caso = (id) => {
      const i = fonte.indexOf(`casos['${id}'] = async`);
      const j = fonte.indexOf("casos['", i + 10);
      return fonte.slice(i, j > 0 ? j : undefined);
    };
    assert.doesNotMatch(caso('TW-13'), /esperar\(1200\)/, 'TW-13 sem atraso fixo');
    assert.match(caso('TW-13'), /barreira\(\)/);
    assert.match(caso('TW-13'), /listas\.liberar\(\)/);
    const usos = [...fonte.matchAll(/aceitarCorteSse:\s*true/g)].length;
    assert.equal(usos, 1, 'opção de corte SSE usada uma única vez');
    assert.match(caso('TW-9'), /aceitarCorteSse:\s*true/);
    assert.match(fonte, /aceitarCorteSse = false/, 'padrão estrito nos demais casos');
    assert.match(fonte, /v\.contextos\.add\(ctx\)/);
    assert.match(fonte, /finally \{[\s\S]{0,200}await v\.encerrar\(\)/, 'executor fecha contextos residuais em finally');
    assert.match(caso('TW-4'), /MutationObserver/);
    assert.match(caso('TW-4'), /__viuProsaAtiva/);
  });
});

// =====================================================================
// Rodada 004: fechar TW-13, TW-14 e TW-15 no Chrome real
// =====================================================================

describe('Rodada 004 · TW-13, TW-14 e TW-15 (cache de avatar, foco na lista, hidratação paralela)', () => {
  test('W-6 / TW-15: quadro mestre em escala real (px×px) em cache copiado com drawImage, alpha: false e sem suavização', () => {
    const des = instalarDomFalso();
    const rel = relogioFalso();
    const antes = { io: globalThis.IntersectionObserver, mm: globalThis.matchMedia };
    globalThis.IntersectionObserver = IOFalso;
    globalThis.matchMedia = () => MQ_REDUZIDO;
    MQ_REDUZIDO.matches = false;
    const casulos = [];
    try {
      const e0 = estatisticasAvatares();
      // 120 avatares do mesmo agente, estado e tamanho (turnos de uma sessão): 1 desenho
      for (let i = 0; i < 120; i++) {
        const c = criarAvatar('r004-mesmo', 'rodando', 'p');
        document.body.append(c);
        casulos.push(c);
      }
      const e1 = estatisticasAvatares();
      assert.equal(e1.desenhosMestre - e0.desenhosMestre, 1, '120 avatares idênticos: retângulos desenhados uma única vez');
      const cv = (c) => c.querySelector('canvas');
      const mestre = cv(casulos[0]).copias[0].origem;
      assert.equal(mestre.tagName, 'CANVAS');
      assert.equal(mestre.width, cv(casulos[0]).width, 'mestre na escala real em pixels do canvas');
      assert.equal(mestre.height, cv(casulos[0]).height, 'mestre na escala real em pixels do canvas');
      assert.deepEqual(mestre.contextoOpcoes, { alpha: false }, 'mestre sem canal alpha');
      for (const c of casulos) {
        const k = cv(c);
        assert.equal(k.pinturas, 1, '1º quadro pintado na criação (W-6, sem quadro em branco)');
        assert.deepEqual(k.contextoOpcoes, { alpha: false }, 'avatar com getContext("2d", { alpha: false })');
        assert.equal(k._ctx.imageSmoothingEnabled, false, 'imageSmoothingEnabled = false');
        const cp = k.copias[0];
        assert.equal(cp.origem, mestre, 'todos copiam o mesmo mestre');
        assert.deepEqual([cp.x, cp.y, cp.w, cp.h, cp.suave], [0, 0, k.width, k.height, false], 'cópia 1:1 ao tamanho do canvas, pixelada');
      }
      // aparências, estados e tamanhos em pixels diferentes têm mestres próprios
      const outro = criarAvatar('r004-outro-id', 'rodando', 'p');
      const parado = criarAvatar('r004-mesmo', 'livre', 'p');
      const medio = criarAvatar('r004-mesmo', 'rodando', 'm');
      document.body.append(outro, parado, medio);
      casulos.push(outro, parado, medio);
      assert.notEqual(cv(outro).copias[0].origem, mestre, 'outra aparência, outro mestre');
      assert.notEqual(cv(parado).copias[0].origem, mestre, 'outro estado, outro mestre');
      assert.notEqual(cv(medio).copias[0].origem, mestre, 'outro tamanho em pixels, outro mestre nítido');
      assert.equal(cv(medio).copias[0].origem.width, cv(medio).width);
      // a fase da semente e o tamanho entram na chave: não há colisão
      const e2 = estatisticasAvatares();
      assert.equal(e2.desenhosMestre - e1.desenhosMestre, 3);

      // tique: N visíveis idênticos → 1 desenho do mestre por quadro
      const io = IOFalso.instancias.at(-1);
      const iguais = casulos.slice(0, 120);
      io.disparar(iguais.map(cv), true);
      const extras = estatisticasAvatares().visiveis - 120; // sobras de testes anteriores, se houver
      const d0 = estatisticasAvatares().desenhosMestre;
      const p0 = iguais.map((c) => cv(c).pinturas);
      rel.rodar(1);
      const d1 = estatisticasAvatares().desenhosMestre;
      assert.ok(d1 - d0 >= 1 && d1 - d0 <= 1 + Math.max(0, extras), `um desenho por aparência e quadro (${d1 - d0})`);
      assert.ok(iguais.every((c, i) => cv(c).pinturas === p0[i] + 1), 'cada visível recebeu a cópia do quadro novo');
      const m2 = cv(iguais[0]).copias.at(-1).origem;
      assert.equal(m2, mestre, 'quadro mudou: mesmo canvas mestre reaproveitado em lugar (zero vazamento GPU)');
      assert.ok(iguais.every((c) => cv(c).copias.at(-1).origem === m2));

      // troca de tema: mesmo canvas mestre redesenhado no tema escuro (desenhosMestre avança)
      const dTema0 = estatisticasAvatares().desenhosMestre;
      document.documentElement.setAttribute('data-tema', 'escuro');
      repintarTodos();
      const m3 = cv(iguais[0]).copias.at(-1).origem;
      assert.equal(m3, m2, 'tema escuro: reaproveita canvas mestre sem alocar novo');
      assert.ok(estatisticasAvatares().desenhosMestre > dTema0, 'tema escuro: redesenhou no mestre');
      document.documentElement.setAttribute('data-tema', 'claro');
      repintarTodos();
    } finally {
      for (const c of casulos) c.remove();
      const io = IOFalso.instancias.at(-1);
      if (io) io.disparar(casulos.map((c) => c.querySelector('canvas')), false);
      rel.rodar(1); // o loop para com este relógio, antes de restaurá-lo
      MQ_REDUZIDO.matches = false;
      document.documentElement.removeAttribute('data-tema');
      if (antes.io === undefined) delete globalThis.IntersectionObserver;
      else globalThis.IntersectionObserver = antes.io;
      if (antes.mm === undefined) delete globalThis.matchMedia;
      else globalThis.matchMedia = antes.mm;
      rel.restaurar();
      des();
    }
  });

  test('W-6 / GPU faxina: reanexar cartão em cache restaura width/height do canvas (sem quadrado preto)', () => {
    const des = instalarDomFalso();
    const rel = relogioFalso();
    const antes = { io: globalThis.IntersectionObserver, mm: globalThis.matchMedia, now: Date.now };
    let agoraMs = antes.now() + 10_000;
    Date.now = () => agoraMs;
    globalThis.IntersectionObserver = IOFalso;
    globalThis.matchMedia = () => MQ_REDUZIDO;
    MQ_REDUZIDO.matches = false;
    const ativos = [];
    try {
      const ancora = criarAvatar('chefe', 'rodando', 'p');
      const card = criarAvatar('dev-piloto-pixel', 'rodando', 'p');
      const faixa = document.createElement('div');
      const mini = criarAvatar('release', 'livre', 'xs', undefined, { animar: false, semSelo: true });
      faixa.append(mini);
      document.body.append(ancora, card, faixa);
      ativos.push(ancora, card, faixa);

      const cvCard = card.querySelector('canvas');
      const cvMini = mini.querySelector('canvas');
      const dimCard = cvCard.width;
      const dimMini = cvMini.width;
      assert.ok(dimCard >= 16 && dimMini >= 16, 'dimensões iniciais válidas');

      const io = IOFalso.instancias.at(-1);
      io.disparar([ancora.querySelector('canvas'), cvCard, cvMini], true);

      // Simula troca de aba/filtro: card e faixa saem do DOM enquanto o loop roda > 2 s
      card.remove();
      faixa.remove();
      agoraMs += 2600;
      rel.rodar(1);

      assert.equal(cvCard.width, 0, 'faxina liberou buffer GPU do avatar desconectado');
      assert.equal(cvCard.height, 0);
      assert.equal(cvMini.width, 0, 'faxina liberou buffer GPU do mini-avatar na faixa');
      assert.equal(cvMini.height, 0);

      // Volta para a aba: cartões em cache voltam ao DOM; definirEstadoAvatar e reviverAvataresEm restauram o canvas
      document.body.append(card, faixa);
      definirEstadoAvatar(card, 'rodando', { animar: true });
      reviverAvataresEm(faixa);

      assert.equal(cvCard.width, dimCard, 'definirEstadoAvatar restaurou width do canvas');
      assert.equal(cvCard.height, dimCard, 'definirEstadoAvatar restaurou height do canvas');
      const copiaCard = cvCard.copias.at(-1);
      assert.ok(copiaCard && copiaCard.w === dimCard && copiaCard.h === dimCard, 'drawImage desenhou com dimensões reais');

      assert.equal(cvMini.width, dimMini, 'reviverAvataresEm restaurou width do mini-avatar');
      assert.equal(cvMini.height, dimMini, 'reviverAvataresEm restaurou height do mini-avatar');
      const copiaMini = cvMini.copias.at(-1);
      assert.ok(copiaMini && copiaMini.w === dimMini && copiaMini.h === dimMini, 'mini-avatar redesenhado com dimensões reais');
    } finally {
      for (const el of ativos) el.remove();
      const io = IOFalso.instancias.at(-1);
      if (io) io.disparar([...io.alvos], false);
      rel.rodar(1);
      Date.now = antes.now;
      MQ_REDUZIDO.matches = false;
      if (antes.io === undefined) delete globalThis.IntersectionObserver;
      else globalThis.IntersectionObserver = antes.io;
      if (antes.mm === undefined) delete globalThis.matchMedia;
      else globalThis.matchMedia = antes.mm;
      rel.restaurar();
      des();
    }
  });

  test('W-6 / TW-15: entrar em vista na rolagem não pinta em rajada; geração defasada repinta; loop para sob [hidden]', () => {
    const des = instalarDomFalso();
    const rel = relogioFalso();
    const antes = { io: globalThis.IntersectionObserver, mm: globalThis.matchMedia };
    globalThis.IntersectionObserver = IOFalso;
    globalThis.matchMedia = () => MQ_REDUZIDO;
    MQ_REDUZIDO.matches = false;
    const casulos = [];
    try {
      // garante que nenhum avatar de outro teste esteja visível
      const io0 = IOFalso.instancias.at(-1);
      if (io0) io0.disparar([...io0.alvos], false);
      for (let i = 0; i < 60; i++) {
        const c = criarAvatar(`r004-rola-${i % 3}`, 'rodando', 'p');
        document.body.append(c);
        casulos.push(c);
      }
      const io = IOFalso.instancias.at(-1);
      const cv = (c) => c.querySelector('canvas');
      const conta = () => casulos.map((c) => cv(c).pinturas);
      // rolagem: 60 avatares já pintados nesta geração entram em vista de uma vez
      let p0 = conta();
      io.disparar(casulos.map(cv), true);
      assert.deepEqual(conta(), p0, 'callback do IntersectionObserver não repinta em rajada');
      assert.equal(estatisticasAvatares().loop, true, 'o tique normal assume');
      rel.rodar(1);
      assert.ok(conta().every((x, i) => x === p0[i] + 1), 'próximo tique atualiza os visíveis');
      // sai e volta sem mudar tema: ainda sem pintura síncrona
      io.disparar([cv(casulos[0])], false);
      p0 = conta();
      io.disparar([cv(casulos[0])], true);
      assert.equal(conta()[0], p0[0]);
      // troca de tema com o avatar fora de vista: ao voltar, repinta na hora (cache)
      io.disparar([cv(casulos[1])], false);
      repintarTodos();
      p0 = conta();
      io.disparar([cv(casulos[1])], true);
      assert.equal(conta()[1], p0[1] + 1, 'geração defasada: repintado já ao entrar em vista');
      // todos os visíveis sob ancestral [hidden]: o loop não gira em vão
      const caixa = document.createElement('div');
      caixa.hidden = true;
      document.body.append(caixa);
      for (const c of casulos) caixa.append(c);
      p0 = conta();
      rel.rodar(1);
      assert.deepEqual(conta(), p0, '[hidden]: nada repintado');
      assert.equal(estatisticasAvatares().loop, false, 'nenhum realmente visível: loop parado');
      // volta a aparecer: o IntersectionObserver religa o loop
      caixa.hidden = false;
      io.disparar([cv(casulos[2])], true);
      assert.equal(estatisticasAvatares().loop, true);
      caixa.remove();
    } finally {
      const io = IOFalso.instancias.at(-1);
      if (io) io.disparar(casulos.map((c) => c.querySelector('canvas')), false);
      for (const c of casulos) c.remove();
      rel.rodar(1);
      if (antes.io === undefined) delete globalThis.IntersectionObserver;
      else globalThis.IntersectionObserver = antes.io;
      if (antes.mm === undefined) delete globalThis.matchMedia;
      else globalThis.matchMedia = antes.mm;
      rel.restaurar();
      des();
    }
  });

  test('TW-14: VistaSessoes.render() não substitui os filhos nem perde o foco quando a ordem não muda', () => {
    const des = instalarDomFalso();
    try {
      limparEstado();
      const agora = Date.now();
      const sessao = (id, s) => ({ sessao: id, no: 'no-a', titulo: `Sessão ${id}`, agente: 'agente', pasta: `/p/${id}`, estado: 'livre', ultima_atividade: new Date(agora - s * 1000).toISOString() });
      for (const [id, s] of [['s-a', 1], ['s-b', 2], ['s-c', 3]]) estado.sessoes.set(id, sessao(id, s));
      estado.sessoesSituacao = 'ok';
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const vista = new VistaSessoes(raiz, { aoRecarregar() {}, aoNova() {} });
      vista.render();
      const ul = vista.lista;
      let trocas = 0;
      const orig = ul.replaceChildren.bind(ul);
      ul.replaceChildren = (...n) => {
        trocas++;
        return orig(...n);
      };
      const lis = [...ul.children];
      assert.equal(lis.length, 3);
      const cartaoB = ul.querySelector('button[data-sessao="s-b"]');
      cartaoB.focus();
      assert.equal(document.activeElement, cartaoB);
      // re-render agendado (setTimeout 50) com a mesma ordem: estado muda, nós ficam
      estado.sessoes.set('s-b', { ...estado.sessoes.get('s-b'), estado: 'rodando' });
      for (let i = 0; i < 3; i++) vista.render();
      assert.equal(trocas, 0, 'replaceChildren não é chamado com os mesmos <li> na mesma ordem');
      assert.deepEqual([...ul.children], lis, 'mesmos <li>, mesma ordem');
      assert.equal(document.activeElement, cartaoB, 'foco preservado no cartão');
      assert.match(cartaoB.getAttribute('aria-label'), /s-b|Sessão s-b/);
      // ordem mudou (s-c teve atividade): a lista é refeita
      estado.sessoes.set('s-c', { ...estado.sessoes.get('s-c'), ultima_atividade: new Date(agora).toISOString() });
      vista.render();
      assert.equal(trocas, 1, 'ordem diferente: replaceChildren');
      assert.deepEqual([...ul.children].map((li) => li.firstChild.getAttribute('data-sessao')), ['s-c', 's-a', 's-b']);
      // sessão nova (tamanho mudou) também refaz
      estado.sessoes.set('s-d', sessao('s-d', 9));
      vista.render();
      assert.equal(trocas, 2);
      assert.equal(ul.children.length, 4);
      // auxiliar
      assert.equal(mesmosFilhos(ul, [...ul.childNodes]), true);
      assert.equal(mesmosFilhos(ul, [...ul.childNodes].reverse()), false);
      assert.equal(mesmosFilhos(ul, [...ul.childNodes].slice(1)), false);
      raiz.remove();
    } finally {
      limparEstado();
      des();
    }
  });

  test('TW-14: fallback de foco devolve o cartão atual da sessão quando a origem saiu da árvore', () => {
    const des = instalarDomFalso();
    try {
      const ul = document.createElement('ul');
      document.body.append(ul);
      const novo = (id) => {
        const b = document.createElement('button');
        b.className = 'cartao cartao-sessao';
        b.setAttribute('data-sessao', id);
        const li = document.createElement('li');
        li.append(b);
        ul.append(li);
        return b;
      };
      const atualA = novo('s-a');
      novo('s-b');
      // origem desconectada (cartão antigo ou resultado da busca já fechada)
      const velho = document.createElement('button');
      velho.setAttribute('data-sessao', 's-a');
      assert.equal(velho.isConnected, false);
      assert.equal(cartaoDaOrigem(velho), atualA, 'cartão correspondente na lista');
      const dentro = document.createElement('span');
      velho.append(dentro);
      assert.equal(cartaoDaOrigem(dentro), atualA, 'origem dentro de um elemento com data-sessao');
      // sem sessão ou sessão sem cartão: nenhum alvo (foco não vai para lugar errado)
      assert.equal(cartaoDaOrigem(document.createElement('button')), null);
      const fantasma = document.createElement('button');
      fantasma.setAttribute('data-sessao', 's-zz');
      assert.equal(cartaoDaOrigem(fantasma), null);
      // identificador hostil não vira seletor (compara o atributo)
      const hostil = document.createElement('button');
      hostil.setAttribute('data-sessao', '"], .cartao-sessao, [x="');
      assert.equal(cartaoDaOrigem(hostil), null);
      assert.equal(cartaoDaOrigem(null), null);
      // main.js usa o fallback em fecharSessao
      const main = readFileSync(join(WEB, 'ativos', 'js', 'main.js'), 'utf8');
      assert.match(main, /origemConversa\.isConnected \? origemConversa : cartaoDaOrigem\(origemConversa\)/);
    } finally {
      des();
    }
  });

  test('TW-15: abrir() pede retrato e 1ª página em paralelo (limite 2500), sem agendar quadro na hidratação', async () => {
    const des = instalarDomFalso();
    const rel = relogioFalso();
    const m = new mundoMod.Mundo();
    const orig = { sessao: api.sessao, eventos: api.eventos };
    try {
      assert.equal(LIMITE_PAGINA, 2500);
      assert.ok(LIMITE_PAGINA >= 1 && LIMITE_PAGINA <= 5000, 'dentro de C-20 (1..5000)');
      const sl = m.criarSessao({ no: 'no-estacao', dono: 'ana', agente: 'claude', perfil: 'pessoal', pasta: '/home/ana/projetos/longa', modo: { classe: 'pergunta_sempre' }, titulo: 'Sessão longa' });
      m.historico(sl, 1997);
      const evs = m.eventos.filter((e) => e.sessao === sl.sessao);
      assert.equal(evs.length, 2000);
      const chamadas = [];
      const pendentes = {};
      api.sessao = (s) => {
        chamadas.push(['sessao', s]);
        return new Promise((ok) => (pendentes.sessao = () => ok({ dados: { sessao: s, titulo: 'Sessão longa', estado: 'livre', no: 'no-estacao' } })));
      };
      api.eventos = (s, desde, limite) => {
        chamadas.push(['eventos', s, desde, limite]);
        const lote = evs.filter((e) => e.evento_id > desde).slice(0, limite);
        return new Promise((ok) => (pendentes[`eventos:${desde}`] = () => ok({ dados: { ok: true, eventos: lote, mais: false, ultimo_evento_id: lote.at(-1).evento_id } })));
      };
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa(sl.sessao, raiz, {});
      let fluxos = 0;
      c.iniciarFluxo = () => fluxos++;
      let agendados = 0;
      const agendar = c.agendar.bind(c);
      c.agendar = () => {
        agendados++;
        return agendar();
      };
      const p = c.abrir();
      await Promise.resolve();
      assert.deepEqual(chamadas, [['sessao', sl.sessao], ['eventos', sl.sessao, 0, 2500]], 'as duas idas saem antes de qualquer resposta');
      assert.ok(c.lt.getAttribute('aria-busy') === 'true', 'esqueleto enquanto carrega');
      // a 1ª página chega antes do retrato: nada é aplicado fora de ordem
      pendentes['eventos:0']();
      await new Promise((r) => setImmediate(r));
      assert.equal(c.itens.length, 0, 'espera o retrato antes de aplicar');
      pendentes.sessao();
      await p;
      assert.equal(chamadas.length, 2, '2.000 eventos numa página só: sem 3ª ida');
      assert.equal(agendados, 0, 'aplicar(env, false) e encerrarCursores na hidratação não agendam quadro');
      assert.equal(c.lt.hasAttribute('aria-busy'), false);
      assert.equal(fluxos, 0, 'rodada 005: o SSE não abre na mesma tarefa da hidratação');
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(fluxos, 1, 'SSE começa depois da hidratação, no quadro seguinte');
      const montados = c.lt.querySelectorAll('.turno-agente').length + c.lt.querySelectorAll('div.balao').length + c.lt.querySelectorAll('details.trilha').length + c.lt.querySelectorAll('div.divisor-turno').length;
      assert.equal(montados, 24, 'lote inicial de 24 itens');
      assert.equal(c.btAnteriores.hidden, false, '"Carregar mensagens anteriores" no topo');
      const fechados = new Set(evs.filter((e) => e.nome === 'turno.fim').map((e) => e.turno));
      const prosas = c.itens.filter((i) => i.tipo === 'prosa');
      assert.ok(fechados.size > 200);
      assert.ok(prosas.filter((i) => fechados.has(i.turno)).every((i) => i.ativo === false), 'cursores de turnos com turno.fim encerrados mesmo sem agendar');
      // ao vivo, encerrarCursores continua agendando
      c.agendado = false;
      c.aplicar({ evento_id: evs.at(-1).evento_id + 1, sessao: sl.sessao, nome: 'turno.inicio', turno: 't-vivo', dados: { turno: 't-vivo', origem: 'pessoa', pedido: { texto: 'oi' } } }, true);
      c.aplicar({ evento_id: evs.at(-1).evento_id + 2, sessao: sl.sessao, nome: 'mensagem.pedaco', turno: 't-vivo', dados: { de: 'agente', texto: 'olá', mensagem: 'mv' } }, true);
      c.descarregar();
      const antesVivo = agendados;
      c.aplicar({ evento_id: evs.at(-1).evento_id + 3, sessao: sl.sessao, nome: 'turno.fim', turno: 't-vivo', dados: { turno: 't-vivo', motivo: 'concluido' } }, true);
      assert.ok(agendados > antesVivo, 'turno.fim ao vivo agenda o quadro');
      c.fechar();
      raiz.remove();
      rel.rodar(2);
    } finally {
      api.sessao = orig.sessao;
      api.eventos = orig.eventos;
      m.reiniciar('vazio');
      rel.restaurar();
      des();
    }
  });

  test('TW-15: abrir() pagina além da 1ª página e o erro do retrato tem precedência', async () => {
    const des = instalarDomFalso();
    const orig = { sessao: api.sessao, eventos: api.eventos };
    try {
      const chamadas = [];
      const env = (id) => ({ evento_id: id, sessao: 's-pag', nome: 'aviso', hora: '2026-11-27T10:00:00Z', dados: { tipo: 't', texto: `aviso ${id}` } });
      api.sessao = async () => ({ dados: { sessao: 's-pag', estado: 'livre' } });
      api.eventos = async (_s, desde, limite) => {
        chamadas.push([desde, limite]);
        if (desde === 0) return { dados: { eventos: [env(1), env(2)], mais: true } };
        return { dados: { eventos: [env(3)], mais: false } };
      };
      let raiz = document.createElement('section');
      document.body.append(raiz);
      let c = new Conversa('s-pag', raiz, {});
      c.iniciarFluxo = () => {};
      await c.abrir();
      assert.deepEqual(chamadas, [[0, 2500], [2, 2500]], 'segue desde o último evento_id enquanto houver mais');
      assert.equal(c.itens.length, 3);
      c.fechar();
      raiz.remove();
      // retrato 404 e eventos 503: mostra o 404 (sessão não encontrada), qualquer que seja a ordem de chegada
      api.sessao = () => new Promise((_, falha) => setTimeout(() => falha(new ErroApi(404, { codigo: 'recurso.sessao_nao_encontrada', mensagem: 'Sessão não encontrada.' })), 5));
      api.eventos = async () => {
        throw new ErroApi(503, { codigo: 'servidor.indisponivel', mensagem: 'Indisponível.' });
      };
      raiz = document.createElement('section');
      document.body.append(raiz);
      c = new Conversa('s-pag', raiz, {});
      c.iniciarFluxo = () => assert.fail('sem fluxo após erro');
      await c.abrir();
      const erro = c.lt.querySelector('div.bloco-erro');
      assert.ok(erro, 'bloco de erro na linha do tempo');
      assert.match(erro.textContent, /HTTP 404/);
      assert.equal(c.lt.hasAttribute('aria-busy'), false);
      c.fechar();
      raiz.remove();
    } finally {
      api.sessao = orig.sessao;
      api.eventos = orig.eventos;
      des();
    }
  });

  test('TW-15: aoRolar coalesce a medição de rolagem num quadro (sem leitura de scrollHeight no evento)', async () => {
    const des = instalarDomFalso();
    try {
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-rola', raiz, {});
      let leituras = 0;
      c.distanciaDoFim = () => {
        leituras++;
        return 500;
      };
      c.autoEm = 0;
      c.noFim = true;
      for (let i = 0; i < 20; i++) c.lt.dispatch('scroll');
      assert.equal(leituras, 0, 'nenhuma leitura síncrona no evento scroll');
      await new Promise((r) => setTimeout(r, 40));
      assert.equal(leituras, 1, '20 eventos scroll → 1 medição no quadro');
      assert.equal(c.noFim, false, 'longe do fim: deixa de seguir o fim');
      // medição pendente é feita antes de decidir a rolagem automática
      c.noFim = true;
      c.lt.dispatch('scroll');
      c.sujos.add({ tipo: 'nota', texto: 'nova', el: null });
      c.descarregar();
      assert.equal(leituras, 2, 'descarregar mede a rolagem pendente');
      assert.equal(c.noFim, false);
      assert.equal(c.btNovas.hidden, false, 'mostra "Novas mensagens" em vez de puxar ao fim');
      await new Promise((r) => setTimeout(r, 40));
      c.fechar();
      raiz.remove();
    } finally {
      des();
    }
  });
});

describe('Rodada 005 · TW-15 (formatadores em cache, divisor preguiçoso, SSE após a 1ª pintura, pausa na rolagem)', () => {
  test('TW-15: milhar/horaCurta/dataHora/tempoRelativo usam formatadores Intl do módulo (zero construções por chamada)', () => {
    assert.ok(util.FMT_NUMERO instanceof Intl.NumberFormat);
    for (const f of [util.FMT_DATA, util.FMT_HORA, util.FMT_DATA_HORA]) assert.ok(f instanceof Intl.DateTimeFormat);
    const horas = ['2026-01-05T03:07:00Z', '2026-11-27T23:59:30Z', '1999-12-31T12:00:00.000Z'];
    const numeros = [0, 7, 999, 1000, 18200, 1234567.6, -5e9];
    // referência: o comportamento anterior (toLocale*String), calculada antes do bloqueio
    const ref = {
      milhar: numeros.map((n) => Math.round(n).toLocaleString('pt-BR')),
      hora: horas.map((x) => new Date(Date.parse(x)).toLocaleTimeString('pt-BR', { hour: '2-digit', minute: '2-digit' })),
      dataHora: horas.map((x) => new Date(Date.parse(x)).toLocaleString('pt-BR', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' })),
      data: horas.map((x) => new Date(Date.parse(x)).toLocaleDateString('pt-BR')),
    };
    const orig = {
      nf: Intl.NumberFormat, df: Intl.DateTimeFormat,
      nl: Number.prototype.toLocaleString, dl: Date.prototype.toLocaleString,
      dt: Date.prototype.toLocaleTimeString, dd: Date.prototype.toLocaleDateString,
    };
    let construcoes = 0;
    const proibido = () => {
      throw new Error('toLocale*String chamado: formatador não está em cache');
    };
    try {
      Intl.NumberFormat = function (...a) {
        construcoes++;
        return new orig.nf(...a);
      };
      Intl.DateTimeFormat = function (...a) {
        construcoes++;
        return new orig.df(...a);
      };
      Number.prototype.toLocaleString = proibido;
      Date.prototype.toLocaleString = proibido;
      Date.prototype.toLocaleTimeString = proibido;
      Date.prototype.toLocaleDateString = proibido;
      for (let rodada = 0; rodada < 200; rodada++) {
        assert.deepEqual(numeros.map(util.milhar), ref.milhar);
        assert.deepEqual(horas.map(util.horaCurta), ref.hora);
        assert.deepEqual(horas.map(util.dataHora), ref.dataHora);
        const agora = Date.parse('2030-01-01T00:00:00Z');
        assert.deepEqual(horas.map((x) => util.tempoRelativo(x, agora)), ref.data, '> 30 dias: data curta');
      }
      assert.equal(construcoes, 0, '0 formatadores Intl construídos em 5.600 chamadas');
      assert.equal(util.milhar(NaN), '');
      assert.equal(util.horaCurta('não é data'), '');
      assert.equal(util.dataHora(undefined), '');
      assert.equal(util.tempoRelativo(new Date(Date.now() - 5000).toISOString()), 'agora');
    } finally {
      Intl.NumberFormat = orig.nf;
      Intl.DateTimeFormat = orig.df;
      Number.prototype.toLocaleString = orig.nl;
      Date.prototype.toLocaleString = orig.dl;
      Date.prototype.toLocaleTimeString = orig.dt;
      Date.prototype.toLocaleDateString = orig.dd;
    }
  });

  test('TW-15: divisor de turno.fim guarda { motivo, tokens } e só formata em montarItem (lote visível e sob demanda)', () => {
    assert.equal(textoDivisor('fim', 18200), 'Turno concluído · 18 mil tokens');
    assert.equal(textoDivisor('cancelado', null), 'Turno cancelado');
    assert.equal(textoDivisor('desconhecido', 5), 'Fim do turno · 5 tokens');
    assert.equal(textoDivisor('__proto__', undefined), 'Fim do turno', 'chave herdada não vira rótulo');
    assert.equal(textoDivisor(undefined, Infinity), 'Fim do turno');
    const des = instalarDomFalso();
    const rel = relogioFalso();
    const m = new mundoMod.Mundo();
    const fmt = util.FMT_NUMERO.format;
    let formatacoes = 0;
    try {
      const sl = m.criarSessao({ no: 'no-estacao', dono: 'ana', agente: 'claude', perfil: 'pessoal', pasta: '/home/ana/projetos/longa', modo: { classe: 'pergunta_sempre' }, titulo: 'Sessão longa' });
      m.historico(sl, 1997);
      const evs = m.eventos.filter((e) => e.sessao === sl.sessao);
      assert.equal(evs.length, 2000);
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa(sl.sessao, raiz, {});
      // format é getter no protótipo: espião como propriedade própria da instância
      Object.defineProperty(util.FMT_NUMERO, 'format', {
        configurable: true,
        value: (n) => {
          formatacoes++;
          return fmt(n);
        },
      });
      for (const e of evs) c.aplicar(e, false);
      assert.equal(formatacoes, 0, 'hidratação de 2.000 eventos: zero milhar()');
      const divisores = c.itens.filter((i) => i.tipo === 'divisor');
      assert.equal(divisores.length, evs.filter((e) => e.nome === 'turno.fim').length);
      assert.ok(divisores.length > 200, `~220 divisores (${divisores.length})`);
      assert.ok(divisores.every((i) => !('texto' in i) && 'motivo' in i && 'tokens' in i), 'só dados brutos no item');
      c.renderInicial();
      const montados = divisores.filter((i) => i.el);
      assert.ok(montados.length >= 1 && montados.length <= LOTE_RENDER, 'só os divisores do lote inicial montados');
      assert.ok(divisores.filter((i) => !i.el).every((i) => !('texto' in i)), 'divisores fora do DOM continuam sem texto');
      // texto idêntico à fórmula do fim de turno (: tokens arredondados)
      const antigo = (e) => {
        const tk = e.dados.tokens && Number.isFinite(e.dados.tokens.total) ? e.dados.tokens.total : null;
        return `${util.ROTULO_FIM[e.dados.motivo] || 'Fim do turno'}${tk !== null ? ` · ${util.tokensResumo(tk)} tokens` : ''}`;
      };
      const fins = evs.filter((e) => e.nome === 'turno.fim');
      for (const i of montados) {
        const idx = divisores.indexOf(i);
        assert.equal(i.el.textContent, antigo(fins[idx]));
        assert.match(i.el.textContent, /tokens$/);
      }
      // sob demanda: um lote antigo formata exatamente os divisores dele
      const antesInicio = c.inicioRender;
      formatacoes = 0;
      c.renderAnteriores();
      const doLote = c.itens.slice(c.inicioRender, antesInicio).filter((i) => i.tipo === 'divisor' && Number.isFinite(i.tokens)).length;
      assert.ok(doLote > 0);
      assert.equal(formatacoes, doLote, 'milhar() só para os divisores do lote montado');
      // ao vivo: o divisor aparece com o texto formatado no quadro
      const ultimo = evs.at(-1).evento_id;
      c.aplicar({ evento_id: ultimo + 1, sessao: sl.sessao, nome: 'turno.inicio', turno: 't-v5', dados: { turno: 't-v5', origem: 'pessoa', pedido: { texto: 'oi' } } }, true);
      c.aplicar({ evento_id: ultimo + 2, sessao: sl.sessao, nome: 'turno.fim', turno: 't-v5', dados: { turno: 't-v5', motivo: 'limite_de_tokens', tokens: { total: 1234567 } } }, true);
      c.descarregar();
      const vivo = c.itens.at(-1);
      assert.equal(vivo.tipo, 'divisor');
      assert.equal(vivo.el.textContent, 'Parou no limite de tokens · 1,2 mi tokens');
      assert.equal(c.lt.lastChild, vivo.el);
      c.fechar();
      raiz.remove();
      rel.rodar(2);
    } finally {
      delete util.FMT_NUMERO.format;
      m.reiniciar('vazio');
      rel.restaurar();
      des();
    }
  });

  test('TW-15: abrir() desenha cabeçalho e fila uma vez só e abre o SSE depois da 1ª pintura', async () => {
    const des = instalarDomFalso();
    const orig = { sessao: api.sessao, eventos: api.eventos };
    try {
      assert.ok(FLUXO_RESERVA_MS >= 100 && FLUXO_RESERVA_MS <= 1000);
      const env = (id, nome, dados, turno) => ({ evento_id: id, sessao: 's-r5', nome, turno, hora: '2026-11-27T10:00:00Z', dados });
      const lista = [
        env(1, 'turno.inicio', { turno: 't1', origem: 'pessoa', pedido: { texto: 'olá' } }, 't1'),
        env(2, 'mensagem.pedaco', { de: 'agente', texto: 'resposta', mensagem: 'm1' }, 't1'),
        env(3, 'turno.fim', { turno: 't1', motivo: 'fim', tokens: { total: 4200 } }, 't1'),
      ];
      api.sessao = async () => ({ dados: { sessao: 's-r5', titulo: 'R5', estado: 'livre', no: 'no-estacao', fila: { itens: [] } } });
      api.eventos = async () => ({ dados: { eventos: lista, mais: false } });
      const abrirCom = async () => {
        const raiz = document.createElement('section');
        document.body.append(raiz);
        const c = new Conversa('s-r5', raiz, {});
        const conta = { cab: 0, fila: 0, fluxo: [] };
        const cab = c.atualizarCabecalho.bind(c);
        const fila = c.renderFila.bind(c);
        c.atualizarCabecalho = (...a) => {
          conta.cab++;
          return cab(...a);
        };
        c.renderFila = (...a) => {
          conta.fila++;
          return fila(...a);
        };
        c.iniciarFluxo = () => conta.fluxo.push({
          ocupado: c.lt.hasAttribute('aria-busy'),
          divisor: c.lt.querySelector('div.divisor-turno') ? c.lt.querySelector('div.divisor-turno').textContent : null,
        });
        return { c, raiz, conta };
      };
      let { c, raiz, conta } = await abrirCom();
      await c.abrir();
      assert.equal(conta.cab, 1, 'atualizarCabecalho uma vez (em renderInicial)');
      assert.equal(conta.fila, 1, 'renderFila uma vez (em renderInicial)');
      assert.equal(c.info.titulo, 'R5', 'o retrato foi aplicado ao estado');
      assert.equal(conta.fluxo.length, 0, 'SSE não abre na tarefa da hidratação');
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(conta.fluxo.length, 1, 'SSE aberto no quadro seguinte à 1ª pintura');
      assert.deepEqual(conta.fluxo[0], { ocupado: false, divisor: 'Turno concluído · 4,2 mil tokens' }, 'conteúdo já montado quando o SSE abre');
      await new Promise((r) => setTimeout(r, FLUXO_RESERVA_MS + 50));
      assert.equal(conta.fluxo.length, 1, 'a reserva da aba oculta não abre um 2º fluxo');
      c.fechar();
      raiz.remove();
      // fechada antes do quadro: nenhum fluxo
      ({ c, raiz, conta } = await abrirCom());
      await c.abrir();
      c.fechar();
      await new Promise((r) => setTimeout(r, FLUXO_RESERVA_MS + 50));
      assert.equal(conta.fluxo.length, 0, 'conversa fechada antes do quadro não abre SSE');
      raiz.remove();
      // 2ª página falha depois do retrato: o cabeçalho ainda é desenhado, sem SSE
      api.eventos = async (_s, desde) => {
        if (desde === 0) return { dados: { eventos: lista, mais: true } };
        throw new ErroApi(503, { codigo: 'servidor.indisponivel', mensagem: 'Indisponível.' });
      };
      ({ c, raiz, conta } = await abrirCom());
      await c.abrir();
      assert.equal(conta.cab, 1, 'cabeçalho desenhado mesmo com falha na 2ª página');
      assert.ok(c.lt.querySelector('div.bloco-erro'));
      await new Promise((r) => setTimeout(r, 80));
      assert.equal(conta.fluxo.length, 0, 'sem SSE após erro');
      c.fechar();
      raiz.remove();
    } finally {
      api.sessao = orig.sessao;
      api.eventos = orig.eventos;
      des();
    }
  });

  test('TW-15: aoRolar() sinaliza rolagem ativa ao loop de avatares (pausarAvataresPor)', async () => {
    const des = instalarDomFalso();
    try {
      assert.equal(PAUSA_AVATARES_ROLAGEM_MS, 180);
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-r5-rola', raiz, {});
      c.distanciaDoFim = () => 0;
      await new Promise((r) => setTimeout(r, PAUSA_AVATARES_ROLAGEM_MS + 20));
      assert.equal(estatisticasAvatares().pausado, false);
      c.lt.dispatch('scroll');
      assert.equal(estatisticasAvatares().pausado, true, 'evento scroll pausa o tique de 84 ms');
      await new Promise((r) => setTimeout(r, PAUSA_AVATARES_ROLAGEM_MS + 20));
      assert.equal(estatisticasAvatares().pausado, false, 'parou de rolar: a pausa expira sozinha');
      c.fechar();
      raiz.remove();
    } finally {
      des();
    }
  });

  test('TW-15: medição da rolagem no Playwright espera o salto até o topo ser pintado antes do relógio', () => {
    const fonte = readFileSync(join(RAIZ, 'portal-testes', 'tw-playwright.mjs'), 'utf8');
    const ini = fonte.indexOf("casos['TW-15']");
    assert.ok(ini > 0);
    const bloco = fonte.slice(ini, fonte.indexOf("casos['TW-16']", ini) > 0 ? fonte.indexOf("casos['TW-16']", ini) : undefined);
    const a = bloco.indexOf('lt.scrollTop = 0;');
    const b = bloco.indexOf('let antes = performance.now();');
    assert.ok(a > 0 && b > a, 'scrollTop = 0 antes do relógio');
    const entre = bloco.slice(a, b);
    assert.ok((entre.match(/await new Promise\(\(r\) => requestAnimationFrame\(r\)\)/g) || []).length >= 1, 'aguarda rAF antes de iniciar o relógio');
    // o limite de 100 ms e a métrica continuam os mesmos
    assert.match(bloco, /v\.max\(quadro, 100, /);
    assert.match(bloco, /v\.metrica\('pior_quadro_rolagem_ms'/);
  });

  // Por último: o relógio falso de Date.now não deixa pausa vazando para outros testes.
  test('W-6 / TW-15: pausarAvataresPor adia os tiques sem apagar o quadro pintado e a animação retoma depois', () => {
    const des = instalarDomFalso();
    const rel = relogioFalso();
    const antes = { io: globalThis.IntersectionObserver, mm: globalThis.matchMedia, agora: Date.now };
    globalThis.IntersectionObserver = IOFalso;
    globalThis.matchMedia = () => MQ_REDUZIDO;
    MQ_REDUZIDO.matches = false;
    let agora = antes.agora.call(Date) + 5000; // além de qualquer pausa real de testes anteriores
    Date.now = () => agora;
    const casulos = [];
    try {
      const io0 = IOFalso.instancias.at(-1);
      if (io0) io0.disparar([...io0.alvos], false);
      for (let i = 0; i < 8; i++) {
        const c = criarAvatar(`r005-pausa-${i}`, 'rodando', 'p');
        document.body.append(c);
        casulos.push(c);
      }
      const io = IOFalso.instancias.at(-1);
      const cv = (c) => c.querySelector('canvas');
      const conta = () => casulos.map((c) => cv(c).pinturas);
      assert.ok(conta().every((x) => x === 1), '1º quadro pintado na criação');
      io.disparar(casulos.map(cv), true);
      rel.rodar(1);
      assert.ok(conta().every((x) => x === 2), 'tique normal antes da rolagem');
      const q0 = estatisticasAvatares().quadro;
      // rolagem ativa
      pausarAvataresPor(180);
      assert.equal(estatisticasAvatares().pausado, true);
      let p0 = conta();
      rel.rodar(3);
      assert.deepEqual(conta(), p0, 'durante a pausa: nenhuma pintura (nem limpeza) do quadro já pintado');
      assert.equal(estatisticasAvatares().quadro, q0, 'quadro não avança na pausa');
      assert.equal(estatisticasAvatares().loop, true, 'o intervalo segue vivo (sem congelar)');
      assert.equal(rel.ativos(), 1, 'um só intervalo');
      // pausa mais curta não encurta a atual
      agora += 100;
      pausarAvataresPor(20);
      rel.rodar(1);
      assert.deepEqual(conta(), p0, 'pausa mais curta não encurta a vigente');
      // nova rolagem estende
      pausarAvataresPor(180); // até agora + 180
      agora += 90;
      rel.rodar(1);
      assert.deepEqual(conta(), p0, 'cada evento scroll estende a pausa');
      // a rolagem parou: retoma no próximo tique
      agora += 90;
      rel.rodar(1);
      assert.ok(conta().every((x, i) => x === p0[i] + 1), 'prazo vencido: o próximo tique volta a animar');
      assert.equal(estatisticasAvatares().quadro, q0 + 1);
      rel.rodar(2);
      assert.ok(conta().every((x, i) => x === p0[i] + 3), 'animação normal depois da pausa');
      // valores inválidos não pausam
      for (const v of [NaN, -5, 0, undefined, Infinity]) pausarAvataresPor(v);
      assert.equal(estatisticasAvatares().pausado, false, 'NaN/negativo/0/indefinido/infinito ignorados');
      // teto de 1 s: valor exagerado não congela a animação
      pausarAvataresPor(1e9);
      agora += 999;
      p0 = conta();
      rel.rodar(1);
      assert.deepEqual(conta(), p0);
      agora += 1;
      rel.rodar(1);
      assert.ok(conta().every((x, i) => x === p0[i] + 1), 'pausa limitada a 1 s');
      // pausa com aba oculta: o loop para normalmente (a pausa não o segura)
      pausarAvataresPor(180);
      document.hidden = true;
      rel.rodar(1);
      assert.equal(estatisticasAvatares().loop, false, 'aba oculta continua parando o loop');
      document.hidden = false;
    } finally {
      const io = IOFalso.instancias.at(-1);
      if (io) io.disparar(casulos.map((c) => c.querySelector('canvas')), false);
      for (const c of casulos) c.remove();
      Date.now = antes.agora;
      rel.rodar(1);
      if (antes.io === undefined) delete globalThis.IntersectionObserver;
      else globalThis.IntersectionObserver = antes.io;
      if (antes.mm === undefined) delete globalThis.matchMedia;
      else globalThis.matchMedia = antes.mm;
      MQ_REDUZIDO.matches = false;
      rel.restaurar();
      des();
    }
  });
});

// =====================================================================
// Entrega Tela-2 (006): alinhamento exato com api-v1.schema.json
// =====================================================================
describe('Entrega Tela-2 · api-v1.schema.json (envelopes resultado/sessao, autorizados, login C-11)', () => {
  const API_DOCS = join(RAIZ, 'docs', 'api-v1.schema.json');
  const API_CANAL = join(CANAL, 'api-v1.schema.json');
  const API = carregarEsquema(API_DOCS);

  test('docs/api-v1.schema.json é cópia idêntica de /canal/entrada (quando presente) e cobre as 25 rotas', { skip: !existsSync(API_CANAL) && 'canal indisponível' }, () => {
    assert.equal(readFileSync(API_DOCS, 'utf8'), readFileSync(API_CANAL, 'utf8'));
    assert.equal(API.openapi, '3.1.0');
    assert.equal(Object.keys(API.paths).length, 25);
  });

  test('validador do esquema recusa formatos antigos (controle negativo)', () => {
    const v = (m, c, st, corpo) => validarResposta(API, m, c, st, corpo).erros;
    assert.deepEqual(v('GET', '/api/v1/nos/no-x/estado', 200, { ok: true, resultado: { motor: '1' } }), []);
    assert.ok(v('GET', '/api/v1/nos/no-x/estado', 200, { ok: true, no_estado: { motor: '1' } }).some((e) => /falta "resultado"/.test(e)));
    assert.ok(v('GET', '/api/v1/sessoes/s-1', 200, { ok: true, sessao: 's-1', estado: 'livre' }).some((e) => /tipo string, esperado object/.test(e)));
    assert.ok(v('GET', '/api/v1/sessoes/s-1', 200, { ok: true, sessao: { sessao: 's-1', no: 'n', estado: 'livre', permissoes_pendentes: 0, ultimo_evento_id: 1 } }).some((e) => /permissoes_pendentes: tipo integer/.test(e)));
    assert.ok(v('POST', '/api/v1/sessoes/s-1/mensagens', 200, { ok: true, situacao: 'na_fila' }).length > 0);
    assert.ok(v('GET', '/api/v1/sessoes', 200, { ok: true, sessoes: [], cursor: null }).some((e) => /proximo_cursor/.test(e)));
    assert.ok(v('POST', '/api/v1/nos/pareamento', 200, { ok: true, codigo: 'A', expira_em: 'x', endereco: 'h', executavel: 'motor' }).some((e) => /comando/.test(e)));
    assert.ok(v('POST', '/api/v1/sessao-web/entrar', 418, {}).some((e) => /não previsto/.test(e)));
    // rota fixa vence a com parâmetro
    assert.equal(operacao(API, 'POST', '/api/v1/sessoes/s-1/fila/soltar').modelo, '/api/v1/sessoes/{sessao}/fila/soltar');
    assert.equal(operacao(API, 'GET', '/api/v1/nos/pareamentos').modelo, '/api/v1/nos/pareamentos');
    assert.throws(() => validar(API, { not: {} }, 1), /não suportada/);
    // C-11 com dois passos: o 200 do entrar é a sessão OU o desafio do segundo passo, nunca a mistura
    const sessao = { ok: true, pessoa: 'ana', nome: 'Ana', papel: 'usuario', versao_ativos: 'abc' };
    const desafio = { ok: true, requer_dois_passos: true, desafio_id: 'd', expira_em: 1, metodos: ['totp'] };
    assert.deepEqual(v('POST', '/api/v1/sessao-web/entrar', 200, sessao), []);
    assert.deepEqual(v('POST', '/api/v1/sessao-web/entrar', 200, desafio), []);
    assert.ok(v('POST', '/api/v1/sessao-web/entrar', 200, { ok: true }).some((e) => /oneOf/.test(e)));
    assert.ok(v('POST', '/api/v1/sessao-web/entrar', 200, { ...sessao, ...desafio }).some((e) => /oneOf/.test(e)));
    assert.ok(v('POST', '/api/v1/sessao-web/entrar', 200, { ...desafio, metodos: ['sms'] }).some((e) => /oneOf/.test(e)));
  });

  describe('servidor simulado contra o esquema', () => {
    let sim;
    let base;
    let TOK_ANA;
    let TOK_BIA;
    const vistas = []; // { metodo, modelo, status }
    const chave = () => `tela2-${Math.random().toString(36).slice(2)}-${Date.now().toString(36)}`;

    async function chamarSim(metodo, caminho, { corpo, token, cab = {}, validarComo = true } = {}) {
      const h = { ...cab };
      if (token) h.Authorization = `Bearer ${token}`;
      if (corpo !== undefined) h['Content-Type'] = 'application/json';
      if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(metodo) && token && !h['Idempotency-Key']) h['Idempotency-Key'] = chave();
      const r = await fetch(base + caminho, { method: metodo, headers: h, body: corpo === undefined ? undefined : JSON.stringify(corpo) });
      const tipo = r.headers.get('content-type') || '';
      const json = /json/.test(tipo) ? await r.json() : null;
      if (validarComo && caminho.startsWith('/api/v1/')) {
        const { modelo, erros } = validarResposta(API, metodo, caminho, r.status, json);
        assert.deepEqual(erros, [], `${metodo} ${caminho} → ${r.status}: ${JSON.stringify(json).slice(0, 300)}`);
        vistas.push({ metodo, modelo, status: r.status });
      }
      return { status: r.status, json, headers: r.headers };
    }
    const sim_ = async (rota, corpo = {}) => (await chamarSim('POST', `/_sim/${rota}`, { corpo, validarComo: false })).json;
    const ana = (m, c, corpo, extra = {}) => chamarSim(m, c, { corpo, token: TOK_ANA, ...extra });
    const bia = (m, c, corpo, extra = {}) => chamarSim(m, c, { corpo, token: TOK_BIA, ...extra });

    before(async () => {
      sim = criarServidor();
      base = await sim.escutar(0, '127.0.0.1');
      TOK_ANA = sim.credenciais.token;
      TOK_BIA = (await sim_('credenciais', { pessoa: 'bia' })).token;
    });
    after(async () => {
      await sim.fechar();
    });

    test('toda operação JSON de api-v1 responde exatamente no formato do esquema (200, 202, 4xx, repetida)', async () => {
      await sim_('reiniciar');
      // sessao-web
      const { pessoa, senha } = sim.credenciais;
      const entrou = await chamarSim('POST', '/api/v1/sessao-web/entrar', { corpo: { pessoa, senha }, cab: { Origin: base } });
      assert.equal(entrou.status, 200);
      const cookie = /^[^;]+/.exec(entrou.headers.get('set-cookie'))[0];
      assert.equal((await chamarSim('GET', '/api/v1/sessao-web/atual')).status, 401);
      assert.equal((await ana('GET', '/api/v1/sessao-web/atual')).status, 200);
      assert.equal((await chamarSim('POST', '/api/v1/sessao-web/sair', { corpo: {}, cab: { Cookie: cookie, Origin: base } })).status, 200);
      // nós
      assert.equal((await ana('GET', '/api/v1/nos')).status, 200);
      assert.equal((await bia('GET', '/api/v1/nos')).status, 200);
      // C11 e Servidores: o simulado responde como o Rust (rede: resumo para membro; painel: nós visíveis)
      assert.equal((await ana('GET', '/api/v1/rede/estado')).status, 200);
      assert.equal((await bia('GET', '/api/v1/rede/estado')).status, 200);
      assert.equal((await ana('GET', '/api/v1/servidores/painel')).status, 200);
      assert.equal((await bia('GET', '/api/v1/servidores/painel?categoria=todos&busca=x')).status, 200);
      assert.equal((await ana('GET', '/api/v1/nos/no-estacao/estado')).status, 200);
      assert.equal((await ana('GET', '/api/v1/nos/no-servidor-bia/estado')).status, 403);
      assert.equal((await ana('GET', '/api/v1/nos/no-reserva/estado')).status, 503);
      assert.equal((await ana('POST', '/api/v1/nos/no-estacao/sondar', { agente: 'claude' })).status, 200);
      assert.equal((await ana('POST', '/api/v1/nos/no-estacao/sondar', { agente: 'inexistente' })).status, 400);
      assert.equal((await ana('PUT', '/api/v1/nos/no-estacao/autorizados', { autorizados: [] })).status, 200);
      assert.equal((await ana('PATCH', '/api/v1/nos/no-estacao', { nome: 'kvm-1' })).status, 200);
      assert.equal((await ana('PATCH', '/api/v1/nos/no-estacao', { nome: 'x'.repeat(41) })).status, 400);
      assert.equal((await ana('PATCH', '/api/v1/nos/no-estacao', { nome: null })).status, 200);
      const g = await ana('POST', '/api/v1/nos/pareamento', {});
      const t = await sim_('tentativa', { codigo: g.json.codigo, maquina: 'm-tela2', usuario: 'dev' });
      assert.equal((await ana('GET', '/api/v1/nos/pareamentos')).status, 200);
      assert.equal((await ana('POST', `/api/v1/nos/pareamentos/${t.id}/confirmar`, { impressao_digital: 'errada' })).status, 409);
      const conf = await ana('POST', `/api/v1/nos/pareamentos/${t.id}/confirmar`, { impressao_digital: t.impressao_digital });
      assert.equal(conf.status, 200);
      const rev = await ana('POST', `/api/v1/nos/${conf.json.no}/revogar`, {});
      assert.equal(rev.json.estado, 'revogado');
      const g2 = await ana('POST', '/api/v1/nos/pareamento', {});
      const t2 = await sim_('tentativa', { codigo: g2.json.codigo });
      assert.equal((await ana('POST', `/api/v1/nos/pareamentos/${t2.id}/recusar`, {})).status, 200);
      // sessões
      assert.equal((await ana('GET', '/api/v1/sessoes')).status, 200);
      assert.equal((await ana('GET', '/api/v1/sessoes?limite=0')).status, 400);
      const nova = await ana('POST', '/api/v1/sessoes', { no: 'no-estacao', agente: 'claude', perfil: 'pessoal', pasta: '/home/ana/projetos/tela2', modo: { classe: 'pergunta_sempre' } });
      assert.equal(nova.status, 200);
      const s = nova.json.sessao;
      assert.equal((await ana('GET', `/api/v1/sessoes/${s}`)).status, 200);
      assert.equal((await ana('GET', '/api/v1/sessoes/nao-existe')).status, 404);
      assert.equal((await ana('GET', `/api/v1/sessoes/${s}/eventos?desde_evento=0&limite=10`)).status, 200);
      // conta da conversa (a tela lê ao abrir a conversa): sem conta ligada vem `conta: null`; ligada
      // pelo aviso `conta.estado`, traz o estado durável da conta, com ou sem o aviso ter saído
      const semConta = await ana('GET', `/api/v1/sessoes/${s}/conta`);
      assert.equal(semConta.status, 200);
      assert.deepEqual([semConta.json.conta, semConta.json.opcoes, semConta.json.pode_trocar, semConta.json.motivo_nao_troca], [null, [], true, null]);
      await sim_('aviso-conta', { sessao: s, dados: { verificacao_pendente: true, conta_id: 'ct_esq' }, calado: true });
      const emVerif = await ana('GET', `/api/v1/sessoes/${s}/conta`);
      assert.deepEqual([emVerif.json.conta.conta_id, emVerif.json.conta.estado_conta, emVerif.json.opcoes[0].selecionavel, emVerif.json.opcoes[0].motivo], ['ct_esq', 'verificacao_pendente', false, 'conta.indisponivel']);
      await sim_('aviso-conta', { sessao: s, dados: { verificacao_pendente: false, conta_id: 'ct_esq' }, calado: true });
      assert.equal((await ana('GET', `/api/v1/sessoes/${s}/conta`)).json.conta.estado_conta, 'ativa');
      assert.equal((await ana('GET', '/api/v1/sessoes/nao-existe/conta')).status, 404);
      assert.equal((await bia('GET', `/api/v1/sessoes/${s}/conta`)).status, 403);
      assert.equal((await ana('PATCH', `/api/v1/sessoes/${s}`, { modelo: 'modelo-b' })).status, 200);
      const m1 = await ana('POST', `/api/v1/sessoes/${s}/mensagens`, { texto: 'tarefa demorada' });
      const m2 = await ana('POST', `/api/v1/sessoes/${s}/mensagens`, { texto: 'segundo' });
      const m3 = await ana('POST', `/api/v1/sessoes/${s}/mensagens`, { texto: 'terceiro' });
      assert.deepEqual([m1.json.resultado.situacao, m2.json.resultado.situacao, m3.json.resultado.situacao], ['entregue_agora', 'na_fila', 'na_fila']);
      assert.equal((await ana('GET', `/api/v1/sessoes/${s}/fila`)).status, 200);
      assert.equal((await ana('PATCH', `/api/v1/sessoes/${s}/fila/${m2.json.resultado.item}`, { texto: 'segundo editado' })).status, 200);
      assert.equal((await ana('POST', `/api/v1/sessoes/${s}/fila/${m3.json.resultado.item}/promover`, {})).status, 200);
      assert.equal((await ana('DELETE', `/api/v1/sessoes/${s}/fila/${m3.json.resultado.item}`)).status, 200);
      assert.equal((await ana('POST', `/api/v1/sessoes/${s}/parar`, {})).status, 200);
      assert.equal((await ana('POST', `/api/v1/sessoes/${s}/fila/soltar`, {})).status, 200);
      // repetida: mesma chave, mesmo conteúdo
      const k = chave();
      await ana('POST', '/api/v1/sessoes/s-deps/mensagens', { texto: 'uma vez' }, { cab: { 'Idempotency-Key': k } });
      const rep = await ana('POST', '/api/v1/sessoes/s-deps/mensagens', { texto: 'uma vez' }, { cab: { 'Idempotency-Key': k } });
      assert.equal(rep.json.repetida, true);
      assert.equal(typeof rep.json.resultado.item, 'string');
      // 202 (EmAndamento)
      await sim_('falha', { status: 202, rota: '/mensagens$' });
      assert.equal((await ana('POST', '/api/v1/sessoes/s-migra/mensagens', { texto: 'aceito depois' })).status, 202);
      assert.equal((await ana('POST', `/api/v1/sessoes/${s}/fechar`, {})).status, 200);
      // permissões
      const p = await sim_('permissao', { sessao: 's-login' });
      assert.equal((await ana('GET', '/api/v1/permissoes')).status, 200);
      const resp = await ana('POST', `/api/v1/permissoes/${p.pedido}/responder`, { sessao: 's-login', turno: p.turno, resumo: p.resumo, opcao: 'allow_once' });
      assert.equal(resp.json.situacao, 'aceita');
      // áreas (Onda 1): as 6 operações nas formas do backend (criar com origem/caminho,
      // caminho fixo depois de criado, arquivar/reativar e área ativa da sessão)
      assert.equal((await ana('GET', '/api/v1/areas')).status, 200);
      const areaNova = await ana('POST', '/api/v1/areas', { id: 'tela2-area', nome: 'Tela 2', cor: 'verde', origem: 'pasta_existente', caminho: '/srv/exemplo/areas/tela2-area' });
      assert.equal(areaNova.status, 201);
      assert.equal(areaNova.json.area.caminho, '/srv/exemplo/areas/tela2-area');
      assert.equal((await bia('POST', '/api/v1/areas', { id: 'area-bia', nome: 'Bia' })).status, 403);
      assert.equal((await ana('PATCH', '/api/v1/areas/tela2-area', { nome: 'Tela 2 editada', etag_base: areaNova.json.area.etag })).status, 200);
      assert.equal((await ana('PATCH', '/api/v1/areas/tela2-area', { caminho: '/outro/lugar' })).status, 400);
      assert.equal((await ana('POST', '/api/v1/areas/tela2-area/arquivar', {})).status, 200);
      assert.equal((await ana('PUT', '/api/v1/sessao-web/area-ativa', { area: 'tela2-area' })).status, 409);
      assert.equal((await ana('POST', '/api/v1/areas/tela2-area/desarquivar', {})).status, 200);
      assert.equal((await ana('PUT', '/api/v1/sessao-web/area-ativa', { area: 'tela2-area' })).status, 200);
      assert.equal((await ana('PUT', '/api/v1/sessao-web/area-ativa', { area: 'nao-existe' })).status, 404);
      // arquivos da VPS (Onda 2): as 9 operações JSON do contrato
      assert.equal((await ana('GET', '/api/v1/areas/trabalho/arquivos/arvore?caminho=')).status, 200);
      assert.equal((await ana('GET', '/api/v1/areas/trabalho/arquivos/buscar?q=guia')).status, 200);
      const txtArq = await ana('GET', '/api/v1/areas/trabalho/arquivos/texto?caminho=docs%2Fguia.md');
      assert.equal(txtArq.status, 200);
      assert.equal((await ana('GET', '/api/v1/areas/trabalho/arquivos/pdf/meta?caminho=docs%2Fmanual.pdf')).status, 200);
      assert.equal((await ana('GET', '/api/v1/areas/trabalho/arquivos/versoes?caminho=src%2Fapp.js')).status, 200);
      const criado = await ana('POST', '/api/v1/areas/trabalho/arquivos/criar', { caminho: 'docs/tela2-esq.txt', tipo: 'arquivo', conteudo: 'oi\n' });
      assert.equal(criado.status, 201);
      assert.equal((await ana('PUT', '/api/v1/areas/trabalho/arquivos/conteudo', { caminho: 'docs/tela2-esq.txt', conteudo: 'oi 2\n', etag_base: criado.json.etag })).status, 200);
      assert.equal((await ana('POST', '/api/v1/areas/trabalho/arquivos/renomear', { origem: 'docs/tela2-esq.txt', destino: 'docs/tela2-esq-ren.txt' })).status, 200);
      assert.equal((await ana('DELETE', '/api/v1/areas/trabalho/arquivos/item?caminho=docs%2Ftela2-esq-ren.txt&recursivo=0')).status, 200);
      // Onda 3: navegador interno, terminal PTY e apps/ponte (26 operações JSON no simulador)
      assert.equal((await ana('GET', '/api/v1/areas/trabalho/navegador/estado')).status, 200);
      assert.equal((await ana('GET', '/api/v1/areas/trabalho/navegador/abas')).status, 200);
      const navAba = await ana('POST', '/api/v1/areas/trabalho/navegador/abas', { perfil: 'padrao', url: 'https://exemplo.org/' });
      assert.equal(navAba.status, 200);
      const navAbaId = navAba.json.aba.aba_id;
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/navegador/abas/${navAbaId}/ativar`, {})).status, 200);
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/navegador/abas/${navAbaId}/navegar`, { url: 'https://exemplo.org/docs' })).status, 200);
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/navegador/abas/${navAbaId}/voltar`, {})).status, 200);
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/navegador/abas/${navAbaId}/avancar`, {})).status, 200);
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/navegador/abas/${navAbaId}/recarregar`, {})).status, 200);
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/navegador/abas/${navAbaId}/redimensionar`, { largura: 1280, altura: 800 })).status, 200);
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/navegador/abas/${navAbaId}/modo`, { modo: 'assumir' })).status, 200);
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/navegador/abas/${navAbaId}/entrada`, { eventos: [{ tipo: 'mouse', acao: 'mover', x: 10, y: 10 }] })).status, 200);
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/navegador/abas/${navAbaId}/copiar`, {})).status, 200);
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/navegador/abas/${navAbaId}/captura`, { formato: 'png' })).status, 200);
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/navegador/abas/${navAbaId}/upload`, { pedido_id: 'up-esq-1', origem: 'area', caminho: 'docs/guia.md' })).status, 200);
      assert.equal((await ana('DELETE', `/api/v1/areas/trabalho/navegador/abas/${navAbaId}`)).status, 200);
      assert.equal((await ana('POST', '/api/v1/areas/trabalho/navegador/encerrar', { perfil: 'padrao' })).status, 200);
      assert.equal((await ana('GET', '/api/v1/areas/trabalho/terminal/sessoes')).status, 200);
      const termS = await ana('POST', '/api/v1/areas/trabalho/terminal/sessoes', { cols: 80, rows: 24 });
      assert.equal(termS.status, 200);
      const termSId = termS.json.sessao.id;
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/terminal/sessoes/${termSId}/entrada`, { dados: 'echo ok\n' })).status, 200);
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/terminal/sessoes/${termSId}/redimensionar`, { cols: 100, rows: 30 })).status, 200);
      assert.equal((await ana('POST', `/api/v1/areas/trabalho/terminal/sessoes/${termSId}/fechar`, {})).status, 200);
      assert.equal((await ana('GET', '/api/v1/apps')).status, 200);
      assert.equal((await ana('PUT', '/api/v1/apps/fixados', { fixados: ['achados'] })).status, 200);
      assert.equal((await ana('GET', '/api/v1/apps/telas')).status, 200);
      assert.equal((await ana('POST', '/api/v1/apps/achados/bilhete', { modo_embutido: true })).status, 200);
      const rascSim = await sim_('rascunho', { pessoa: 'ana', app_slug: 'achados', app_nome: 'Achados', texto: 'Teste esquema' });
      assert.equal((await ana('POST', `/api/v1/conversas/rascunhos/${rascSim.id}/abrir`, {})).status, 200);
      // Ideias, Rotinas Prontas e Brainstorming: 13 operações JSON no simulado
      const cabAcao = { cab: { 'X-Nucleo-Acao': '1' } };
      assert.equal((await ana('GET', '/api/v1/ideias?esfera=todas')).status, 200);
      assert.equal((await ana('GET', '/api/v1/ideias/brainstorming/rodadas')).status, 200);
      assert.equal((await ana('POST', '/api/v1/ideias/brainstorming', { esfera: 'empresa', area: 'trabalho', foco: 'teste esquema' }, cabAcao)).status, 201);
      const idCriada = await ana('POST', '/api/v1/ideias', {
        esfera: 'pessoal',
        categoria: 'rotina-produtividade',
        tipo: 'pedido',
        titulo: 'Ideia esquema',
        corpo_prompt: 'Resuma meu dia.',
      }, cabAcao);
      assert.equal(idCriada.status, 201);
      const idNova = idCriada.json.ideia.id;
      assert.equal((await ana('GET', `/api/v1/ideias/${idNova}`)).status, 200);
      const idEdit = await ana('PATCH', `/api/v1/ideias/${idNova}`, { titulo: 'Ideia esquema editada', etag_base: idCriada.json.ideia.etag }, cabAcao);
      assert.equal(idEdit.status, 200);
      assert.equal((await ana('POST', `/api/v1/ideias/${idNova}/instalar`, { salvar_na_paleta: true }, cabAcao)).status, 200);
      assert.equal((await ana('POST', `/api/v1/ideias/${idNova}/vincular`, { destino_tipo: 'agendado', destino_id: 'ag_1' }, cabAcao)).status, 200);
      assert.equal((await ana('DELETE', `/api/v1/ideias/${idNova}/vincular?destino_tipo=agendado`, undefined, cabAcao)).status, 200);
      assert.equal((await ana('POST', `/api/v1/ideias/${idNova}/desinstalar`, {}, cabAcao)).status, 200);
      assert.equal((await ana('POST', `/api/v1/ideias/${idNova}/dispensar`, {}, cabAcao)).status, 200);
      assert.equal((await ana('POST', `/api/v1/ideias/${idNova}/restaurar`, {}, cabAcao)).status, 200);
      assert.equal((await ana('DELETE', `/api/v1/ideias/${idNova}?etag_base=${encodeURIComponent(idEdit.json.ideia.etag)}`, undefined, cabAcao)).status, 200);
      // Lembretes da conversa (sessoes_lembretes.rs): id inteiro, quando RFC 3339 + quando_ms, DELETE com `cancelado`
      const sLemb = 's-deps';
      assert.deepEqual((await ana('GET', `/api/v1/sessoes/${sLemb}/lembretes`)).json, { ok: true, sessao: sLemb, lembretes: [] });
      const lembMs = Date.parse('2031-03-04T15:00:00Z');
      const lembA = await ana('POST', `/api/v1/sessoes/${sLemb}/lembretes`, { quando: '2031-03-04T12:00:00-03:00', texto: 'revisar o PR' }, cabAcao);
      assert.equal(lembA.status, 201);
      assert.equal(typeof lembA.json.lembrete.id, 'number');
      assert.deepEqual([lembA.json.lembrete.quando, lembA.json.lembrete.quando_ms, lembA.json.lembrete.estado, lembA.json.lembrete.origem, lembA.json.lembrete.de_agente],
        ['2031-03-04T15:00:00Z', lembMs, 'agendado', 'pessoa', false]);
      const lembB = await ana('POST', `/api/v1/sessoes/${sLemb}/lembretes`, { quando: lembMs - 60_000 }, cabAcao);
      assert.equal(lembB.json.lembrete.sem_texto, true);
      assert.equal((await ana('POST', `/api/v1/sessoes/${sLemb}/lembretes`, { quando: 'amanhã' }, cabAcao)).status, 400);
      const lembLista = await ana('GET', `/api/v1/sessoes/${sLemb}/lembretes`);
      assert.deepEqual(lembLista.json.lembretes.map((l) => l.id), [lembB.json.lembrete.id, lembA.json.lembrete.id], 'lista em ordem de quando, como o Rust');
      const lembMud = await ana('PATCH', `/api/v1/sessoes/${sLemb}/lembretes/${lembA.json.lembrete.id}`, { texto: 'revisar e subir' }, cabAcao);
      assert.equal(lembMud.status, 200);
      assert.equal(lembMud.json.lembrete.texto_previa, 'revisar e subir');
      assert.equal((await ana('PATCH', `/api/v1/sessoes/${sLemb}/lembretes/lemb-1`, { texto: 'x' }, cabAcao)).status, 400);
      assert.equal((await ana('PATCH', `/api/v1/sessoes/${sLemb}/lembretes/999999`, { texto: 'x' }, cabAcao)).status, 404);
      const lembDel = await ana('DELETE', `/api/v1/sessoes/${sLemb}/lembretes/${lembB.json.lembrete.id}`, undefined, cabAcao);
      assert.deepEqual(lembDel.json, { ok: true, cancelado: lembB.json.lembrete.id });
      // Sem validar o esquema aqui: sessão sem conversa orquestrada ganha `orq: { lembrete, lembrado_em, nao_lida }`
      // no Rust (enriquecer_lembretes_sessoes), que não tem os campos obrigatórios de OrqSessao (divergência
      // Rust × esquema relatada no; o GET /sessoes/{s} já é validado acima, antes do lembrete).
      assert.equal((await ana('GET', `/api/v1/sessoes/${sLemb}`, undefined, { validarComo: false })).json.sessao.orq.lembrete.id, lembA.json.lembrete.id, 'resumo da sessão aponta o próximo');
      // Aparência (c3_aparencia.rs): `versao` texto; pública só ok/paleta/matiz/versao; GET da config para qualquer logado
      const apPub = await chamarSim('GET', '/api/v1/publico/aparencia');
      assert.deepEqual(Object.keys(apPub.json).sort(), ['matiz', 'ok', 'paleta', 'versao']);
      assert.equal(apPub.headers.get('etag'), `"ap-${apPub.json.versao}"`);
      assert.equal((await bia('GET', '/api/v1/config/aparencia')).status, 200);
      const apAntes = await ana('GET', '/api/v1/config/aparencia');
      assert.equal(apAntes.json.versao, apPub.json.versao);
      const apNova = await ana('PUT', '/api/v1/config/aparencia', { paleta: 'sepia' }, cabAcao);
      assert.deepEqual([apNova.status, apNova.json.paleta, apNova.json.matiz], [200, 'sepia', null]);
      assert.notEqual(apNova.json.versao, apAntes.json.versao);
      assert.equal((await ana('PUT', '/api/v1/config/aparencia', { paleta: 'sepia', matiz: 30 }, cabAcao)).status, 400);
      assert.equal((await bia('PUT', '/api/v1/config/aparencia', { paleta: 'grade', matiz: 30 }, cabAcao)).status, 403);
      assert.equal((await chamarSim('GET', '/api/v1/publico/aparencia')).json.versao, apNova.json.versao);
      // Empresa (/api/v1/config/empresa): GET qualquer pessoa, PUT apenas administrador
      const empAntes = await bia('GET', '/api/v1/config/empresa');
      assert.equal(empAntes.status, 200);
      assert.equal((await bia('PUT', '/api/v1/config/empresa', { nome: 'X', fuso: 'America/Sao_Paulo', idioma: 'pt-BR', primeiro_dia: 'domingo' }, cabAcao)).status, 403);
      assert.equal((await ana('PUT', '/api/v1/config/empresa', { nome: 'Empresa Nova', fuso: 'America/Sao_Paulo', idioma: 'pt-BR', primeiro_dia: 'domingo' }, cabAcao)).status, 200);
      // Rotas exclusivas do servidor Rust: portal-testes/so-servidor.json, gerado por
      // `node scripts/validar-esquema-api-v1.mjs --gerar-so-servidor` (dono = módulo de crates/servico/src)
      const SO_SERVIDOR_LISTA = JSON.parse(readFileSync(new URL('./so-servidor.json', import.meta.url), 'utf8')).operacoes;
      assert.ok(Array.isArray(SO_SERVIDOR_LISTA) && SO_SERVIDOR_LISTA.length > 0, 'so-servidor.json sem operacoes');
      for (const e of SO_SERVIDOR_LISTA) assert.ok(typeof e.op === 'string' && typeof e.dono === 'string' && e.dono, `so-servidor.json: entrada sem op/dono ${JSON.stringify(e)}`);
      const SO_SERVIDOR = new Set(SO_SERVIDOR_LISTA.map((e) => e.op));
      assert.equal(SO_SERVIDOR.size, SO_SERVIDOR_LISTA.length, 'so-servidor.json repete operação');
      // cobertura: toda operação JSON do esquema foi exercida e validada
      const exercidas = new Set(vistas.map((x) => `${x.metodo} ${x.modelo}`));
      const faltam = [];
      for (const [caminho, ops] of Object.entries(API.paths)) {
        for (const [metodo, op] of Object.entries(ops)) {
          const respOk = op.responses['200'] || op.responses['201'];
          if (!respOk || !respOk.content || !respOk.content['application/json']) continue; // SSE, HEAD e binários/HTML: testados à parte
          const chave = `${metodo.toUpperCase()} ${caminho}`;
          if (!exercidas.has(chave) && !SO_SERVIDOR.has(chave)) faltam.push(chave);
        }
      }
      assert.deepEqual(faltam, [], 'operações do esquema sem verificação');
      // travas da lista (não vira tapete): (a) toda entrada existe no esquema; (b) nenhuma foi exercida no simulado
      const inexistentes = [...SO_SERVIDOR].filter((k) => {
        const [metodo, caminho] = k.split(' ');
        return !(API.paths[caminho] && API.paths[caminho][metodo.toLowerCase()]);
      });
      assert.deepEqual(inexistentes, [], 'so-servidor.json cita operação que não está no esquema');
      const simuladas = [...SO_SERVIDOR].filter((k) => exercidas.has(k));
      assert.deepEqual(simuladas, [], 'so-servidor.json cita operação exercida no simulado: tire da lista');
      await sim_('reiniciar');
    });

    test('envelopes: GET /sessoes/{s} → { ok, sessao: { ..., permissoes_pendentes: [S-35] } }; comandos → { ok, resultado }', async () => {
      await sim_('reiniciar');
      const p = await sim_('permissao', { sessao: 's-login' });
      const det = await ana('GET', '/api/v1/sessoes/s-login');
      assert.deepEqual(Object.keys(det.json).sort(), ['ok', 'sessao']);
      const pend = det.json.sessao.permissoes_pendentes;
      assert.ok(Array.isArray(pend) && pend.some((x) => x.pedido === p.pedido), 'permissão pendente no retrato');
      for (const k of API.components.schemas.Permissao.required) assert.ok(k in pend[0], `Permissao.${k}`);
      const est = await ana('GET', '/api/v1/nos/no-estacao/estado');
      assert.deepEqual(Object.keys(est.json).sort(), ['ok', 'resultado']);
      assert.equal(est.json.resultado.motor, '1.4.0', 'resultado é o próprio no_estado (contrato §4.6)');
      const sonda = await ana('POST', '/api/v1/nos/no-estacao/sondar', { agente: 'claude' });
      for (const k of ['agente', 'instalado', 'versao_conhecida', 'tipos_credencial']) assert.ok(k in sonda.json.resultado, `agente.sondar.${k}`);
      const def = await ana('PATCH', '/api/v1/sessoes/s-login', { modelo: 'modelo-b' });
      assert.ok(def.json.resultado.modo, 'sessao.definir: modo obrigatório');
      const fila = await ana('GET', '/api/v1/sessoes/s-login/fila');
      assert.equal('resultado' in fila.json, false, 'GET /fila não usa o envelope resultado no esquema');
      const resp = await ana('POST', `/api/v1/permissoes/${p.pedido}/responder`, { sessao: 's-login', turno: p.turno, resumo: p.resumo, opcao: 'allow_once' });
      assert.equal('resultado' in resp.json, false, 'RespostaPermissao sem envelope');
      await sim_('reiniciar');
    });

    test('GET /api/v1/nos: usuária comum autorizada não dona sem autorizados e com ultimo_estado; administrador fora da lista com autorizados e ultimo_estado null (S-22)', async () => {
      await sim_('reiniciar');
      const daBia = Object.fromEntries((await bia('GET', '/api/v1/nos')).json.nos.map((n) => [n.no, n]));
      assert.deepEqual(Object.keys(daBia).sort(), ['no-reserva', 'no-servidor-bia'], 'só nós que bia usa ou administra');
      const reserva = daBia['no-reserva'];
      assert.equal(reserva.dono, 'ana');
      assert.equal('autorizados' in reserva, false, 'autorizados omitido para usuária comum não dona');
      assert.ok(reserva.ultimo_estado && typeof reserva.ultimo_estado === 'object', 'ultimo_estado preenchido');
      assert.deepEqual(daBia['no-servidor-bia'].autorizados, [], 'dona recebe a lista do próprio nó');
      const daAna = Object.fromEntries((await ana('GET', '/api/v1/nos')).json.nos.map((n) => [n.no, n]));
      assert.deepEqual(daAna['no-servidor-bia'].autorizados, [], 'administrador recebe autorizados');
      assert.equal(daAna['no-servidor-bia'].ultimo_estado, null, 'administrador fora de autorizados: ultimo_estado null');
      assert.deepEqual(daAna['no-reserva'].autorizados, ['bia']);
      // o servidor confirma o que o portal deduz
      await sim_('conexao', { no: 'no-reserva', estado_conexao: 'conectado' });
      assert.equal((await bia('GET', '/api/v1/nos/no-reserva/estado')).status, 200, 'bia autorizada consulta');
      assert.equal((await bia('POST', '/api/v1/nos/no-reserva/sondar', { agente: 'claude' })).status, 200, 'bia autorizada sonda');
      assert.equal((await ana('GET', '/api/v1/nos/no-servidor-bia/estado')).status, 403, 'administrador fora da lista: 403');
      assert.equal((await bia('GET', '/api/v1/nos/no-estacao/estado')).status, 404, 'nó invisível para bia');
      // portal sobre as respostas reais
      const des = instalarDomFalso();
      try {
        estado.eu = { pessoa: 'bia', nome: 'Bia', papel: 'usuario' };
        const nosBia = (await bia('GET', '/api/v1/nos')).json.nos;
        const r = nosBia.find((n) => n.no === 'no-reserva');
        assert.equal(souDonoOuAutorizado(r), true, 'usuária comum autorizada pode usar o nó');
        assert.match(rotuloRelacao(r).textContent, /^autorizado/);
        assert.equal(linhaAutorizados(r), null, 'linha autorizados: omitida');
        const cartao = VistaNos.prototype.cartaoNo.call({ resultados: new Map(), aoNovaSessao() {} }, r);
        assert.doesNotMatch(cartao.textContent, /autorizados:/, 'sem "autorizados:" no cartão');
        assert.ok(cartao.querySelector('button[data-acao="sondar"]') && cartao.querySelector('button[data-acao="abrir-no"]'), 'ações de S-22 disponíveis');
        assert.equal(cartao.querySelector('button[data-acao="autorizados"]'), null, 'não gere autorizados (S-21)');
        const propria = nosBia.find((n) => n.no === 'no-servidor-bia');
        assert.match(linhaAutorizados(propria).textContent, /^autorizados: nenhum$/);
        assert.match(rotuloRelacao(propria).textContent, /você é dono/);
        estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador' };
        const nosAna = (await ana('GET', '/api/v1/nos')).json.nos;
        const alheio = nosAna.find((n) => n.no === 'no-servidor-bia');
        assert.equal(souDonoOuAutorizado(alheio), false, 'administrador fora de autorizados não pode usar (S-22)');
        assert.match(rotuloRelacao(alheio).textContent, /^máquina de bia$/);
        const cAlheio = VistaNos.prototype.cartaoNo.call({ resultados: new Map(), aoNovaSessao() {} }, alheio);
        assert.equal(cAlheio.querySelector('button[data-acao="sondar"]'), null);
        assert.equal(cAlheio.querySelector('button[data-acao="abrir-no"]'), null);
        assert.match(cAlheio.textContent, /mesmo para administrador/);
        assert.match(cAlheio.textContent, /autorizados: nenhum/, 'administrador vê a lista que o servidor manda');
      } finally {
        limparEstado();
        des();
        await sim_('reiniciar');
      }
    });

    test('Leo #5829: renomear máquina (dono ou administrador), nome no lugar do hostname e hostname como detalhe', async () => {
      try {
        // dona renomeia; a lista devolve `nome` e mantém `maquina`
        const r = await bia('PATCH', '/api/v1/nos/no-servidor-bia', { nome: '  kvm-1 ' });
        assert.equal(r.status, 200);
        assert.deepEqual([r.json.nome, r.json.maquina], ['kvm-1', 'servidor-bia']);
        // autorizada não dona: 403; nó invisível: 404; inválido: 400
        assert.equal((await bia('PATCH', '/api/v1/nos/no-reserva', { nome: 'da-bia' })).status, 403);
        assert.equal((await bia('PATCH', '/api/v1/nos/no-estacao', { nome: 'da-bia' })).status, 404);
        for (const nome of ['k'.repeat(41), 'kvm\n1', 'kvm\u202e1', 'kvm\u200b1', 7]) {
          assert.equal((await bia('PATCH', '/api/v1/nos/no-servidor-bia', { nome })).status, 400, JSON.stringify(nome));
        }
        const des = instalarDomFalso();
        try {
          estado.eu = { pessoa: 'bia', nome: 'Bia', papel: 'usuario' };
          estado.nos = (await bia('GET', '/api/v1/nos')).json.nos;
          const propria = estado.nos.find((n) => n.no === 'no-servidor-bia');
          assert.deepEqual([propria.nome, propria.maquina], ['kvm-1', 'servidor-bia']);
          assert.equal(rotuloNo(propria), 'kvm-1');
          assert.equal(nomeMaquina('no-servidor-bia'), 'kvm-1', 'cartões e cabeçalhos usam o nome');
          assert.equal(nomeMaquina('no-reserva'), 'reserva', 'sem nome: o hostname');
          assert.equal(nomeMaquina('no-desconhecido'), 'no-desconhecido', 'nó fora da lista: o id');
          assert.equal(nomeMaquina(''), '');
          const cartao = VistaNos.prototype.cartaoNo.call({ resultados: new Map(), aoNovaSessao() {} }, propria);
          assert.equal(cartao.querySelector('h2').textContent, 'kvm-1');
          assert.match(cartao.querySelector('[data-hostname]').textContent, /^hostname servidor-bia$/);
          assert.ok(cartao.querySelector('button[data-acao="renomear"]'), 'dona vê Renomear');
          const alheio = VistaNos.prototype.cartaoNo.call({ resultados: new Map(), aoNovaSessao() {} }, estado.nos.find((n) => n.no === 'no-reserva'));
          assert.equal(alheio.querySelector('button[data-acao="renomear"]'), null, 'autorizada não renomeia');
          assert.equal(alheio.querySelector('[data-hostname]'), null, 'sem nome, o hostname já é o título');
          // validação na tela, igual à do servidor
          assert.equal(erroNomeNo('kvm-1'), '');
          assert.equal(erroNomeNo(''), '', 'vazio volta ao hostname');
          assert.equal(erroNomeNo('á'.repeat(40)), '', 'conta caractere, não byte');
          assert.match(erroNomeNo('k'.repeat(41)), /até 40/);
          assert.match(erroNomeNo('kvm\u202e1'), /invisível/);
          // limpar volta ao hostname
          assert.equal((await bia('PATCH', '/api/v1/nos/no-servidor-bia', { nome: null })).status, 200);
          estado.nos = (await bia('GET', '/api/v1/nos')).json.nos;
          assert.equal(nomeMaquina('no-servidor-bia'), 'servidor-bia');
        } finally {
          limparEstado();
          des();
        }
      } finally {
        await sim_('reiniciar');
      }
    });

    test('equipe multi-agente (6 estados, parados vs erros, superada e mae) valida contra api-v1.schema.json', async () => {
      try {
        const cEq = await sim_('cenario', { nome: 'multi_agente' });
        assert.equal(cEq.mae, 's-eq-mae');
        const l = await ana('GET', '/api/v1/sessoes');
        assert.equal(l.status, 200);
        assert.deepEqual(validarResposta(API, 'GET', '/api/v1/sessoes', l.status, l.json).erros, []);
        const mae = l.json.sessoes.find((s) => s.sessao === 's-eq-mae');
        assert.ok(mae && mae.equipe);
        assert.equal(mae.equipe.resumo.trabalhando, 2, 'filha direta + subchat nível 2');
        assert.equal(mae.equipe.resumo.esperando, 1);
        assert.equal(mae.equipe.resumo.enfileirados, 1);
        assert.equal(mae.equipe.resumo.parados, 1, 'parados separado de erros');
        assert.equal(mae.equipe.resumo.erros, 1, 'erro superado não entra em erros');
        assert.ok(mae.equipe.delegados.some((d) => d.sessao === 's-eq-pesq-ant' && d.superada === true));
        const detMae = await ana('GET', '/api/v1/sessoes/s-eq-mae');
        assert.deepEqual(validarResposta(API, 'GET', '/api/v1/sessoes/s-eq-mae', detMae.status, detMae.json).erros, []);
        const detFilha = await ana('GET', '/api/v1/sessoes/s-eq-front');
        assert.equal(detFilha.json.sessao.equipe.mae.sessao, 's-eq-mae');
        // S-23: Bia não pode vincular filha à sessão da Ana
        const cross = await bia('POST', '/api/v1/sessoes', {
          no: 'no-servidor-bia',
          agente: 'claude',
          perfil: 'pessoal',
          pasta: '/home/ana/projetos/x',
          modo: { classe: 'pergunta_sempre' },
          sessao_mae: 's-eq-mae',
        });
        assert.equal(cross.status, 403);
      } finally {
        await sim_('reiniciar');
      }
    });
  });

  test('souDonoOuAutorizado: sem `autorizados`, autorizado = não é administrador e não é o dono; com a lista, só a lista (S-22, C-18; Base-3, item 3.2)', () => {
    try {
      const no = (x) => ({ no: 'n', dono: 'ana', estado_conexao: 'conectado', versao_motor: null, ultimo_sinal_em: null, ...x });
      estado.eu = { pessoa: 'bia', papel: 'usuario' };
      // Sem a lista: o servidor só lista à pessoa comum os nós dela e aqueles em que ela está autorizada.
      assert.equal(souDonoOuAutorizado(no({ ultimo_estado: { motor: '1' } })), true, 'comum, sem lista, com ultimo_estado');
      assert.equal(souDonoOuAutorizado(no({ ultimo_estado: null })), true, 'comum, sem lista, nó recém-pareado sem retrato');
      assert.equal(souDonoOuAutorizado(no({})), true, 'comum, sem lista, ultimo_estado ausente');
      assert.equal(souDonoOuAutorizado(no({ ultimo_estado: [] })), true, 'comum, sem lista: ultimo_estado não decide');
      assert.equal(souDonoOuAutorizado(no({ ultimo_estado: 'x' })), true, 'comum, sem lista: ultimo_estado não decide');
      // Com a lista: só a lista decide.
      assert.equal(souDonoOuAutorizado(no({ autorizados: null, ultimo_estado: { motor: '1' } })), false, 'autorizados presente e inválido: nega');
      assert.equal(souDonoOuAutorizado(no({ autorizados: [], ultimo_estado: { motor: '1' } })), false, 'lista presente sem a pessoa: nega');
      assert.equal(souDonoOuAutorizado(no({ autorizados: ['bia'], ultimo_estado: null })), true);
      assert.equal(souDonoOuAutorizado(no({ autorizados: ['carla'], ultimo_estado: null })), false, 'lista com outra pessoa: nega');
      assert.equal(souDonoOuAutorizado(no({ dono: 'bia', ultimo_estado: null })), true, 'dono');
      assert.equal(souDonoOuAutorizado(no({ dono: 'bia', autorizados: [] })), true, 'dono, mesmo com lista vazia');
      estado.eu = { pessoa: 'ana2', papel: 'administrador' };
      assert.equal(souDonoOuAutorizado(no({ ultimo_estado: { motor: '1' } })), false, 'administrador nunca é deduzido sem a lista');
      assert.equal(souDonoOuAutorizado(no({ ultimo_estado: null })), false, 'administrador sem lista e sem retrato');
      assert.equal(souDonoOuAutorizado(no({ autorizados: [], ultimo_estado: null })), false, 'administrador fora da lista');
      assert.equal(souDonoOuAutorizado(no({ autorizados: ['ana2'], ultimo_estado: null })), true, 'administrador na lista');
      assert.equal(souDonoOuAutorizado(no({ dono: 'ana2' })), true, 'administrador dono');
      estado.eu = null;
      assert.equal(souDonoOuAutorizado(no({ ultimo_estado: { motor: '1' } })), false, 'sem identidade');
      assert.equal(souDonoOuAutorizado(null), false, 'sem nó');
    } finally {
      limparEstado();
    }
  });

  test('desembrulho: resultadoDe, retratoDe e noEstadoDe', () => {
    assert.deepEqual(resultadoDe({ ok: true, resultado: { situacao: 'na_fila' }, repetida: true }), { situacao: 'na_fila' });
    assert.deepEqual(resultadoDe({ ok: true, situacao: 'x' }), { ok: true, situacao: 'x' }, 'sem envelope: o próprio corpo');
    assert.deepEqual(resultadoDe(null), {});
    assert.deepEqual(resultadoDe({ ok: true, resultado: null }), { ok: true, resultado: null });
    const ret = { sessao: 's-1', estado: 'livre', permissoes_pendentes: [] };
    assert.equal(retratoDe({ ok: true, sessao: ret }), ret);
    assert.deepEqual(retratoDe({ ok: true, sessao: 's-1', resultado: {} }), { ok: true, sessao: 's-1', resultado: {} }, 'sessao em texto (POST /sessoes) não é retrato');
    assert.equal(retratoDe(null), null);
    assert.deepEqual(noEstadoDe({ ok: true, resultado: { motor: '1.4.0' } }), { motor: '1.4.0' });
    assert.deepEqual(noEstadoDe({ ok: true, no_estado: { motor: '1' } }), { motor: '1' });
    assert.equal(noEstadoDe({ ok: true, estado: 'conectado' }), null, 'texto nunca vira ultimo_estado');
  });

  test('Conversa: abrir()/recarregarRetrato() desembrulham dados.sessao e registram permissoes_pendentes', async () => {
    const des = instalarDomFalso();
    const orig = { sessao: api.sessao, eventos: api.eventos };
    try {
      const perm = (pedido) => ({ pedido, sessao: 's-t2', no: 'no-estacao', turno: 't1', chamada: 'c1', tipo_ferramenta: 'editar', titulo: 'Editar', conteudo_cru: {}, resumo: `hmac-sha256:${'A'.repeat(43)}`, caminhos: [], fora_da_pasta: false, opcoes: [], vence_em: '2026-11-27T12:00:00Z', sinais_texto: [], mascarado: false });
      let retrato = { sessao: 's-t2', no: 'no-estacao', titulo: 'Tela 2', estado: 'esperando_permissao', fila: { parada: false, itens: [] }, permissoes_pendentes: [perm('p-1')], ultimo_evento_id: 0 };
      api.sessao = async () => ({ status: 200, dados: { ok: true, sessao: retrato } });
      api.eventos = async () => ({ dados: { ok: true, eventos: [], mais: false, ultimo_evento_id: 0 } });
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-t2', raiz, {});
      c.iniciarFluxo = () => {};
      await c.abrir();
      assert.equal(c.info.titulo, 'Tela 2', 'retrato desembrulhado de dados.sessao');
      assert.equal(c.info.estado, 'esperando_permissao');
      assert.ok(estado.permissoes.has('p-1'), 'permissoes_pendentes registradas');
      assert.equal(estado.permissoes.get('p-1').p.sessao, 's-t2');
      retrato = { ...retrato, titulo: 'Tela 2 recarregada', permissoes_pendentes: [perm('p-1'), perm('p-2')] };
      await c.recarregarRetrato();
      assert.equal(c.info.titulo, 'Tela 2 recarregada');
      assert.ok(estado.permissoes.has('p-2'), 'recarga também lê permissoes_pendentes');
      // nome antigo continua aceito (servidor anterior)
      c.aplicarDetalhe({ sessao: 's-t2', permissoes: [perm('p-3')] }, { renderizar: false });
      assert.ok(estado.permissoes.has('p-3'));
      // contagem (ItemSessao) não é lista: ignorada sem erro
      c.aplicarDetalhe({ sessao: 's-t2', permissoes_pendentes: 4 }, { renderizar: false });
      c.fechar();
      await new Promise((r) => setTimeout(r, FLUXO_RESERVA_MS + 50)); // reserva do SSE (W-21) sem DOM removido
      raiz.remove();
    } finally {
      api.sessao = orig.sessao;
      api.eventos = orig.eventos;
      limparEstado();
      des();
    }
  });

  test('Conversa: enviar() e definir() leem r.dados.resultado (POST /mensagens, PATCH /sessoes/{s})', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const pedidos = [];
    let proxima = null;
    globalThis.fetch = async (url, op) => {
      pedidos.push({ url, metodo: op.method, chave: op.headers['Idempotency-Key'] });
      return new Response(JSON.stringify(proxima), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    try {
      const avisos = document.createElement('div');
      avisos.setAttribute('id', 'avisos');
      document.body.append(avisos);
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-t2', raiz, {});
      proxima = { ok: true, resultado: { situacao: 'na_fila', item: 'i-1', posicao: 3 } };
      c.texto.value = 'oi';
      await c.enviar();
      assert.equal(pedidos.at(-1).url, '/api/v1/sessoes/s-t2/mensagens');
      assert.match(avisos.textContent, /Pedido na fila \(posição 3\)\./, 'posição lida de resultado');
      proxima = { ok: true, resultado: { modo: { id: 'plan', classe: 'planejamento' }, modelo: 'modelo-b', esforco: 'alto' }, repetida: false };
      const sel = { value: 'modelo-b', disabled: false, attrs: {}, getAttribute(k) { return this.attrs[k] ?? null; }, setAttribute(k, v) { this.attrs[k] = v; } };
      await c.definir('modelo', sel);
      assert.equal(pedidos.at(-1).metodo, 'PATCH');
      assert.deepEqual(c.info.modo, { id: 'plan', classe: 'planejamento' }, 'modo de resultado');
      assert.equal(c.info.modelo, 'modelo-b');
      assert.equal(c.info.esforco, 'alto');
      c.fechar();
      raiz.remove();
      avisos.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('W-24, C-22 (Base-3b, item 1): texto e anexos novos digitados com o envio em voo ficam na caixa', async () => {
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const pedidos = [];
    const pendentes = [];
    globalThis.fetch = (url, op) => {
      pedidos.push({ url, corpo: JSON.parse(op.body) });
      return new Promise((resolve) => pendentes.push(() => resolve(new Response(JSON.stringify({ ok: true, resultado: { situacao: 'iniciado' } }), { status: 200, headers: { 'content-type': 'application/json' } }))));
    };
    const esperarPedidos = async (n) => {
      for (let i = 0; i < 200 && pedidos.length < n; i++) await new Promise((r) => setTimeout(r, 1));
      assert.equal(pedidos.length, n, `${n} POST /mensagens`);
    };
    try {
      const avisos = document.createElement('div');
      avisos.setAttribute('id', 'avisos');
      document.body.append(avisos);
      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-3b', raiz, {});
      const anexo = (nome) => ({ nome, tamanho: 3, anexo: { tipo: 'texto', texto: 'abc', nome } });

      // A em voo; a pessoa digita B e anexa outro arquivo; A termina → B e o anexo novo ficam.
      c.texto.value = 'rápido um';
      const a1 = anexo('a.txt');
      c.anexos = [a1];
      const envioA = c.enviar();
      await esperarPedidos(1);
      c.texto.value = 'rápido dois';
      c.texto.dispatch('input');
      const a2 = anexo('b.txt');
      c.anexos.push(a2);
      pendentes.shift()();
      await envioA;
      assert.equal(c.texto.value, 'rápido dois', 'o texto digitado durante o envio fica');
      assert.deepEqual(c.anexos, [a2], 'só sai o anexo que foi mandado');
      assert.equal(pedidos[0].corpo.texto, 'rápido um');
      assert.deepEqual(pedidos[0].corpo.anexos.map((a) => a.nome), ['a.txt']);
      assert.equal(c.btEnviar.disabled, false);

      // O clique seguinte manda B (não acha a caixa vazia).
      const envioB = c.enviar();
      await esperarPedidos(2);
      assert.equal(pedidos[1].corpo.texto, 'rápido dois');
      assert.deepEqual(pedidos[1].corpo.anexos.map((a) => a.nome), ['b.txt']);
      pendentes.shift()();
      await envioB;
      assert.equal(c.texto.value, '', 'nada digitado no meio: a caixa limpa');
      assert.deepEqual(c.anexos, [], 'e os anexos mandados saem');

      // Caso normal, sem anexo: nada digitado durante o envio → limpa.
      c.texto.value = 'rápido três';
      const envioC = c.enviar();
      await esperarPedidos(3);
      pendentes.shift()();
      await envioC;
      assert.equal(c.texto.value, '');
      assert.equal(c.envio, null);

      // Mesmo texto redigitado igual durante o envio: é o mesmo texto, então sai.
      c.texto.value = 'quatro';
      const envioD = c.enviar();
      await esperarPedidos(4);
      c.texto.value = 'quatro e mais';
      c.texto.value = 'quatro';
      pendentes.shift()();
      await envioD;
      assert.equal(c.texto.value, '');

      // Rascunho (C-30): o que main.js guarda num 401 é o valor da caixa, que já segue a regra.
      const main = readFileSync(join(WEB, 'ativos', 'js', 'main.js'), 'utf8');
      assert.match(main, /rascunho = \{ pessoa: estado\.eu\.pessoa, sessao: conversa\.sessao, texto: conversa\.texto\.value \}/);
      c.fechar();
      raiz.remove();
      avisos.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      limparEstado();
      des();
    }
  });

  test('C-11: login por conta com maxlength="128" em pessoa e minlength="12" maxlength="128" em senha (= esquema)', () => {
    const des = instalarDomFalso();
    try {
      const { pessoa, senha } = camposConta();
      assert.equal(pessoa.getAttribute('name'), 'pessoa');
      assert.equal(pessoa.getAttribute('maxlength'), '128');
      assert.equal(pessoa.hasAttribute('minlength'), false);
      assert.equal(senha.getAttribute('type'), 'password');
      assert.equal(senha.getAttribute('minlength'), '12');
      assert.equal(senha.getAttribute('maxlength'), '128');
      const corpo = API.paths['/api/v1/sessao-web/entrar'].post.requestBody.content['application/json'].schema.properties.senha;
      assert.equal(String(corpo.minLength), senha.getAttribute('minlength'), 'minLength do esquema');
      assert.equal(String(corpo.maxLength), senha.getAttribute('maxlength'), 'maxLength do esquema');
      const main = readFileSync(join(WEB, 'ativos', 'js', 'main.js'), 'utf8');
      assert.match(main, /const \{ pessoa, senha \} = camposConta\(\);/, 'main.js usa camposConta() no formulário de conta');
    } finally {
      des();
    }
  });
});

// =====================================================================
// Entrega Tela-3 · Casca N1b do Orquestrador (W-30..W-42)
// =====================================================================
describe('Entrega Tela-3 · Casca N1b do Orquestrador (W-30..W-42)', () => {
  test('W-30 / W-31: marca CorpPane (#3613), ícone agente chefe dourado sem style=, manifesto e barra 2 linhas com 9 áreas + Configurações', () => {
    const html = readFileSync(join(WEB, 'index.html'), 'utf8');
    const man = JSON.parse(readFileSync(join(WEB, 'manifest.webmanifest'), 'utf8'));
    const svg = readFileSync(join(WEB, 'ativos', 'icone.svg'), 'utf8');
    assert.match(html, /<title>CorpPane<\/title>/);
    assert.equal(man.name, 'CorpPane');
    assert.equal(man.short_name, 'CorpPane');
    assert.match(svg, /aria-label="CorpPane"/);
    // : nome visível só via PRODUTO (util.js) e a cópia do service worker, sem "Orquestrador" em texto de tela
    const util = readFileSync(join(WEB, 'ativos', 'js', 'util.js'), 'utf8');
    const sw = readFileSync(join(WEB, 'ativos', 'js', 'lazy', 'n3a-sw.js'), 'utf8');
    assert.match(util, /export const PRODUTO = 'CorpPane';/);
    assert.match(sw, /\nconst PRODUTO = 'CorpPane';/);
    assert.doesNotMatch(html.replace(/<!--[\s\S]*?-->/g, ''), /Orquestrador/);
    for (const f of ['main.js', 'lazy/n3a-sw.js', 'lazy/n3a-porti.js', 'lazy/novaSessao.js', 'lazy/nos.js', 'lazy/config.js']) {
      const fonte = readFileSync(join(WEB, 'ativos', 'js', f), 'utf8').replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:])\/\/.*$/gm, '$1');
      assert.doesNotMatch(fonte, /['`][^'`\n]*\bOrquestrador\b[^'`\n]*['`]/, `texto visível com Orquestrador em ${f}`);
    }
    assert.equal(man.background_color, extrairTokens(CSS).claro.tokens['--fundo']);
    assert.equal(man.theme_color, extrairTokens(CSS).claro.tokens['--marca']);
    // : o PWA instala com PNG próprio do CorpPane (ativos/pwa/); o icone.svg segue só na tela.
    assert.ok(man.icons.every((i) => i.src.startsWith('/ativos/pwa/') && i.type === 'image/png'));
    assert.match(svg, /viewBox="0 0 256 256"/);
    assert.match(svg, /shape-rendering="crispEdges"/);
    assert.match(svg, /#f59e0b/i);
    assert.match(svg, /#facc15/i);
    assert.doesNotMatch(svg, /#6D4AFF|#8568FF/i);
    assert.doesNotMatch(svg, /\sstyle\s*=/);
    for (const id of ['aba-caixa', 'aba-porti', 'aba-subir', 'aba-conversas', 'aba-equipe', 'aba-agenda', 'aba-conhecimento', 'aba-arquivos', 'aba-navegador', 'aba-terminal', 'aba-apps', 'aba-conexoes', 'aba-config']) {
      assert.ok(html.includes(`id="${id}"`), `aba obrigatória ausente: ${id}`);
    }
    for (const id of ['rail', 'bt-area', 'menu-area', 'painel-lat', 'divisor-lat', 'palco-abas', 'bt-nos-topo', 'pop-maquinas', 'bt-pessoa', 'menu-pessoa', 'bt-mob-menu', 'bt-mob-abas', 'mob-barra', 'folha-abas']) {
      assert.ok(html.includes(`id="${id}"`), `controle obrigatório da casca ausente: ${id}`);
    }
    // Pedido (Leo, 04/12/2026): a barra lateral não tem mais o botão "Novo pedido";
    // o pedido novo se escreve no compositor da Caixa (Alt+N e a busca seguem levando até ele).
    assert.doesNotMatch(html, /id="bt-novo-pedido"|rail-novo/);
    assert.doesNotMatch(html, /<span class="marca-nome">Portal<\/span>/);
    assert.doesNotMatch(html, />Sessões</);
    assert.doesNotMatch(html, />Nós</);
  });

  test('W-33..W-35: VistaCaixa monta compositor seguro (S-22 + pergunta_sempre), Trabalhando agora e 6 sub-vistas', async () => {
    const { VistaCaixa } = await import(new URL('../crates/servico/web/ativos/js/caixa.js', import.meta.url));
    const des = instalarDomFalso();
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };
      estado.nosSituacao = 'ok';
      estado.nos = [
        {
          no: 'no-ana', maquina: 'estacao-ana', dono: 'ana', estado_conexao: 'conectado', autorizados: [],
          ultimo_estado: {
            agentes: [{ agente: 'claude', instalado: true }, { agente: 'codex', instalado: true }],
            perfis: [{ nome: 'pessoal', agente: 'claude', tipo: 'assinatura', estado: 'valido' }],
            politica: { valida: true, pastas_permitidas: ['/home/ana/projetos'], modos_permitidos: ['pergunta_sempre', 'aceita_edicoes', 'sem_permissao'] },
          },
        },
        { no: 'no-bia', maquina: 'servidor-bia', dono: 'bia', estado_conexao: 'conectado', autorizados: [], ultimo_estado: null },
      ];
      estado.sessoesSituacao = 'ok';
      estado.sessoes.set('s-1', { sessao: 's-1', titulo: 'Corrigir login', agente: 'claude', no: 'no-ana', pasta: '/home/ana/projetos', estado: 'rodando', ultima_atividade: new Date().toISOString() });
      estado.sessoes.set('s-2', { sessao: 's-2', titulo: 'Build falhou', agente: 'codex', no: 'no-ana', pasta: '/home/ana/projetos', estado: 'erro', ultima_atividade: new Date().toISOString() });
      estado.sessoes.set('s-3', { sessao: 's-3', titulo: 'Entrega antiga', agente: 'claude', no: 'no-ana', pasta: '/home/ana/projetos', estado: 'fechada', ultima_atividade: new Date().toISOString() });

      const raiz = document.createElement('div');
      document.body.append(raiz);
      const vc = new VistaCaixa(raiz, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.render();
      // S-22: Onde lista só no-ana (nunca no-bia)
      const opsNo = [...vc.selNo.querySelectorAll('option')].map((o) => o.value);
      assert.deepEqual(opsNo, ['no-ana'], 'Onde omite máquina em que admin não é dono nem autorizado');
      assert.equal(vc.selModo.value, 'pergunta_sempre', 'modo padrão é pergunta_sempre, nunca sem_permissao');
      // N3-A (W-83): Anexar e Agendar funcionam; o módulo carrega no primeiro toque
      assert.notEqual(vc.btAnexar.disabled, true, 'Anexar operante');
      assert.notEqual(vc.btAgendar.disabled, true, 'Agendar operante');
      // Trabalhando agora: 1 sessão ativa (s-1) com canvas 16×16 e .ag-ativo
      assert.equal(vc.agoraCont.textContent, '1');
      assert.equal(vc.agoraFaixa.querySelectorAll('.agora-cartao').length, 1);
      assert.equal(vc.agoraFaixa.querySelectorAll('canvas.av').length, 1);
      assert.equal(vc.agoraFaixa.querySelectorAll('.ag-ativo').length, 1);
      // 6 sub-vistas com contagens reais
      assert.equal(vc.chips.get('todos').cont.textContent, '3');
      assert.equal(vc.chips.get('aberto').cont.textContent, '1');
      assert.equal(vc.chips.get('rodando').cont.textContent, '1');
      assert.equal(vc.chips.get('parou').cont.textContent, '1');
      assert.equal(vc.chips.get('concluidos').cont.textContent, '1');
      raiz.remove();
    } finally {
      limparEstado();
      des();
    }
  });

  test('W-36 / W-40: VistaPorTi (6 sub-vistas + Dúvidas vivas), VistaAreaRoteiro (Onda 2/3 honestos) e VistaConfig (Conta + Áreas + tema + Sair)', async () => {
    const { VistaPorTi } = await import(new URL('../crates/servico/web/ativos/js/lazy/vista-porti.js', import.meta.url));
    const { VistaAreaRoteiro } = await import(new URL('../crates/servico/web/ativos/js/lazy/areas.js', import.meta.url));
    const { VistaConfig } = await import(new URL('../crates/servico/web/ativos/js/lazy/config.js', import.meta.url));
    const des = instalarDomFalso();
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', nome: 'Ana Silva', papel: 'administrador', modo_auth: 'cookie', tipo_ator: 'pessoa' };
      estado.permissoesSituacao = 'ok';
      estado.sessoesSituacao = 'ok';
      // Leo: `entregue` (já respondida e entregue ao agente) e `descartada` não são pendência.
      estado.orqDuvidas = [
        { id: 'd-1', pergunta: 'Aprovar ajuste de orçamento?', opcoes: ['Aprovar'] },
        { id: 'd-2', estado: 'entregue', pergunta: 'Dúvida já entregue ao agente?', opcoes: ['Sim'] },
        { id: 'd-3', estado: 'descartada', pergunta: 'Dúvida descartada?', opcoes: ['Sim'] },
        { id: 'd-4', estado: 'respondida', pergunta: 'Dúvida respondida?', opcoes: ['Sim'] },
      ];
      assert.equal(contarDuvidasAbertas(), 1, 'selo conta só a aberta');
      estado.sessoes.set('s-err', { sessao: 's-err', titulo: 'Deploy travado', agente: 'claude', no: 'no-ana', estado: 'erro', ultima_atividade: new Date().toISOString() });

      const clicar = (el) => el.dispatch('click');
      const rPt = document.createElement('div');
      document.body.append(rPt);
      const vp = new VistaPorTi(rPt, { aoRecarregar() {} });
      vp.render();
      assert.equal(vp.abas.size, 4, 'Por ti com 4 grupos primários');
      assert.equal(vp.abas.get('paradas').cont.textContent, '1');
      assert.equal(vp.chipsEls.get('duvidas').cont.textContent, '1');
      clicar(vp.chipsEls.get('duvidas').bt);
      assert.match(rPt.textContent, /Aprovar ajuste de orçamento/);
      assert.doesNotMatch(rPt.textContent, /já entregue|descartada\?|respondida\?/, '#5825: só a aberta aparece');
      clicar(vp.abas.get('avisos').bt);
      assert.match(rPt.textContent, /Nenhum aviso|avisos/i);
      clicar(vp.abas.get('paradas').bt);
      assert.match(rPt.textContent, /Deploy travado/);
      rPt.remove();

      for (const area of ['arquivos', 'navegador', 'terminal']) {
        const ra = document.createElement('div');
        document.body.append(ra);
        const va = new VistaAreaRoteiro(ra, area);
        va.render();
        assert.ok(ra.querySelector('.em-breve'), `${area} exibe estado vazio honesto`);
        assert.doesNotMatch(ra.textContent, /Lia|Rui|Beto|Téo|Nora/, `${area} sem nomes inventados`);
        ra.remove();
      }

      let saiu = false;
      let temaEscolhido = 'sistema';
      const rc = document.createElement('div');
      document.body.append(rc);
      const vc = new VistaConfig(rc, {
        aoSair: () => { saiu = true; },
        aoMudarTema: (t) => { temaEscolhido = t; },
        obterPreferenciaTema: () => temaEscolhido,
      });
      vc.render();
      assert.match(rc.textContent, /Ana Silva/);
      assert.match(rc.textContent, /administrador/);
      assert.equal(rc.querySelector('[data-tema-config]'), null, 'tema consolidado em Aparência');
      clicar(rc.querySelector('[data-acao="ir-aparencia"]'));
      clicar(rc.querySelector('[data-tema-config="escuro"]'));
      assert.equal(temaEscolhido, 'escuro');
      vc.definirSecao('conta');
      clicar(rc.querySelector('[data-acao="sair-conta"]'));
      assert.equal(saiu, true);
      rc.remove();
    } finally {
      limparEstado();
      des();
    }
  });
});

// =====================================================================
// Multi-agente no Portal Web (/ paridade Desktop v0.3.49)
// =====================================================================
describe('Multi-agente · 6 estados, 4 papéis, superada, 0% CPU estático e SSE equipe.atualizada', () => {
  test('ordenação obrigatória, parados vs erros separados, superada fora do resumo e chave de avatar por slug', async () => {
    const ma = await import(new URL('../crates/servico/web/ativos/js/multiAgente.js', import.meta.url));
    const eq = ma.normalizarEquipe({
      mae: { sessao: 's-mae', titulo: 'Coordenação', agente: 'claude', slug: 'coordenador', nome: 'Coordenador' },
      delegados: [
        { sessao: 's-ok', slug: 'dev', nome: 'Dev', tipo: 'revisao', papel: 'revisor', estado: 'concluido', parecer: 'aprovado', atualizado_em: '2026-11-28T10:00:00Z' },
        { sessao: 's-parou', slug: 'midia', nome: 'Mídia', tipo: 'repasse', papel: 'delegado', estado: 'parou', atualizado_em: '2026-11-28T10:01:00Z' },
        { sessao: 's-fila', slug: 'infra', nome: 'Infra', tipo: 'repasse', papel: 'delegado', estado: 'enfileirado', atualizado_em: '2026-11-28T10:02:00Z' },
        { sessao: 's-esp', slug: 'revisor', nome: 'Revisor', tipo: 'revisao', papel: 'revisor', estado: 'esperando', atualizado_em: '2026-11-28T10:03:00Z' },
        { sessao: 's-err', slug: 'operador', nome: 'Operador', tipo: 'repasse', papel: 'delegado', estado: 'erro', atualizado_em: '2026-11-28T10:04:00Z' },
        { sessao: 's-trab', slug: 'frontend', nome: 'Frontend', tipo: 'repasse', papel: 'delegado', estado: 'trabalhando', atualizado_em: '2026-11-28T10:05:00Z' },
        { sessao: 's-ant', slug: 'pesquisa', nome: 'Pesquisa', tipo: 'consulta', papel: 'delegado', estado: 'erro', superada: true, atualizado_em: '2026-11-28T09:00:00Z' },
      ],
    });
    assert.deepEqual(eq.delegados.map((d) => d.estado), ['trabalhando', 'erro', 'esperando', 'enfileirado', 'parou', 'concluido']);
    assert.equal(eq.superadas.length, 1);
    assert.equal(eq.superadas[0].sessao, 's-ant');
    assert.deepEqual(eq.resumo, { total: 6, trabalhando: 1, enfileirados: 1, esperando: 1, concluidos: 1, parados: 1, erros: 1 });
    assert.equal(ma.chaveAvatarParticipante(eq.delegados[0]), 'frontend');
    assert.equal(ma.chaveAvatarParticipante({ agente: 'claude', sessao: 's-x' }), 'claude');
    assert.equal(ma.chaveAvatarParticipante({ sessao: 's-y' }), 's-y');
    assert.equal(aparencia(ma.chaveAvatarParticipante(eq.delegados[0])).paleta, PRESETS.frontend.paleta);

    // parados NUNCA entra em erros nem gera badge vermelho N!
    const soParados = { total: 2, trabalhando: 0, enfileirados: 0, esperando: 0, concluidos: 1, parados: 1, erros: 0 };
    assert.deepEqual(ma.pilulaResumoEquipe(soParados), { texto: '1 parado · 2 delegados', compacto: '1 par. · 2', tom: 'vez' });
    assert.equal(ma.indicadorCabecalhoEquipe(soParados), null);
    const soErros = { total: 2, trabalhando: 0, enfileirados: 0, esperando: 0, concluidos: 1, parados: 0, erros: 1 };
    assert.deepEqual(ma.pilulaResumoEquipe(soErros), { texto: '1 erro · 2 delegados', compacto: '1 erro · 2', tom: 'erro' });
    assert.equal(ma.indicadorCabecalhoEquipe(soErros).texto, '1!');
    assert.equal(ma.indicadorCabecalhoEquipe(soErros).tom, 'erro');
    const todosOk = { total: 2, trabalhando: 0, enfileirados: 0, esperando: 0, concluidos: 2, parados: 0, erros: 0 };
    assert.equal(ma.indicadorCabecalhoEquipe(todosOk), null);
    assert.equal(ma.pilulaResumoEquipe(todosOk).tom, 'neutro');
    assert.equal(ma.tooltipParticipante({ slug: 'frontend', nome: 'Frontend', papel: 'delegado', estado: 'trabalhando', assunto: 'Ajuste', sessao: 's-1' }).split('\n').length, 3);

    // Prioridade unificada (conector, pílula e chips): trabalhando → erro → esperando → enfileirado → parou → concluido
    const erroMaisFila = { total: 2, trabalhando: 0, enfileirados: 1, esperando: 0, concluidos: 0, parados: 0, erros: 1 };
    assert.equal(ma.estadoDominante({ resumo: erroMaisFila }), 'erro', '1 erro + 1 fila: conector fica vermelho estático (erro)');
    assert.equal(ma.pilulaResumoEquipe(erroMaisFila).tom, 'erro', '1 erro + 1 fila: pílula vermelha');
    const espMaisParou = { total: 2, trabalhando: 0, enfileirados: 0, esperando: 1, concluidos: 0, parados: 1, erros: 0 };
    assert.equal(ma.estadoDominante({ resumo: espMaisParou }), 'esperando');
    assert.equal(ma.pilulaResumoEquipe(espMaisParou).texto, '1 esperando · 2 delegados');
  });

  test('0% CPU ocioso: avatares concluido/erro/parou/superada/enfileirado e modo animar:false não entram no loop', async () => {
    const ma = await import(new URL('../crates/servico/web/ativos/js/multiAgente.js', import.meta.url));
    const des = instalarDomFalso();
    const antesSet = globalThis.setInterval;
    const antesClear = globalThis.clearInterval;
    const antesAgora = Date.now;
    const timers = new Map();
    let seq = 1;
    globalThis.setInterval = (fn) => { const id = seq++; timers.set(id, fn); return id; };
    globalThis.clearInterval = (id) => timers.delete(id);
    Date.now = () => antesAgora.call(Date) + 10000;
    const nos = [];
    const io = IOFalso.instancias.at(-1);
    if (io) io.disparar([...io.alvos], false);
    try {
      for (const est of ['concluido', 'erro', 'parou', 'enfileirado']) {
        const av = ma.criarAvatarMultiAgente({ slug: 'dev', estado: est, papel: 'delegado', superada: false });
        document.body.append(av);
        nos.push(av);
      }
      const sup = ma.criarAvatarMultiAgente({ slug: 'pesquisa', estado: 'erro', papel: 'delegado', superada: true });
      const fech = ma.criarAvatarMultiAgente({ slug: 'frontend', estado: 'trabalhando', papel: 'delegado', superada: false }, { animar: false });
      document.body.append(sup, fech);
      nos.push(sup, fech);
      if (io) io.disparar(nos.map((n) => n.querySelector('canvas')), true);

      assert.equal(estatisticasAvatares().animadosVisiveis, 0, 'nenhum estático conta como animado visível');
      assert.equal(estatisticasAvatares().loop, false, 'loop não liga quando só há estáticos');
      assert.equal(timers.size, 0, 'zero timers ativos');
      for (const n of nos) assert.equal(n.querySelector('canvas').pinturas, 1, 'pintado apenas 1 vez na criação');

      // Avatar trabalhando ativo liga o loop e anima normalmente
      const ativo = ma.criarAvatarMultiAgente({ slug: 'frontend', estado: 'trabalhando', papel: 'delegado', superada: false }, { animar: true });
      document.body.append(ativo);
      nos.push(ativo);
      if (io) io.disparar([ativo.querySelector('canvas')], true);
      assert.equal(estatisticasAvatares().animadosVisiveis, 1);
      assert.equal(estatisticasAvatares().loop, true);
      for (const fn of [...timers.values()]) fn();
      assert.equal(ativo.querySelector('canvas').pinturas, 2, 'trabalhando repinta no tique');
      for (const n of nos.slice(0, -1)) assert.equal(n.querySelector('canvas').pinturas, 1, 'estáticos seguem com 0 repaint no tique');
    } finally {
      if (io) io.disparar(nos.map((n) => n.querySelector('canvas')), false);
      for (const n of nos) n.remove();
      for (const fn of [...timers.values()]) fn();
      Date.now = antesAgora;
      globalThis.setInterval = antesSet;
      globalThis.clearInterval = antesClear;
      des();
    }
  });

  test('Conversa e SSE equipe.atualizada: atualiza badge e chips preservando modo expandida e foco', async () => {
    const { atualizarEquipeSessao } = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
    const des = instalarDomFalso();
    try {
      limparEstado();
      const eq1 = {
        mae: null,
        delegados: [
          { sessao: 's-f1', slug: 'frontend', nome: 'Frontend', tipo: 'repasse', papel: 'delegado', estado: 'trabalhando', superada: false, parecer: '', assunto: 'UI', nivel: 1, criado_em: '2026-11-28T10:00:00Z', atualizado_em: '2026-11-28T10:00:00Z' },
          { sessao: 's-f2', slug: 'revisor', nome: 'Revisor', tipo: 'revisao', papel: 'revisor', estado: 'erro', superada: true, parecer: '', assunto: 'Anterior', nivel: 1, criado_em: '2026-11-28T09:00:00Z', atualizado_em: '2026-11-28T09:00:00Z' },
        ],
        resumo: { total: 1, trabalhando: 1, enfileirados: 0, esperando: 0, concluidos: 0, parados: 0, erros: 0 },
      };
      // equipe recebida antes da listagem fica pendente e mescla quando a sessão entra
      atualizarEquipeSessao('s-ma-1', eq1);
      assert.equal(estado.sessoes.has('s-ma-1'), false, 'não cria cartão fantasma');
      estado.sessoes.set('s-ma-1', { sessao: 's-ma-1', titulo: 'Fluxo', agente: 'claude', estado: 'rodando', equipe: eq1 });

      const raiz = document.createElement('section');
      document.body.append(raiz);
      const c = new Conversa('s-ma-1', raiz, {});
      assert.equal(c.elEquipeBadge.textContent, '+1');
      assert.equal(c.modoEquipe, 'recolhida', 'faixa de equipe nasce recolhida por padrão (P1)');
      // Clique na pílula do topo abre a faixa em modo padrão
      c.elEquipeBadge.dispatch('click');
      assert.equal(c.modoEquipe, 'padrao');
      // Expande e foca o compositor
      raiz.querySelector('[data-acao="equipe-mais"]').dispatch('click');
      assert.equal(c.modoEquipe, 'expandida');
      assert.ok(raiz.querySelector('.ma-superadas-tit'));
      c.texto.focus();
      assert.equal(document.activeElement, c.texto);

      // Chega atualização SSE equipe.atualizada (delegado vira erro)
      atualizarEquipeSessao('s-ma-1', {
        ...eq1,
        delegados: [{ ...eq1.delegados[0], estado: 'erro' }, eq1.delegados[1]],
        resumo: { total: 1, trabalhando: 0, enfileirados: 0, esperando: 0, concluidos: 0, parados: 0, erros: 1 },
      });
      assert.equal(c.elEquipeBadge.textContent, '1!', 'badge muda para 1! vermelho');
      assert.equal(c.modoEquipe, 'expandida', 'modo expandida preservado');
      assert.equal(document.activeElement, c.texto, 'foco no compositor preservado');

      // WCAG 2.4.3: foco em botão de ação e chip de delegado não cai para document.body
      const btRec = raiz.querySelector('[data-acao="equipe-recolher"]');
      btRec.focus();
      btRec.dispatch('click');
      assert.equal(c.modoEquipe, 'recolhida');
      assert.equal(document.activeElement.getAttribute('data-acao'), 'equipe-expandir', 'Recolher transfere foco para Expandir');

      const btExp = raiz.querySelector('[data-acao="equipe-expandir"]');
      btExp.dispatch('click');
      assert.equal(c.modoEquipe, 'padrao');
      assert.equal(document.activeElement.getAttribute('data-acao'), 'equipe-recolher', 'Expandir transfere foco para Recolher');

      const chipF1 = raiz.querySelector('[data-abrir-sessao="s-f1"]');
      chipF1.focus();
      atualizarEquipeSessao('s-ma-1', {
        ...eq1,
        delegados: [{ ...eq1.delegados[0], estado: 'concluido' }, eq1.delegados[1]],
        resumo: { total: 1, trabalhando: 0, enfileirados: 0, esperando: 0, concluidos: 1, parados: 0, erros: 0 },
      });
      assert.equal(document.activeElement.getAttribute('data-abrir-sessao'), 's-f1', 'SSE mantém foco no chip s-f1');

      // B4: quando a faixa esvazia com o foco dentro, transfere foco para btFechar/btVoltar/btMenu/texto (nunca body)
      atualizarEquipeSessao('s-ma-1', {
        mae: null,
        delegados: [],
        resumo: { total: 0, trabalhando: 0, enfileirados: 0, esperando: 0, concluidos: 0, parados: 0, erros: 0 },
      });
      assert.notEqual(document.activeElement, document.body, 'esvaziar faixa Equipe não joga foco para body');
      assert.equal(document.activeElement, c.btFechar, 'foco vai para btFechar no esvaziamento');

      c.fechar();
      raiz.remove();
      await new Promise((r) => setTimeout(r, 80));
    } finally {
      limparEstado();
      des();
    }
  });

  test('contraste WCAG gráfico dos micro-selos (--marca-sobre sobre --ok, --vez-led e --erro) e higiene P10', () => {
    const blocos = extrairTokens(CSS);
    for (const tema of ['claro', 'escuro']) {
      const t = blocos[tema].tokens;
      for (const fundo of ['--ok', '--vez-led', '--erro']) {
        const r = contraste(lerCor(t['--marca-sobre']), lerCor(t[fundo]));
        assert.ok(r >= 3.0, `${tema}: --marca-sobre sobre ${fundo} = ${r.toFixed(2)}:1 < 3:1`);
      }
    }
    const maSrc = readFileSync(join(WEB, 'ativos', 'js', 'multiAgente.js'), 'utf8');
    const reMarcaExterna = new RegExp(['pixel', 'orbit'].join(''), 'i');
    for (const proibido of [reMarcaExterna, /dev-bot/, /dev-nota/, /dev-hp/, /growth-reels/, /suporte-nota/, /Claude Code/]) {
      assert.doesNotMatch(maSrc, proibido, `multiAgente.js sem ${proibido}`);
      assert.doesNotMatch(CSS, proibido, `app.css sem ${proibido}`);
    }
  });
});

// =====================================================================
// Redimensionamento arrastável do painel de chat
// =====================================================================
describe('Redimensionamento do painel de chat (#1570) · divisor arrastável, teclado, persistência e CSS puro', () => {
  test('index.html e app.css definem #divisor-chat acessível, faixas 25..90 sem inline style, contraste WCAG 1.4.11 e ocultação em foco/mobile', () => {
    const html = readFileSync(join(WEB, 'index.html'), 'utf8');
    const idxCol = html.indexOf('id="coluna"');
    const idxDiv = html.indexOf('id="divisor-chat"');
    const idxConv = html.indexOf('id="conversa"');
    assert.ok(idxCol > 0 && idxDiv > idxCol && idxConv > idxDiv, '#divisor-chat posicionado entre #coluna e #conversa');
    assert.match(html, /id="divisor-chat"[^>]*role="separator"/);
    assert.match(html, /id="divisor-chat"[^>]*aria-orientation="vertical"/);
    assert.match(html, /id="divisor-chat"[^>]*aria-label="Redimensionar painel da conversa"/);
    assert.match(html, /id="divisor-chat"[^>]*aria-controls="conversa"/);
    assert.match(html, /id="divisor-chat"[^>]*aria-valuemin="25"/);
    assert.match(html, /id="divisor-chat"[^>]*aria-valuemax="90"/);
    assert.match(html, /id="divisor-chat"[^>]*aria-valuenow="68"/);
    assert.match(html, /id="divisor-chat"[^>]*tabindex="0"/);
    assert.match(html, /id="divisor-chat"[^>]*\bhidden\b/);

    const CSS_DIVISOR = readFileSync(new URL('../crates/servico/web/ativos/css/lazy/divisor-chat.css', import.meta.url), 'utf8');
    for (let pct = 25; pct <= 90; pct++) {
      assert.match(
        CSS_DIVISOR,
        new RegExp(`\\.palco\\.com-conversa\\[data-chat-larg="${pct}"\\]\\s*\\{\\s*grid-template-columns:\\s*minmax\\(260px, 1fr\\) 8px clamp\\(340px, ${pct}%, calc\\(100% - 268px\\)\\);\\s*\\}`),
        `regra CSS para data-chat-larg="${pct}"`,
      );
    }
    assert.match(CSS, /\.palco\.com-conversa\.foco,\s*\.palco\.com-conversa\.foco\[data-chat-larg\]\s*\{\s*grid-template-columns:\s*minmax\(0, 1fr\);\s*\}/);
    assert.match(CSS, /\.palco\.com-conversa\.foco\s+\.coluna,\s*\.palco\.com-conversa\.foco\s*>\s*\.divisor-chat\s*\{\s*display:\s*none;\s*\}/);
    assert.match(CSS, /@media \(max-width: 1279px\)\s*\{[^}]*\.divisor-chat\s*\{\s*display:\s*none !important;\s*\}/);
    assert.match(CSS, /body\.arrastando-divisor,\s*body\.arrastando-divisor \*\s*\{[^}]*cursor:\s*col-resize !important;[^}]*user-select:\s*none !important;/);
    assert.match(CSS, /\.divisor-chat:focus-visible\s*\{[^}]*outline:\s*2px solid var\(--foco\);/);
    assert.match(CSS, /\.divisor-chat::after\s*\{[^}]*background:\s*var\(--linha-campo\);[^}]*opacity:\s*1;/);

    // WCAG 1.4.11: alça em repouso (--linha-campo, opacity 1) tem contraste ≥ 3:1 contra --fundo e --painel nos dois temas
    const blocos = extrairTokens(CSS);
    for (const tema of ['claro', 'escuro']) {
      const t = blocos[tema].tokens;
      for (const fundo of ['--fundo', '--painel']) {
        const r = contraste(lerCor(t['--linha-campo']), lerCor(t[fundo]));
        assert.ok(r >= 3.0, `${tema}: alça --linha-campo sobre ${fundo} = ${r.toFixed(2)}:1 < 3:1`);
      }
    }
  });

  test('validação, clamping e cálculo de largura por ponteiro', async () => {
    const {
      CHAT_LARG_MIN, CHAT_LARG_MAX, CHAT_LARG_PADRAO,
      validarLarguraChat, limitarLarguraChat, calcularLarguraChatPx,
    } = await import(new URL('../crates/servico/web/ativos/js/lazy/divisor-chat.js', import.meta.url));

    assert.equal(CHAT_LARG_MIN, 25);
    assert.equal(CHAT_LARG_MAX, 90);
    assert.equal(CHAT_LARG_PADRAO, 68);

    assert.equal(validarLarguraChat('25'), 25);
    assert.equal(validarLarguraChat('90'), 90);
    assert.equal(validarLarguraChat(' 52 '), 52);
    for (const invalido of [null, undefined, '', '24', '91', '-5', '50.5', '50px', '50%', 'abc', 'NaN']) {
      assert.equal(validarLarguraChat(invalido), null, `deve rejeitar ${JSON.stringify(invalido)}`);
    }

    assert.equal(limitarLarguraChat(10), 25);
    assert.equal(limitarLarguraChat(95), 90);
    assert.equal(limitarLarguraChat(49.6), 50);
    assert.equal(limitarLarguraChat(NaN), 68);

    const rect = { left: 0, right: 1440, width: 1440 };
    assert.equal(calcularLarguraChatPx(716, rect), 50);
    assert.ok(calcularLarguraChatPx(400, rect) > calcularLarguraChatPx(716, rect));
    assert.ok(calcularLarguraChatPx(1000, rect) < calcularLarguraChatPx(716, rect));
    // limites absolutos (incluindo tela larga 2560px)
    assert.equal(calcularLarguraChatPx(-100, rect), 90);
    assert.equal(calcularLarguraChatPx(1500, rect), 25);
    assert.equal(calcularLarguraChatPx(260, { left: 0, right: 2560, width: 2560 }), 90);
    assert.equal(calcularLarguraChatPx(500, { left: 0, right: 0, width: 0 }), null);
  });

  test('faixaEfetivaChat (C-F7, #1905): End/Home param onde o CSS deixa o painel ir de 1280 a 2560 px', async () => {
    const { faixaEfetivaChat } = await import(new URL('../crates/servico/web/ativos/js/lazy/divisor-chat.js', import.meta.url));
    // max = floor((palco - 268) / palco), min = ceil(340 / palco), dentro de 25..90.
    assert.deepEqual(faixaEfetivaChat(1280), { min: 27, max: 79 });
    assert.deepEqual(faixaEfetivaChat(1440), { min: 25, max: 81 });
    assert.deepEqual(faixaEfetivaChat(1920), { min: 25, max: 86 });
    assert.deepEqual(faixaEfetivaChat(2560), { min: 25, max: 89 });
    assert.deepEqual(faixaEfetivaChat(NaN), { min: 25, max: 90 }, 'sem medida, a faixa nominal');
    assert.deepEqual(faixaEfetivaChat(0), { min: 25, max: 90 });
  });

  test('montarDivisorChat: arraste, teclado, duplo clique, focus/resize aria-valuenow, persistência, foco/fechar/mobile e navegação privada', async () => {
    const { montarDivisorChat } = await import(new URL('../crates/servico/web/ativos/js/lazy/divisor-chat.js', import.meta.url));
    const des = instalarDomFalso();
    const antesStorage = globalThis.localStorage;
    const antesWin = globalThis.window;
    const mapa = new Map([['portal.chatLarg', '44']]);
    const criarStorage = (quebrar = false) => ({
      getItem: (k) => {
        if (quebrar) throw new Error('SecurityError');
        return mapa.has(k) ? mapa.get(k) : null;
      },
      setItem: (k, v) => {
        if (quebrar) throw new Error('SecurityError');
        mapa.set(k, String(v));
      },
      removeItem: (k) => {
        if (quebrar) throw new Error('SecurityError');
        mapa.delete(k);
      },
    });
    const winOuvintes = new Map();
    globalThis.window = {
      addEventListener(ev, fn) {
        if (!winOuvintes.has(ev)) winOuvintes.set(ev, new Set());
        winOuvintes.get(ev).add(fn);
      },
      removeEventListener(ev, fn) {
        const s = winOuvintes.get(ev);
        if (s) s.delete(fn);
      },
      dispatch(ev) {
        for (const fn of [...(winOuvintes.get(ev) || [])]) fn({ type: ev });
      },
    };
    globalThis.localStorage = criarStorage(false);
    try {
      let largPalco = 1440;
      let largConv = 986;
      const palco = document.createElement('main');
      palco.id = 'palco';
      palco.className = 'palco';
      palco.getBoundingClientRect = () => ({ left: 0, right: largPalco, width: largPalco, height: 800 });

      const divisor = document.createElement('div');
      divisor.id = 'divisor-chat';
      divisor.className = 'divisor-chat';
      divisor.hidden = true;
      let capturadoId = null;
      let soltouId = null;
      divisor.setPointerCapture = (id) => { capturadoId = id; };
      divisor.hasPointerCapture = (id) => capturadoId === id;
      divisor.releasePointerCapture = (id) => { soltouId = id; capturadoId = null; };

      const conversaEl = document.createElement('section');
      conversaEl.id = 'conversa';
      conversaEl.getBoundingClientRect = () => ({ left: largPalco - largConv, right: largPalco, width: largConv, height: 800 });

      palco.append(divisor, conversaEl);
      document.body.append(palco);

      let ehLargo = true;
      const ctrl = montarDivisorChat({ palco, divisor, conversaEl, ehLargo: () => ehLargo });

      assert.equal(palco.getAttribute('data-chat-larg'), '44');
      assert.equal(divisor.getAttribute('aria-valuenow'), '44');
      assert.equal(divisor.getAttribute('aria-valuemax'), '90');
      assert.equal(divisor.hidden, true);

      palco.classList.add('com-conversa');
      assert.equal(ctrl.sincronizar(), true);
      assert.equal(divisor.hidden, false);

      divisor.dispatch('pointerdown', { pointerType: 'mouse', button: 2, pointerId: 9, clientX: 700 });
      assert.equal(document.body.classList.contains('arrastando-divisor'), false);

      divisor.dispatch('pointerdown', { pointerType: 'mouse', button: 0, pointerId: 1, clientX: 800 });
      assert.equal(capturadoId, 1);
      assert.equal(document.body.classList.contains('arrastando-divisor'), true);
      assert.equal(divisor.classList.contains('arrastando'), true);

      divisor.dispatch('pointermove', { pointerId: 2, clientX: 100 });
      assert.equal(palco.getAttribute('data-chat-larg'), '44', 'ignora pointerId de outro ponteiro');

      divisor.dispatch('pointermove', { pointerId: 1, clientX: 500 });
      assert.equal(palco.getAttribute('data-chat-larg'), '65');
      assert.equal(divisor.getAttribute('aria-valuenow'), '65');
      assert.equal(mapa.get('portal.chatLarg'), '65');

      divisor.dispatch('pointermove', { pointerId: 1, clientX: 2000 });
      assert.equal(palco.getAttribute('data-chat-larg'), '25', 'trava no mínimo 25');

      // C-F7: em 1440 px o CSS deixa o chat ir só até 1440 - 268 px (81%).
      divisor.dispatch('pointermove', { pointerId: 1, clientX: -50 });
      assert.equal(palco.getAttribute('data-chat-larg'), '81', 'trava no máximo efetivo (81% em 1440 px)');
      assert.equal(divisor.getAttribute('aria-valuenow'), '81');

      divisor.dispatch('pointerup', { pointerId: 1 });
      assert.equal(soltouId, 1);
      assert.equal(document.body.classList.contains('arrastando-divisor'), false);
      assert.equal(divisor.classList.contains('arrastando'), false);

      const evR = divisor.dispatch('keydown', { key: 'ArrowRight' });
      assert.equal(evR.defaultPrevented, true);
      assert.equal(palco.getAttribute('data-chat-larg'), '79');

      divisor.dispatch('keydown', { key: 'ArrowRight', shiftKey: true });
      assert.equal(palco.getAttribute('data-chat-larg'), '74');

      divisor.dispatch('keydown', { key: 'ArrowLeft' });
      assert.equal(palco.getAttribute('data-chat-larg'), '76');

      divisor.dispatch('keydown', { key: 'ArrowLeft', shiftKey: true });
      assert.equal(palco.getAttribute('data-chat-larg'), '81');

      divisor.dispatch('keydown', { key: 'Home' });
      assert.equal(palco.getAttribute('data-chat-larg'), '25');
      assert.equal(mapa.get('portal.chatLarg'), '25');

      // End anuncia a largura que o painel tem de verdade, não o teto nominal de 90.
      divisor.dispatch('keydown', { key: 'End' });
      assert.equal(palco.getAttribute('data-chat-larg'), '81');
      assert.equal(divisor.getAttribute('aria-valuenow'), '81');
      assert.equal(mapa.get('portal.chatLarg'), '81');

      const evCtrl0 = divisor.dispatch('keydown', { key: '0', ctrlKey: true });
      assert.equal(evCtrl0.defaultPrevented, false);
      assert.equal(palco.getAttribute('data-chat-larg'), '81');

      divisor.dispatch('keydown', { key: 'Enter' });
      assert.equal(palco.getAttribute('data-chat-larg'), null);
      assert.equal(mapa.has('portal.chatLarg'), false);
      assert.equal(divisor.getAttribute('aria-valuenow'), '68');

      // sem largura salva: resize e focus atualizam aria-valuenow para a proporção real da janela
      largPalco = 1920;
      largConv = 1452; // 75.6% → 76
      globalThis.window.dispatch('resize');
      assert.equal(divisor.getAttribute('aria-valuenow'), '76', 'resize atualiza aria-valuenow');
      largPalco = 2560;
      largConv = 2092; // 81.7% → 82
      divisor.dispatch('focus');
      assert.equal(divisor.getAttribute('aria-valuenow'), '82', 'focus atualiza aria-valuenow');
      // em tela 2560px, ArrowLeft aumenta (82 → 84), nunca encolhe
      divisor.dispatch('keydown', { key: 'ArrowLeft' });
      assert.equal(palco.getAttribute('data-chat-larg'), '84');

      largPalco = 1440;
      largConv = 986;
      divisor.dispatch('keydown', { key: 'Home' });
      assert.equal(palco.getAttribute('data-chat-larg'), '25');
      divisor.dispatch('keydown', { key: '0' });
      assert.equal(palco.getAttribute('data-chat-larg'), null);
      assert.equal(mapa.has('portal.chatLarg'), false);

      ctrl.aplicar(55, true);
      assert.equal(mapa.get('portal.chatLarg'), '55');
      divisor.dispatch('dblclick');
      assert.equal(palco.getAttribute('data-chat-larg'), null);
      assert.equal(mapa.has('portal.chatLarg'), false);

      divisor.dispatch('pointerdown', { pointerType: 'mouse', button: 0, pointerId: 3, clientX: 700 });
      assert.equal(document.body.classList.contains('arrastando-divisor'), true);
      palco.classList.add('foco');
      assert.equal(ctrl.sincronizar(), false);
      assert.equal(divisor.hidden, true);
      assert.equal(document.body.classList.contains('arrastando-divisor'), false);

      palco.classList.remove('foco');
      assert.equal(ctrl.sincronizar(), true);
      assert.equal(divisor.hidden, false);

      ehLargo = false;
      assert.equal(ctrl.sincronizar(), false);
      assert.equal(divisor.hidden, true);

      ehLargo = true;
      ctrl.sincronizar();
      globalThis.localStorage = criarStorage(true);
      assert.doesNotThrow(() => {
        divisor.dispatch('keydown', { key: 'Home' });
        assert.equal(palco.getAttribute('data-chat-larg'), '25');
        divisor.dispatch('dblclick');
        assert.equal(palco.getAttribute('data-chat-larg'), null);
      });

      ctrl.desmontar();
      assert.equal((winOuvintes.get('resize') || new Set()).size, 0, 'desmontar remove listener resize');
      assert.equal((winOuvintes.get('blur') || new Set()).size, 0, 'desmontar remove listener blur');
    } finally {
      if (antesStorage === undefined) delete globalThis.localStorage;
      else globalThis.localStorage = antesStorage;
      if (antesWin === undefined) delete globalThis.window;
      else globalThis.window = antesWin;
      des();
    }
  });
});

// =====================================================================
// Onda 1 Frontend · Casca, Áreas, PS-C2/PS-C4/PS-C5/PS-G10, Abas e Agenda
// =====================================================================
// =====================================================================
// Rodada de correções da Onda 1: C-F1..C-F6, sobre o 28db596.
// Cada teste é a prova do item das auditorias (G = Gemini, R = @rev-codigo) com a
// expectativa do lado certo. As vistas criadas aqui saem do DOM no fim de cada teste.
// =====================================================================
describe('Onda 1 · correções do frontend (C-F1..C-F6, auditorias G e R do 05d6d2d)', () => {
  const js = (rel) => new URL(`../crates/servico/web/ativos/js/${rel}`, import.meta.url);
  const resposta = (corpo, status = 200) => new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });
  const assentar = async (n = 30) => { for (let i = 0; i < n; i++) await new Promise((r) => setTimeout(r, 1)); };
  const armazem = () => {
    const m = new Map();
    return {
      mapa: m,
      get length() { return m.size; },
      key: (i) => [...m.keys()][i] ?? null,
      getItem: (k) => (m.has(k) ? m.get(k) : null),
      setItem: (k, v) => { m.set(k, String(v)); },
      removeItem: (k) => { m.delete(k); },
    };
  };
  /** fetch falso: `rotas` = { 'METODO /caminho': (url, corpo) => resposta }; registra cada pedido. */
  const fetchFalso = (rotas = {}) => {
    const pedidos = [];
    const fn = async (url, op = {}) => {
      const u = new URL(String(url), 'http://x');
      const metodo = op.method || 'GET';
      let corpo = null;
      try { corpo = op.body ? JSON.parse(op.body) : null; } catch { corpo = op.body; }
      const p = { metodo, caminho: u.pathname, busca: u.searchParams, corpo };
      pedidos.push(p);
      const r = rotas[`${metodo} ${u.pathname}`];
      if (r) return r(p);
      return resposta({ ok: false, erro: { codigo: 'rota.inexistente', mensagem: u.pathname } }, 404);
    };
    fn.pedidos = pedidos;
    return fn;
  };

  test('C-F1 / G B-04 / R §6: validarOrigemAppIsolado é fail-closed (lista vazia ou ausente, https, ponto final, credencial, loopback só em teste local)', async () => {
    const { validarOrigemAppIsolado } = await import(js('abas.js'));
    const portal = 'https://nucleo.exemplo.com';
    const lista = ['https://apps.nucleo.teste'];
    assert.equal(validarOrigemAppIsolado('https://apps.nucleo.teste/x', [], portal), null, 'lista vazia: aba própria (W-62)');
    assert.equal(validarOrigemAppIsolado('https://apps.nucleo.teste/x', undefined, portal), null, 'lista ausente: aba própria');
    assert.equal(validarOrigemAppIsolado('https://apps.nucleo.teste/x', null, portal), null, 'lista nula: aba própria');
    assert.equal(validarOrigemAppIsolado('https://atacante.exemplo/x', [], portal), null, 'B-04: origem qualquer com lista vazia');
    assert.equal(validarOrigemAppIsolado('https://apps.nucleo.teste/achados', lista, portal), 'https://apps.nucleo.teste/achados');
    assert.equal(validarOrigemAppIsolado('http://apps.nucleo.teste/achados', ['http://apps.nucleo.teste'], portal), null, 'http fora de teste local');
    assert.equal(validarOrigemAppIsolado('https://apps.nucleo.teste./x', ['https://apps.nucleo.teste.'], portal), null, 'host com ponto final');
    assert.equal(validarOrigemAppIsolado('https://u:s@apps.nucleo.teste/x', lista, portal), null, 'credencial na URL');
    assert.equal(validarOrigemAppIsolado('https://nucleo.exemplo.com/x', ['https://nucleo.exemplo.com'], portal), null, 'mesma origem do portal');
    assert.equal(validarOrigemAppIsolado('http://127.0.0.1:9/x', ['http://127.0.0.1:9'], portal), null, 'loopback http com portal https');
    assert.equal(validarOrigemAppIsolado('http://127.0.0.1:9/x', ['http://127.0.0.1:9'], 'http://127.0.0.1:8'), 'http://127.0.0.1:9/x', 'loopback só com o portal em loopback (simulador)');
    assert.equal(validarOrigemAppIsolado('http://127.0.0.1:9/x', [], 'http://127.0.0.1:8'), null, 'loopback também exige a lista');
    const cod = readFileSync(js('main.js'), 'utf8');
    assert.match(cod, /modo_abertura === 'aba_isolada' && abas && validarOrigemAppIsolado\(urlIso\)/, 'abrirApp só põe no palco o que a lista fechada aceita');
  });

  test('C-F2 / G B-01 / R M-1 / G M-05: fluxo com ?area=, filtro de área antes do registrarPermissao e pendentes com ?area= filtrados pelas sessões da área', async () => {
    const E = await import(js('estado.js'));
    const { aplicarGlobal, urlFluxoGlobal } = await import(js('main.js'));
    const { recarregarPendentes, pendenteDaArea } = await import(js('permissao.js'));
    const fetchOrig = globalThis.fetch;
    try {
      E.limparEstado();
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'usuario', tipo_ator: 'pessoa' };
      E.estado.areaAtiva = 'trabalho';
      assert.equal(urlFluxoGlobal(), '/api/v1/fluxo?area=trabalho');
      assert.equal(urlFluxoGlobal('a b'), '/api/v1/fluxo?area=a%20b');
      assert.match(readFileSync(js('main.js'), 'utf8'), /iniciarTrocaArea\(novaAreaId\);\n\s*\/\/[^\n]*\n\s*iniciarFluxoGlobal\(\);/, 'a troca de área reabre o fluxo');
      E.estado.sessoes.set('s-a', { sessao: 's-a', area: 'trabalho', estado: 'rodando' });
      E.estado.sessoes.set('s-fin', { sessao: 's-fin', area: 'fin', estado: 'livre' });
      E.estado.sessoesSituacao = 'ok';
      const pedido = (sessao, pedidoId, dados = {}) => ({ nome: 'permissao.pedida', sessao, dados: { pedido: pedidoId, titulo: 'x', opcoes: [], ...dados } });
      aplicarGlobal('permissao.pedida', pedido('s-fin', 'p-fin'));
      aplicarGlobal('permissao.pedida', pedido('s-novo', 'p-rotulo', { area: 'fin' }));
      aplicarGlobal('permissao.pedida', pedido('s-a', 'p-a'));
      assert.deepEqual([...E.estado.permissoes.keys()], ['p-a'], 'M-05: pedido de sessão de outra área não entra');
      aplicarGlobal('sessao.estado', { nome: 'sessao.estado', sessao: 's-fin', dados: { estado: 'erro' } });
      assert.equal(E.estado.sessoes.get('s-fin').estado, 'livre', 'estado de sessão de outra área não muda nada');

      assert.equal(pendenteDaArea({ pedido: 'p1', sessao: 's-a' }), true);
      assert.equal(pendenteDaArea({ pedido: 'p2', sessao: 's-fin' }), false, 'sessão conhecida de outra área');
      assert.equal(pendenteDaArea({ pedido: 'p3', sessao: 's-fora' }), false, 'com a lista carregada, sessão fora dela não entra');
      assert.equal(pendenteDaArea({ pedido: 'p4', sessao: 's-a', area: 'fin' }), false, 'rótulo de outra área');

      const f = fetchFalso({
        'GET /api/v1/permissoes': () => resposta({ ok: true, permissoes: [
          { pedido: 'q-a', sessao: 's-a', titulo: 'A', opcoes: [] },
          { pedido: 'q-fin', sessao: 's-fin', titulo: 'FIN', opcoes: [] },
          { pedido: 'q-fora', sessao: 's-fora', titulo: 'FORA', opcoes: [] },
        ] }),
      });
      globalThis.fetch = f;
      await recarregarPendentes();
      assert.equal(f.pedidos[0].busca.get('area'), 'trabalho', 'C-B4: ?area= no GET /api/v1/permissoes');
      assert.ok(E.estado.permissoes.has('q-a'), 'pendente da área entra');
      assert.ok(!E.estado.permissoes.has('q-fin') && !E.estado.permissoes.has('q-fora'), 'pendentes de fora da área não entram');

      // R M-2: resposta em voo no sair não regrava nada
      let liberar;
      const presa = new Promise((r) => { liberar = r; });
      globalThis.fetch = async () => { await presa; return resposta({ ok: true, permissoes: [{ pedido: 'q-velho', sessao: 's-a', opcoes: [] }] }); };
      const voo = recarregarPendentes();
      E.limparEstado();
      liberar();
      await voo;
      assert.equal(E.estado.permissoes.size, 0, 'resposta que chega depois do sair não grava');
      const antes = f.pedidos.length;
      globalThis.fetch = f;
      await recarregarPendentes();
      assert.equal(f.pedidos.length, antes, 'deslogado não busca');
    } finally {
      globalThis.fetch = fetchOrig;
      E.limparEstado();
    }
  });

  test('C-F3 / R M-2 / G A-02: portal.pastas por pessoa e área entra na limpeza; Caixa, Conversas, Por ti, painel lateral, barra e roteiro zeram no estado-limpo', async () => {
    const E = await import(js('estado.js'));
    const { VistaCaixa } = await import(js('caixa.js'));
    const { VistaConversas } = await import(js('lazy/vista-conversas.js'));
    const { VistaPorTi } = await import(js('lazy/vista-porti.js'));
    const { PainelLateral } = await import(js('lazy/painelLateral.js'));
    const { Sidebar } = await import(js('sidebar.js'));
    const { VistaAreaRoteiro } = await import(js('lazy/areas.js'));
    const lsOrig = globalThis.localStorage;
    const ls = armazem();
    globalThis.localStorage = ls;
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = fetchFalso();
    try {
      E.limparEstado();
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'usuario', tipo_ator: 'pessoa' };
      E.estado.areaAtiva = 'trabalho';
      E.salvarPastaNo('no-1', '/srv/trabalho/ana');
      assert.equal(E.lerPastaSalva('no-1'), '/srv/trabalho/ana');
      assert.ok(ls.mapa.has('portal.pastas.v1.ana.trabalho'), 'chave <pessoa>.<area>');
      assert.equal(E.lerPastaSalva('no-1', 'fin'), '', 'outra área não vê a pasta');
      E.estado.eu = { pessoa: 'bia', nome: 'Bia', papel: 'usuario', tipo_ator: 'pessoa' };
      assert.equal(E.lerPastaSalva('no-1'), '', 'outra pessoa não vê a pasta');
      ls.setItem('portal.pastas', '{"no-1":"/legado"}');
      ls.setItem('portal.tema', 'escuro');
      ls.setItem('nucleo.abas.v1.ana.trabalho', '{}');
      E.limparArmazenamentoSessao();
      assert.deepEqual([...ls.mapa.keys()], ['portal.tema'], 'sair/401 apaga pastas (novas e legado) e abas; fica o tema');

      // vistas iniciais montadas com dados da 1ª pessoa
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'usuario', tipo_ator: 'pessoa' };
      E.estado.areas = [{ id: 'trabalho', nome: 'Área-Ana-7F', cor: 'ouro' }];
      E.estado.sessoesSituacao = 'ok';
      E.estado.permissoesSituacao = 'ok';
      E.estado.sessoes.set('s-ana', { sessao: 's-ana', titulo: 'Segredo-Ana-7F', agente: 'claude', estado: 'erro', pasta: '/srv/ana', ultima_atividade: new Date().toISOString() });
      E.estado.apps = [{ slug: 'app-ana', nome: 'App-Ana-7F' }];
      const ids = ['casca', 'painel-lat', 'divisor-lat', 'lat-corpo', 'rail', 'rail-apps-lista', 'area-nome', 'menu-area', 'area-sinal', 'bt-area'];
      const els = {};
      for (const id of ids) {
        els[id] = document.createElement('div');
        els[id].id = id;
        document.body.append(els[id]);
      }
      const raizes = { caixa: document.createElement('div'), conv: document.createElement('div'), porti: document.createElement('div'), rot: document.createElement('div') };
      for (const r of Object.values(raizes)) document.body.append(r);
      const vc = new VistaCaixa(raizes.caixa, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      const vconv = new VistaConversas(raizes.conv, { aoRecarregar() {}, aoNova() {} });
      const vpt = new VistaPorTi(raizes.porti, { aoRecarregar() {} });
      const vrot = new VistaAreaRoteiro(raizes.rot, 'arquivos');
      const lat = new PainelLateral({});
      const sb = new Sidebar({});
      vc.render(); vconv.render(); vpt.definirSubvista('paradas'); vrot.render();
      lat.definirModo('conversas');
      sb.renderApps(); sb.renderArea();
      vc.campoTexto.value = 'Rascunho-Ana-7F';
      vc.campoPasta.value = '/srv/ana/projeto';
      vc.campoBusca.value = 'busca-ana';
      vc.busca = 'busca-ana';
      const tudo = () => [raizes.caixa, raizes.conv, raizes.porti, raizes.rot, els['lat-corpo'], els['rail-apps-lista'], els['area-nome']].map((x) => x.textContent).join(' | ');
      assert.match(tudo(), /Segredo-Ana-7F/);
      assert.match(tudo(), /App-Ana-7F/);
      assert.match(tudo(), /Área-Ana-7F/);

      E.limparEstado();
      assert.equal(vc.campoTexto.value, '', 'rascunho da Caixa some');
      assert.equal(vc.campoPasta.value, '', 'pasta da Caixa some');
      assert.equal(vc.campoBusca.value, '', 'busca da Caixa some');
      assert.equal(vc.cartoes.size + vconv.cartoes.size + vpt.cartoes.size, 0, 'cartões em memória somem');
      assert.doesNotMatch(tudo(), /Ana-7F/, `nada da 1ª pessoa no DOM: ${tudo().slice(0, 160)}`);
      for (const r of Object.values(raizes)) r.remove();
      for (const el of Object.values(els)) el.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      if (lsOrig === undefined) delete globalThis.localStorage;
      else globalThis.localStorage = lsOrig;
      E.limparEstado();
      des();
    }
  });

  test('C-F4 / R M-4 / G A-04 / R A-4: Drive {pastas,arquivos} e {caminho}, Wiki {busca}, Memória ?consulta=, Subir por estado, áreas com caminho, area no POST de sessão e de tarefa', async () => {
    const E = await import(js('estado.js'));
    const { itensDoDrive, paginasDaWiki, pastaMae, VistaConhecimento } = await import(js('lazy/orq-conhecimento.js'));
    const { separarEntregas, VistaSubir } = await import(js('lazy/orq-subir.js'));
    const { VistaEquipe } = await import(js('lazy/orq-equipe.js'));
    const { VistaAgenda } = await import(js('lazy/orq-agenda.js'));
    const { VistaCaixa } = await import(js('caixa.js'));
    // formas puras
    const lista = itensDoDrive({ pastas: [{ nome: 'rel', caminho: 'rel', itens: 2 }], arquivos: [{ id: 1, nome: 'a.pdf', caminho: 'a.pdf', tamanho: 3 }] });
    assert.deepEqual(lista.map((x) => [x.nome, x.eh_pasta]), [['rel', true], ['a.pdf', false]], 'pastas primeiro, depois arquivos');
    assert.equal(itensDoDrive({ itens: [{ nome: 'x' }] }).length, 0, 'a forma antiga (itens) não é a do backend');
    assert.equal(pastaMae('a/b/c'), 'a/b');
    assert.equal(pastaMae('a'), '');
    assert.equal(paginasDaWiki({ ok: true, busca: { consulta: 'x', resultados: [{ caminho: 'p.md', titulo: 'P' }] } }).length, 1, 'com busca lê busca.resultados');
    assert.equal(paginasDaWiki({ ok: true, paginas: [{ slug: 'a' }, { slug: 'b' }] }).length, 2, 'sem busca lê paginas');
    const ents = [
      { id: 1, estado: 'pronta' }, { id: 2, estado: 'falhou' }, { id: 3, estado: 'aprovada', lote: 9 },
      { id: 4, estado: 'subindo', lote: 9 }, { id: 5, estado: 'no_ar' }, { id: 6, estado: 'retirada' }, { id: 7, estado: 'aprovada' },
    ];
    const sep = separarEntregas(ents);
    assert.deepEqual(sep.esperando.map((e) => e.id), [1, 2], 'Esperando = pronta e falhou');
    assert.deepEqual(sep.noAr.map((e) => e.id), [5, 6], 'no_ar e retirada saem de Esperando');
    assert.deepEqual(sep.lotes.map((l) => [l.id, l.entregas.map((e) => e.id)]), [[9, [3, 4]], [null, [7]]], 'Subindo agrupa pelo lote que veio na entrega');
    E.limparEstado();
    E.estado.orqEstado = { contagens: { subir_pedem: 3, por_ti: 0 }, entregas: ents };
    assert.equal(E.contarSubirEsperando(), 3, 'selo lê contagens.subir_pedem');
    E.estado.orqEstado = { entregas: ents };
    assert.equal(E.contarSubirEsperando(), 2, 'sem contagens conta pronta+falhou');
    const ar = E.normalizarAreas([{ id: 't', nome: 'T', caminho: '/srv/t', raizes_nos: ['/workspaces/T/', '/workspaces/T', ''] }, { id: 'u', nome: 'U', pendencias: 1 }], 't', [{ id: 't', pendencias: 4 }, { id: 'u', pendencias: 9 }]);
    assert.equal(ar[0].caminho, '/srv/t', 'caminho (resposta de admin) mantido');
    assert.deepEqual(ar[0].raizes_nos, ['/workspaces/T'], 'raizes_nos normalizadas e deduplicadas');
    assert.deepEqual(ar[1].raizes_nos, [], 'raizes_nos ausente vira lista vazia');
    assert.equal(ar[0].pendencias, 4, 'B-7: pendencias ausente fica a que já se tinha');
    assert.equal(ar[1].pendencias, 1, 'pendencias presente vale');

    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    try {
      E.limparEstado();
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa' };
      E.estado.areaAtiva = 'trabalho';
      E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', cor: 'ouro' }];
      const f = fetchFalso({
        'GET /api/orq/drive': (p) => resposta(p.busca.get('pasta') === 'rel'
          ? { modo: 'pasta', pasta: 'rel', pastas: [], arquivos: [{ id: 2, nome: 'dentro.txt', caminho: 'rel/dentro.txt', tamanho: 1, versao: 1, atualizado_em: Date.now() }] }
          : { modo: 'pasta', pasta: '', pastas: [{ nome: 'rel', caminho: 'rel', itens: 1 }], arquivos: [{ id: 1, nome: 'guia.pdf', caminho: 'guia.pdf', tamanho: 9, versao: 2, atualizado_em: Date.now() }] }),
        'POST /api/orq/drive/pasta': (p) => (p.corpo && typeof p.corpo.caminho === 'string' ? resposta({ ok: true, caminho: p.corpo.caminho }, 201) : resposta({ ok: false, erro: { codigo: 'entrada.invalida', mensagem: 'caminho' } }, 400)),
        'GET /api/orq/wiki/projetos': () => resposta({ ok: true, projetos: [{ slug: 'principal', nome: 'Base' }] }),
        'GET /api/orq/wiki/paginas': (p) => resposta(p.busca.get('q') ? { ok: true, busca: { consulta: p.busca.get('q'), resultados: [{ caminho: 'wiki/margem.md', titulo: 'Margem por loja', resumo: 'achou' }] } } : { ok: true, projeto: 'principal', paginas: [] }),
        'GET /api/orq/memorias': (p) => resposta({ ok: true, memorias: p.busca.get('consulta') === 'margem' ? [{ id: 1, titulo: 'Memória da margem', conteudo: 'ok' }] : [] }),
        'GET /api/orq/equipe': () => resposta({ ok: true, funcionarios: [] }),
        'GET /api/orq/tarefas': () => resposta({ ok: true, tarefas: [] }),
        'POST /api/orq/tarefas': (p) => resposta({ ok: true, id: 'nova', area: p.corpo.area }, 201),
        'POST /api/v1/sessoes': (p) => resposta({ ok: true, sessao: 's-nova', resultado: { sessao: 's-nova', modo: { classe: 'pergunta_sempre' } } }, 201),
      });
      globalThis.fetch = f;
      // Drive: lista, entrar em subpasta e criar pasta com { caminho }
      const rk = document.createElement('section');
      document.body.append(rk);
      const vk = new VistaConhecimento(rk);
      vk.render();
      await assentar();
      assert.match(rk.textContent, /rel/, 'a subpasta aparece');
      assert.match(rk.textContent, /guia\.pdf/, 'o arquivo aparece');
      const entrar = rk.querySelector('button[data-acao="drive-entrar"]');
      assert.ok(entrar, 'botão da pasta');
      entrar.dispatch('click');
      await assentar();
      assert.equal(f.pedidos.filter((p) => p.caminho === '/api/orq/drive').at(-1).busca.get('pasta'), 'rel', 'entra na subpasta por ?pasta=');
      assert.match(rk.textContent, /dentro\.txt/);
      const form = rk.querySelector('form');
      form.querySelector('input').value = 'nova';
      form.dispatch('submit');
      await assentar();
      const criar = f.pedidos.find((p) => p.metodo === 'POST' && p.caminho === '/api/orq/drive/pasta');
      assert.deepEqual(criar.corpo, { caminho: 'rel/nova' }, 'criar pasta manda { caminho } (não { pasta })');
      // Wiki: busca lê { busca }
      vk.buscaWiki = 'margem';
      vk.definirSubvista('wiki');
      await assentar();
      assert.match(rk.textContent, /Margem por loja/, 'resultado da busca da Wiki aparece');
      rk.remove();
      // Memória: ?consulta=
      const re = document.createElement('section');
      document.body.append(re);
      const ve = new VistaEquipe(re);
      ve.filtroMem = 'margem';
      ve.definirSubvista('memoria');
      await assentar();
      const mem = f.pedidos.filter((p) => p.caminho === '/api/orq/memorias').at(-1);
      assert.equal(mem.busca.get('consulta'), 'margem');
      assert.equal(mem.busca.get('q'), null);
      assert.match(re.textContent, /Memória da margem/);
      re.remove();
      // Subir: Esperando sem no_ar/retirada; aprovar só onde cabe; Subindo com o lote do backend
      E.estado.orqEstado = { contagens: { subir_pedem: 2 }, entregas: ents.map((e) => ({ ...e, produto: `prod-${e.id}`, branch: `b-${e.id}` })) };
      const rs = document.createElement('section');
      document.body.append(rs);
      const vs = new VistaSubir(rs);
      vs.definirSubvista('esperando');
      assert.deepEqual(rs.querySelectorAll('article.orq-card').map((a) => a.getAttribute('data-entrega')), ['1', '2']);
      assert.equal(rs.querySelectorAll('button[data-acao="aprovar-entrega"]').length, 2);
      vs.definirSubvista('no-ar');
      assert.deepEqual(rs.querySelectorAll('[data-entrega]').map((a) => a.getAttribute('data-entrega')), ['5', '6']);
      assert.equal(rs.querySelectorAll('button[data-acao="aprovar-entrega"]').length, 0, 'no_ar/retirada sem Aprovar');
      vs.definirSubvista('subindo');
      await assentar();
      assert.ok(rs.querySelector('article[data-lote="9"]'), 'lote 9 (o que veio nas entregas)');
      assert.equal(rs.querySelectorAll('button[data-acao="mandar-lote"]').length, 1, 'Mandar subir só no lote com entrega aprovada');
      rs.remove();
      // Agenda: a tarefa nasce na área do clique
      const ra = document.createElement('section');
      document.body.append(ra);
      const va = new VistaAgenda(ra);
      va.definirSubvista('tarefas');
      await assentar();
      const fa = ra.querySelector('form');
      for (const i of fa.querySelectorAll('input')) i.value = '';
      fa.querySelector('input').value = 'Tarefa nova';
      fa.dispatch('submit');
      await assentar();
      const post = f.pedidos.find((p) => p.metodo === 'POST' && p.caminho === '/api/orq/tarefas');
      assert.ok(post, `POST de tarefa: ${f.pedidos.map((p) => `${p.metodo} ${p.caminho}`).join(', ')} · forms ${ra.querySelectorAll('form').length}`);
      assert.equal(post.corpo.area, 'trabalho', 'POST /api/orq/tarefas leva area');
      ra.remove();
      // Caixa: a sessão nasce na área do clique; volta depois da troca não abre a conversa em outra área
      E.estado.nosSituacao = 'ok';
      E.estado.nos = [{ no: 'no-ana', maquina: 'est', dono: 'ana', estado_conexao: 'conectado', autorizados: [], ultimo_estado: {
        agentes: [{ agente: 'claude', instalado: true }], perfis: [{ nome: 'pessoal', agente: 'claude', tipo: 'assinatura' }],
        politica: { pastas_permitidas: ['/home/ana/p'], modos_permitidos: ['pergunta_sempre'] },
      } }];
      const rc = document.createElement('div');
      document.body.append(rc);
      const vc = new VistaCaixa(rc, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.render();
      const abertas = [];
      const desligar = E.ouvir('abrir-sessao', (x) => abertas.push(x.sessao));
      // no DOM falso o <select> não tira o valor das <option>: preenche como a pessoa faria
      vc.selAgente.value = 'claude';
      vc.selPerfil.value = 'pessoal';
      vc.selModo.value = 'pergunta_sempre';
      vc.campoPasta.value = '/home/ana/p';
      vc.campoTexto.value = 'Pedido na área trabalho';
      await vc.mandar();
      assert.equal(vc.alertaComp.textContent, '', `sem erro no compositor: ${vc.alertaComp.textContent}`);
      const ps = f.pedidos.filter((p) => p.metodo === 'POST' && p.caminho === '/api/v1/sessoes').at(-1);
      assert.equal(ps.corpo.area, 'trabalho', 'POST /api/v1/sessoes leva area');
      assert.deepEqual(abertas, ['s-nova']);
      assert.equal(E.estado.sessoes.get('s-nova').area, 'trabalho');
      let liberar;
      const presa = new Promise((r) => { liberar = r; });
      globalThis.fetch = async (url, op) => (String(url).includes('/api/v1/sessoes') && op.method === 'POST'
        ? (await presa, resposta({ ok: true, sessao: 's-tarde', resultado: { sessao: 's-tarde' } }, 201))
        : resposta({ ok: false }, 404));
      vc.campoTexto.value = 'Outro pedido';
      const voo = vc.mandar();
      E.iniciarTrocaArea('fin');
      liberar();
      await voo;
      assert.deepEqual(abertas, ['s-nova'], 'a volta depois da troca não abre a conversa na área nova');
      assert.equal(E.estado.sessoes.has('s-tarde'), false);
      desligar();
      rc.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      E.limparEstado();
      des();
    }
  });

  test('C-F5 / R B-7 / G L-01 / G L-03: troca A→B→C não grava abas vazias em B, split limita 20..80, avisos zeram, vista escondida não busca, /config/<id>', async () => {
    const E = await import(js('estado.js'));
    const { validarSplit, GerenciadorAbas } = await import(js('abas.js'));
    const { rotaAtual, SECOES_CONFIG_URL } = await import(js('main.js'));
    const { SECOES_CONFIG } = await import(js('lazy/config.js'));
    const { VistaSubir } = await import(js('lazy/orq-subir.js'));
    const { VistaEquipe } = await import(js('lazy/orq-equipe.js'));
    const { VistaConhecimento } = await import(js('lazy/orq-conhecimento.js'));
    const { VistaConexoes } = await import(js('lazy/conexoes.js'));
    assert.deepEqual(['15', '20', '22', '78', '80', '95', 'abc', null, '', 50].map(validarSplit), ['20', '20', '20', '80', '80', '80', '50', '50', '50', '50'], 'limita em vez de cair em 50');
    assert.deepEqual(SECOES_CONFIG_URL, SECOES_CONFIG.map((x) => x[0]), 'main.js conhece todas as subseções');
    const locOrig = globalThis.location;
    try {
      globalThis.location = { pathname: '/config/aparencia' };
      assert.deepEqual(rotaAtual(), { vista: 'config', subvista: 'aparencia' });
      globalThis.location = { pathname: '/config/sobre' };
      assert.deepEqual(rotaAtual(), { vista: 'config', subvista: 'sobre' });
      globalThis.location = { pathname: '/config/xyz' };
      assert.deepEqual(rotaAtual(), { vista: 'caixa' });
    } finally {
      if (locOrig === undefined) delete globalThis.location;
      else globalThis.location = locOrig;
    }
    assert.match(readFileSync(js('lazy/config.js'), 'utf8'), /const alvo = `\/config\/\$\{id\}`;/, 'cada subseção grava a própria URL');

    const lsOrig = globalThis.localStorage;
    const ls = armazem();
    globalThis.localStorage = ls;
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const f = fetchFalso();
    globalThis.fetch = f;
    try {
      E.limparEstado();
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'usuario', tipo_ator: 'pessoa' };
      E.estado.areaAtiva = 'a';
      E.estado.orqAvisos = [{ titulo: 'aviso de A' }];
      for (const id of ['palco-abas', 'vistas-deposito']) {
        const el = document.createElement('div');
        el.id = id;
        document.body.append(el);
      }
      const abas = new GerenciadorAbas({ ehDesktopLargo: () => true, obterElementoVista: () => null });
      abas.restaurarParaArea('a');
      abas.abrir({ tipo: 'orq', vista: 'subir', chave: 'orq:subir', titulo: 'Subir' });
      assert.equal(JSON.parse(ls.getItem('nucleo.abas.v1.ana.a')).paineis[0].abas.length, 2);
      const salvoB = JSON.stringify({ v: 1, splitDir: null, splitPct: '50', paineis: [{ id: 'p1', recolhido: false, ativaChave: 'orq:caixa', abas: [{ tipo: 'orq', chave: 'orq:caixa', titulo: 'Caixa', vista: 'caixa' }, { tipo: 'orq', chave: 'orq:equipe', titulo: 'Equipe', vista: 'equipe' }] }] });
      ls.setItem('nucleo.abas.v1.ana.b', salvoB);
      // trocarArea(B): salva A, limpa, B vira ativa e espera o servidor...
      abas.salvar();
      abas.limparTudoParaTroca();
      E.iniciarTrocaArea('b');
      assert.deepEqual(E.estado.orqAvisos, [], 'avisos da área anterior zeram na troca');
      // ...e trocarArea(C) chega antes da restauração de B
      abas.salvar();
      assert.equal(ls.getItem('nucleo.abas.v1.ana.b'), salvoB, 'as abas salvas de B ficam intactas');
      abas.restaurarParaArea('b');
      assert.equal(abas.todasAbas().length, 2, 'B restaura as próprias abas');

      // L-01: vistas escondidas no depósito não buscam na troca de área nem em eventos passivos
      const dep = document.getElementById('vistas-deposito');
      dep.hidden = true;
      const r = { s: document.createElement('div'), e: document.createElement('div'), k: document.createElement('div'), c: document.createElement('div') };
      for (const x of Object.values(r)) dep.append(x);
      const vs = new VistaSubir(r.s);
      const ve = new VistaEquipe(r.e);
      const vk = new VistaConhecimento(r.k);
      // a VistaNos liga um relógio de 1 s para sempre (pareamento): fica preso só aqui
      const siOrig = globalThis.setInterval;
      globalThis.setInterval = () => 0;
      let vc;
      try { vc = new VistaConexoes(r.c, {}); } finally { globalThis.setInterval = siOrig; }
      vs.subvista = 'subindo';
      ve.subvista = 'memoria';
      vc.subvista = 'conectores';
      const antes = f.pedidos.length;
      E.iniciarTrocaArea('c');
      for (const t of ['orq-estado', 'nos-lista', 'sessoes-lista', 'areas-lista']) E.emitir(t);
      await assentar();
      assert.equal(f.pedidos.length, antes, `escondidas não buscam: ${f.pedidos.slice(antes).map((p) => p.caminho).join(', ')}`);
      document.body.append(r.s);
      vs.render();
      await assentar();
      assert.ok(f.pedidos.slice(antes).some((p) => p.caminho === '/api/orq/subidas/fiscal'), 'de volta à tela, busca');
      for (const x of Object.values(r)) x.remove();
      void vk;
    } finally {
      globalThis.fetch = fetchOrig;
      if (lsOrig === undefined) delete globalThis.localStorage;
      else globalThis.localStorage = lsOrig;
      E.limparEstado();
      des();
    }
  });

  test('R2 M-4: a conversa da URL no carregamento só abre se for da área ativa (pelo detalhe da sessão)', async () => {
    const E = await import(js('estado.js'));
    const { sessaoDaUrlPodeAbrir } = await import(js('main.js'));
    const fetchOrig = globalThis.fetch;
    let detalhe = null;
    let status = 200;
    globalThis.fetch = fetchFalso({
      'GET /api/v1/sessoes/s-x': () => resposta(status === 200 ? { ok: true, sessao: detalhe } : { ok: false, erro: { codigo: 'acesso.proibido', mensagem: 'x' } }, status),
    });
    try {
      E.limparEstado();
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'usuario', tipo_ator: 'pessoa' };
      E.estado.areaAtiva = 'trabalho';
      detalhe = { sessao: 's-x', area: 'fin' };
      assert.equal(await sessaoDaUrlPodeAbrir('s-x'), false, 'sessão de outra área não abre');
      detalhe = { sessao: 's-x', area: 'trabalho' };
      assert.equal(await sessaoDaUrlPodeAbrir('s-x'), true, 'sessão da área ativa abre');
      detalhe = { sessao: 's-x' };
      assert.equal(await sessaoDaUrlPodeAbrir('s-x'), true, 'sessão antiga sem rótulo segue a lista (área padrão)');
      status = 403;
      assert.equal(await sessaoDaUrlPodeAbrir('s-x'), true, 'o servidor recusa: abre e a conversa mostra o próprio 403/404 (TW-13)');
    } finally {
      globalThis.fetch = fetchOrig;
      E.limparEstado();
    }
  });

  test('R2 B-10 (C-F6): a Agenda não mostra a quem não é admin as ações que o backend só aceita de admin', async () => {
    const E = await import(js('estado.js'));
    const { VistaAgenda } = await import(js('lazy/orq-agenda.js'));
    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    globalThis.fetch = fetchFalso({
      'GET /api/orq/rotinas-so': () => resposta({ ok: true, rotinas: [{ id: 7, nome: 'Rotina', slug: 'rotina', modo: 'agente', ligada: true, cron: '0 8 * * *' }] }),
      'GET /api/orq/webhooks/fontes': () => resposta({ ok: true, fontes: [] }),
      'GET /api/orq/webhooks/entregas': () => resposta({ ok: true, entregas: [] }),
      'GET /api/orq/eventos': () => resposta({ ok: true, eventos: [] }),
      'GET /api/orq/eventos/chaves': () => resposta({ ok: true, chaves: [] }),
      'GET /api/orq/gatilhos/regras': () => resposta({ ok: true, regras: [] }),
    });
    try {
      const contar = async (papel) => {
        E.limparEstado();
        E.estado.eu = { pessoa: papel, nome: papel, papel, tipo_ator: 'pessoa' };
        E.estado.areaAtiva = 't';
        E.estado.areas = [{ id: 't', nome: 'T', somente_leitura: false }];
        const raiz = document.createElement('div');
        document.body.append(raiz);
        const v = new VistaAgenda(raiz);
        v.definirSubvista('rotinas');
        await assentar(60);
        const botoes = raiz.querySelectorAll('button').map((b) => b.textContent);
        v.definirSubvista('gatilhos');
        await assentar(60);
        let forms = 0;
        for (const abaId of ['fontes', 'regras', 'chaves', 'simulador']) {
          const btAba = raiz.querySelector(`button[data-gatilho-aba="${abaId}"]`);
          if (btAba) btAba.dispatch('click');
          const btToggle = raiz.querySelector(`button[data-acao="toggle-form-${abaId}"]`);
          if (btToggle) btToggle.dispatch('click');
          forms += raiz.querySelectorAll('form').length;
        }
        raiz.remove();
        return { botoes, forms };
      };
      const adm = await contar('administrador');
      assert.ok(adm.botoes.includes('Editar') && adm.botoes.includes('Gerar webhook'), `admin vê Editar e Gerar webhook: ${adm.botoes}`);
      assert.equal(adm.forms, 4, 'admin vê os 4 formulários de Webhooks & Eventos');
      const op = await contar('usuario');
      assert.ok(!op.botoes.includes('Editar') && !op.botoes.includes('Gerar webhook'), `operador não vê: ${op.botoes}`);
      assert.ok(op.botoes.some((b) => /Rodar/.test(b)), 'o operador ainda roda a rotina');
      assert.equal(op.forms, 0, 'operador sem os formulários de Webhooks & Eventos');
    } finally {
      globalThis.fetch = fetchOrig;
      E.limparEstado();
      des();
    }
  });

  test('R2 B-14: depois de encolher a janela, aria-valuenow e a base das setas são a largura efetiva', async () => {
    const { montarDivisorChat } = await import(js('lazy/divisor-chat.js'));
    const des = instalarDomFalso();
    try {
      let largPalco = 1920;
      const palco = document.createElement('main');
      palco.className = 'palco com-conversa';
      palco.getBoundingClientRect = () => ({ left: 0, right: largPalco, width: largPalco, height: 800 });
      const divisor = document.createElement('div');
      const conversaEl = document.createElement('section');
      conversaEl.getBoundingClientRect = () => ({ left: 0, right: 0, width: 0, height: 800 });
      palco.append(divisor, conversaEl);
      document.body.append(palco);
      const ctrl = montarDivisorChat({ palco, divisor, conversaEl, ehLargo: () => true });
      ctrl.sincronizar();
      divisor.dispatch('keydown', { key: 'End' });
      assert.equal(divisor.getAttribute('aria-valuenow'), '86', 'End em 1920 px');
      largPalco = 1280;
      divisor.dispatch('focus');
      assert.equal(divisor.getAttribute('aria-valuenow'), '79', 'encolhida para 1280 px: anuncia 79, não 86');
      divisor.dispatch('keydown', { key: 'ArrowRight' });
      assert.equal(palco.getAttribute('data-chat-larg'), '77', 'a seta parte da largura efetiva (79 - 2)');
      ctrl.desmontar();
      palco.remove();
    } finally {
      des();
    }
  });

  test('C-F6 / R §6 / G A-01: somente_leitura esconde a escrita (Caixa, Conversas, permissão, dúvida, Subir, Agenda, Drive, Memória, Conversa) e a empresa é do admin', async () => {
    const E = await import(js('estado.js'));
    const { VistaCaixa } = await import(js('caixa.js'));
    const { VistaConversas } = await import(js('lazy/vista-conversas.js'));
    const { VistaPorTi } = await import(js('lazy/vista-porti.js'));
    const { criarCartaoPermissao } = await import(js('permissao.js'));
    const { VistaSubir } = await import(js('lazy/orq-subir.js'));
    const { VistaAgenda } = await import(js('lazy/orq-agenda.js'));
    const { VistaConhecimento } = await import(js('lazy/orq-conhecimento.js'));
    const { VistaEquipe } = await import(js('lazy/orq-equipe.js'));
    const { abrirNovaSessao } = await import(js('lazy/novaSessao.js'));
    E.limparEstado();
    E.estado.areaAtiva = 't';
    E.estado.areas = [{ id: 't', nome: 'T', somente_leitura: false }];
    assert.equal(E.podeEscrever(), true);
    E.estado.areas = [{ id: 't', nome: 'T', somente_leitura: true }];
    assert.equal(E.podeEscrever(), false);
    E.estado.areas = [{ id: 't', nome: 'T', arquivada: true }];
    assert.equal(E.podeEscrever(), false, 'área arquivada não escreve');
    E.estado.eu = { pessoa: 'ana', papel: 'administrador', tipo_ator: 'pessoa' };
    assert.equal(E.podeMudarEmpresa(), true);
    E.estado.eu = { pessoa: 'bia', papel: 'usuario', tipo_ator: 'pessoa' };
    assert.equal(E.podeMudarEmpresa(), false, 'C-B5: quem não é admin não muda a empresa');
    // a tela não tem mutação da empresa (config, benchmarks, startups, setores, funcionários, conectores, nuvem)
    const codTela = ['api.js', 'lazy/orq-equipe.js', 'lazy/conexoes.js', 'lazy/config.js'].map((x) => readFileSync(js(x), 'utf8')).join('\n');
    for (const rota of ['/api/orq/configurar', '/api/orq/equipe/benchmarks', '/api/orq/equipe/startups', '/api/orq/equipe/setores', '/api/orq/equipe/funcionarios', '/api/orq/nuvem/chaves/', "metodo: 'PUT', corpo: { permissoes"]) {
      assert.ok(!codTela.includes(rota), `a tela não chama ${rota}`);
    }

    const des = instalarDomFalso();
    const fetchOrig = globalThis.fetch;
    const f = fetchFalso({
      'GET /api/orq/tarefas': () => resposta({ ok: true, tarefas: [{ id: 't1', titulo: 'T1', status: 'aberta' }] }),
      'GET /api/orq/drive': () => resposta({ modo: 'pasta', pasta: '', pastas: [], arquivos: [] }),
      'GET /api/orq/memorias': () => resposta({ ok: true, memorias: [] }),
      'GET /api/orq/equipe': () => resposta({ ok: true, funcionarios: [] }),
    });
    globalThis.fetch = f;
    try {
      E.estado.eu = { pessoa: 'bia', nome: 'Bia', papel: 'usuario', tipo_ator: 'pessoa' };
      E.estado.areas = [{ id: 't', nome: 'T', somente_leitura: true }];
      E.estado.sessoesSituacao = 'ok';
      E.estado.permissoesSituacao = 'ok';
      E.estado.sessoes.set('s-1', { sessao: 's-1', titulo: 'S1', estado: 'livre', ultima_atividade: new Date().toISOString() });
      const nova = () => { const r = document.createElement('div'); document.body.append(r); return r; };
      const rc = nova();
      const vc = new VistaCaixa(rc, { aoRecarregar() {}, aoIrMaquinas() {}, aoParear() {}, aoVerConversas() {} });
      vc.render();
      assert.equal(vc.elCompor.hidden, true, 'Caixa sem compositor');
      assert.equal(vc.avisoLeitura.hidden, false, 'Caixa com o aviso de somente leitura');
      const rv = nova();
      const vconv = new VistaConversas(rv, { aoRecarregar() {}, aoNova() {} });
      vconv.render();
      assert.equal(vconv.btNova.hidden, true, 'Conversas sem Nova conversa');
      assert.equal(abrirNovaSessao(null), null, 'o diálogo de nova conversa não abre');
      const reg = { p: { pedido: 'p1', sessao: 's-1', titulo: 'Rodar', opcoes: [{ opcao: 'o1', tipo: 'permitir_uma_vez', nome: 'Permitir' }] }, situacao: 'pendente', recusadas: new Set() };
      const cart = criarCartaoPermissao(reg, 'porti');
      assert.ok(cart.querySelectorAll('button[data-opcao]').every((b) => b.disabled === true), 'decisão desligada');
      assert.ok(cart.querySelector('div[data-somente-leitura]'), 'aviso no cartão');
      E.estado.orqDuvidas = [{ id: 9, pergunta: 'Pergunta?', opcoes: '["Sim","Não"]', estado: 'aberta' }];
      const rp = nova();
      const vpt = new VistaPorTi(rp, { aoRecarregar() {} });
      vpt.definirSubvista('duvidas');
      assert.equal(rp.querySelectorAll('button').filter((b) => /Responder|Sim|Não|Descartar/.test(b.textContent)).length, 0, 'dúvida sem botões de resposta');
      E.estado.orqEstado = { entregas: [{ id: 1, estado: 'pronta', produto: 'p' }, { id: 2, estado: 'aprovada', lote: 3, produto: 'p' }] };
      const rs = nova();
      const vs = new VistaSubir(rs);
      vs.definirSubvista('esperando');
      assert.equal(rs.querySelectorAll('button[data-acao="aprovar-entrega"]').length, 0, 'Subir sem Aprovar');
      vs.definirSubvista('subindo');
      assert.equal(rs.querySelectorAll('button[data-acao="mandar-lote"]').length + rs.querySelectorAll('button[data-acao="voltar-lote"]').length, 0, 'Subir sem ações de lote');
      const ra = nova();
      const va = new VistaAgenda(ra);
      va.definirSubvista('tarefas');
      await assentar();
      assert.equal(ra.querySelectorAll('form').length, 0, 'Agenda sem formulário');
      assert.match(ra.textContent, /T1/, 'a Agenda ainda lê');
      const rk = nova();
      const vk = new VistaConhecimento(rk);
      vk.render();
      await assentar();
      assert.equal(rk.querySelectorAll('form').length, 0, 'Drive sem Criar pasta');
      const re = nova();
      const ve = new VistaEquipe(re);
      ve.definirSubvista('memoria');
      await assentar();
      assert.equal(re.querySelectorAll('form').length, 0, 'Memória sem Registrar');
      const rconv = nova();
      const conv = new Conversa('s-1', rconv, {});
      assert.equal(conv.compositor.hidden, true, 'conversa sem compositor');
      assert.equal(conv.leitura.hidden, false, 'conversa com o aviso de somente leitura');
      assert.equal(conv.btMenuEncerrar.hidden, true, 'conversa sem Encerrar');
      conv.fechar();
      assert.equal(f.pedidos.filter((p) => p.metodo !== 'GET').length, 0, 'nenhuma escrita saiu');
      for (const r of [rc, rv, rp, rs, ra, rk, re, rconv]) r.remove();
    } finally {
      globalThis.fetch = fetchOrig;
      E.limparEstado();
      des();
    }
  });
});

describe('Onda 1 Frontend · Casca, PS-C2/PS-C4/PS-C5/PS-G10, Abas e Orquestração', () => {
  test('PS-G10 / C-33: orçamento em 2 camadas (inicial <= 150 KiB e cada módulo lazy <= 60 KiB) + zero import estático de lazy', (t) => {
    const ini = medirPacote();
    const laz = medirModulosLazy();
    assert.ok(ini.dentro, `pacote inicial estourou: ${ini.gzipKiB.toFixed(2)} KiB > ${ORCAMENTO_KIB} KiB`);
    assert.ok(laz.arquivos.length >= 10, `esperado >= 10 módulos lazy, veio ${laz.arquivos.length}`);
    assert.ok(laz.dentro, `algum módulo lazy passou de ${ORCAMENTO_LAZY_KIB} KiB`);
    for (const m of laz.arquivos) {
      assert.ok(m.gzipKiB <= ORCAMENTO_LAZY_KIB, `${m.arquivo} com ${m.gzipKiB.toFixed(2)} KiB`);
    }
    t.diagnostic(`inicial ${ini.gzipKiB.toFixed(2)} KiB (${ini.arquivos.length} arq) · lazy ${laz.gzipKiB.toFixed(2)} KiB (${laz.arquivos.length} mód, máx ${Math.max(...laz.arquivos.map((x) => x.gzipKiB)).toFixed(2)} KiB)`);
  });

  test('PS-C2: iniciarTrocaArea aborta AbortController, avança geracaoArea e limpa sessões/orq da área anterior', async () => {
    const est = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
    est.limparEstado();
    est.estado.areaAtiva = 'trabalho';
    est.estado.sessoes.set('s-a', { sessao: 's-a', titulo: 'Item A' });
    est.estado.orqDuvidas = [{ id: 'd-a', pergunta: 'Dúvida A' }];
    const gerAntes = est.estado.geracaoArea;
    const sinalAntes = est.sinalAreaAtual();
    assert.equal(sinalAntes.aborted, false);
    assert.equal(est.geracaoValida(gerAntes, 'trabalho'), true);

    const novaGer = est.iniciarTrocaArea('clientes');
    assert.equal(sinalAntes.aborted, true, 'AbortController da área anterior abortado');
    assert.ok(novaGer > gerAntes, 'geracaoArea incrementada');
    assert.equal(est.geracaoValida(gerAntes, 'trabalho'), false, 'geração antiga recusada');
    assert.equal(est.geracaoValida(novaGer, 'clientes'), true, 'nova geração válida');
    assert.equal(est.estado.sessoes.size, 0, 'sessões da área anterior limpas');
    assert.equal(est.estado.orqDuvidas.length, 0, 'dúvidas da área anterior limpas');
    est.limparEstado();
  });

  test('PS-C5 / CM-20.5 / CM-22.1: validarOrigemAppIsolado, palco web e cartão APP-34 aplicam sandbox antes de src e bloqueiam mesma origem', async () => {
    const { validarOrigemAppIsolado, criarIframeAppIsolado } = await import(new URL('../crates/servico/web/ativos/js/abas.js', import.meta.url));
    const { criarIframeCartaoApp34, SANDBOX_PALCO_WEB, SANDBOX_CARTAO_APP34 } = await import(new URL('../crates/servico/web/ativos/js/lazy/apps-palco.js', import.meta.url));
    assert.equal(validarOrigemAppIsolado('https://nucleo.exemplo.com/app', ['https://nucleo.exemplo.com'], 'https://nucleo.exemplo.com'), null, 'rejeita mesma origem');
    assert.equal(validarOrigemAppIsolado('javascript:alert(1)', ['https://apps.nucleo.teste'], 'https://nucleo.exemplo.com'), null, 'rejeita javascript:');
    assert.equal(validarOrigemAppIsolado('https://outro.host/x', ['https://apps.nucleo.teste'], 'https://nucleo.exemplo.com'), null, 'rejeita origem fora da lista fechada');
    assert.equal(validarOrigemAppIsolado('https://apps.nucleo.teste/achados', ['https://apps.nucleo.teste'], 'https://nucleo.exemplo.com'), 'https://apps.nucleo.teste/achados');

    const des = instalarDomFalso();
    try {
      const ordem = [];
      const origCreate = document.createElement.bind(document);
      document.createElement = (tag) => {
        const el = origCreate(tag);
        const origSet = el.setAttribute.bind(el);
        el.setAttribute = (k, v) => { ordem.push(`attr:${k}`); return origSet(k, v); };
        Object.defineProperty(el, 'src', {
          set(v) { ordem.push('prop:src'); this._src = v; },
          get() { return this._src || ''; },
        });
        return el;
      };
      const ifr = criarIframeAppIsolado('https://apps.nucleo.teste/_nucleo/embutir', 'Achados');
      const sb = ifr.getAttribute('sandbox');
      assert.equal(sb, SANDBOX_PALCO_WEB, 'sandbox do palco sincronizado entre abas.js e apps-palco.js');
      assert.equal(sb, 'allow-scripts allow-same-origin allow-forms allow-downloads allow-popups allow-popups-to-escape-sandbox');
      assert.doesNotMatch(sb, /allow-top-navigation/);
      assert.equal(ifr.getAttribute('referrerpolicy'), 'no-referrer');
      assert.equal(ifr.getAttribute('allow'), null);
      assert.ok(ordem.indexOf('attr:sandbox') >= 0 && ordem.indexOf('attr:sandbox') < ordem.indexOf('prop:src'), 'sandbox gravado ANTES de src');
      assert.ok(ordem.indexOf('attr:referrerpolicy') < ordem.indexOf('prop:src'), 'referrerpolicy gravado ANTES de src');

      // Cartão APP-34 mantém sandbox fechado sem popups (CM-22.1)
      ordem.length = 0;
      const ifrCard = criarIframeCartaoApp34('https://apps.nucleo.teste/_nucleo/embutir', 'Cartão Achados');
      const sbCard = ifrCard.getAttribute('sandbox');
      assert.equal(sbCard, SANDBOX_CARTAO_APP34);
      assert.equal(sbCard, 'allow-scripts allow-same-origin allow-forms');
      assert.doesNotMatch(sbCard, /allow-popups|allow-top-navigation/);
      assert.equal(ifrCard.getAttribute('referrerpolicy'), 'no-referrer');
      assert.equal(ifrCard.getAttribute('allow'), null);
      assert.ok(ordem.indexOf('attr:sandbox') >= 0 && ordem.indexOf('attr:sandbox') < ordem.indexOf('prop:src'), 'sandbox do cartão gravado ANTES de src');
    } finally {
      des();
    }
  });

  test('Agenda tem exatamente as 5 sub-vistas (#1570/#1572), filtra modo=script, não fixa domínio de webhook e CSS possui 13 degraus de split H/V', async () => {
    const { SUBVISTAS_AGENDA, ehRotinaScript } = await import(new URL('../crates/servico/web/ativos/js/lazy/orq-agenda.js', import.meta.url));
    assert.deepEqual(SUBVISTAS_AGENDA.map((x) => x[0]), ['tarefas', 'agendados', 'rotinas', 'scripts', 'gatilhos']);
    assert.equal(ehRotinaScript({ modo: 'script' }), true);
    assert.equal(ehRotinaScript({ modo: 'agente' }), false);
    assert.equal(ehRotinaScript({ tipo: 'script' }), true);
    assert.equal(ehRotinaScript({ eh_script: true }), true);
    const codAgenda = readFileSync(new URL('../crates/servico/web/ativos/js/lazy/orq-agenda.js', import.meta.url), 'utf8');
    assert.doesNotMatch(codAgenda, /nucleo-hooks\.exemplo\.com|https?:\/\//i, 'orq-agenda.js nunca hardcoda domínio de webhook');
    for (const dir of ['h', 'v']) {
      for (let p = 20; p <= 80; p += 5) {
        assert.match(CSS, new RegExp(`\\.split-no\\[data-dir="${dir}"\\]\\[data-split="${p}"\\]`), `regra CSS split ${dir}/${p}`);
      }
    }
    for (const cor of ['neutro', 'azul', 'verde', 'ambar', 'coral', 'roxo', 'ciano', 'rosa']) {
      assert.match(CSS, new RegExp(`\\.area-cor\\[data-cor-area="${cor}"\\]`), `cor fechada de área ${cor}`);
    }
  });

  test('Agenda fala o contrato real do backend (707935c): horas em ms, slug/modo_auth, acao_config, URL pública e nomes da #1713 tolerados', async () => {
    const m = await import(new URL('../crates/servico/web/ativos/js/lazy/orq-agenda.js', import.meta.url));
    const agora = Date.UTC(2026, 10, 29, 12, 0, 0);
    // horas do backend: ms desde a época (também segundos e ISO); futuro vira "em …"
    assert.equal(m.rotuloTempo(agora - 5 * 60000, agora), 'há 5 min');
    assert.equal(m.rotuloTempo(agora + 12 * 60000, agora), 'em 12 min');
    assert.equal(m.rotuloTempo(agora + 3 * 3600000, agora), 'em 3 h');
    assert.equal(m.rotuloTempo(new Date(agora - 2 * 3600000).toISOString(), agora), 'há 2 h');
    assert.equal(m.rotuloTempo(Math.floor((agora - 3600000) / 1000), agora), 'há 1 h', 'segundos desde a época');
    assert.equal(m.rotuloTempo(String(agora - 5 * 60000), agora), 'há 5 min', 'ms em texto');
    assert.equal(m.rotuloTempo('09:00', agora), '', 'texto que não é hora fica vazio');
    assert.equal(m.rotuloTempo(1e20, agora), '', 'fora do intervalo do Date não quebra');
    assert.equal(m.rotuloTempo(null, agora), '');
    // fonte: slug obrigatório no backend (2..40, minúsculas/números/hífen/_), modos do ModoAuthWebhook
    assert.equal(m.slugDeNome('Pedidos da Loja Ação!'), 'pedidos-da-loja-acao');
    assert.equal(m.slugDeNome('   '), '');
    assert.equal(m.slugFonteValido('stripe'), true);
    assert.equal(m.slugFonteValido('a'), false);
    assert.equal(m.slugFonteValido('-x'), false);
    assert.equal(m.slugFonteValido('Stripe'), false);
    assert.deepEqual(m.MODOS_AUTH_FONTE.map((x) => x[0]).sort(), ['bearer', 'header_secreto', 'hmac_github', 'hmac_padrao', 'hmac_stripe', 'path_token']);
    // regra: acao_config sempre leva o campo obrigatório da ação
    assert.deepEqual(m.ACOES_REGRA.map((x) => [x[0], x[2]]), [['caixa', 'texto'], ['criar_tarefa', 'titulo'], ['webhook_saida', 'url']]);
    assert.deepEqual(m.montarAcaoConfig('caixa', ' Olá ', ''), { config: { texto: 'Olá' } });
    assert.deepEqual(m.montarAcaoConfig('criar_tarefa', 'T', '{"onde":"pc"}'), { config: { onde: 'pc', titulo: 'T' } });
    assert.ok(m.montarAcaoConfig('webhook_saida', '', '').erro, 'url vazia recusada antes do backend');
    assert.ok(m.montarAcaoConfig('caixa', 'x', '[1]').erro, 'JSON extra precisa ser objeto');
    assert.ok(m.montarAcaoConfig('caixa', 'x', '{').erro, 'JSON extra inválido');
    assert.ok(m.montarAcaoConfig('outra', 'x', '').erro, 'ação fora da lista');
    // URL pública = base_url_publica + url_relativa; nomes da também leem
    assert.equal(m.normalizarFonte({ slug: 'gh', modo_auth: 'hmac_github', url_relativa: '/api/orq/webhooks/fontes/gh' }).urlRelativa, '/api/orq/webhooks/fontes/gh');
    assert.equal(m.normalizarFonte({ slug: 'gh', tipo_auth: 'bearer' }).urlRelativa, '/api/orq/webhooks/fontes/gh');
    assert.equal(m.normalizarFonte({ slug: 'x', modo_auth: 'path_token' }).urlRelativa, '/api/orq/webhooks/gatilho/<token>');
    assert.equal(m.normalizarFonte({ slug: 'x', segredo_mascarado: 'a…b', cabecalho_secreto: 'X-K', limite_hora: 9 }).dica, 'a…b');
    assert.equal(m.normalizarFonte({ slug: 'x', limite_hora: 9 }).teto, 9);
    assert.equal(m.normalizarFonte({ slug: 'x' }).evento, 'externo.x');
    assert.equal(m.juntarUrl('https://h.exemplo.invalid/', '/api/x'), 'https://h.exemplo.invalid/api/x');
    assert.equal(m.juntarUrl('', '/api/x'), '/api/x');
    // nenhuma escrita com nomes que o serde do backend ignora ou recusa
    const cod = readFileSync(new URL('../crates/servico/web/ativos/js/lazy/orq-agenda.js', import.meta.url), 'utf8');
    for (const errado of ['tipo_auth:', 'prefixos_evento:', 'limite_hora:', 'evento_fixo:', '/hooks/']) {
      assert.ok(!cod.includes(errado), `orq-agenda.js não manda ${errado} (o backend não lê esse nome)`);
    }
    assert.match(cod, /ouvir\('estado-limpo'/, 'Agenda zera dados e segredo no sair/401');
    assert.match(readFileSync(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url), 'utf8'), /emitir\('estado-limpo'/, 'limparEstado avisa as vistas');
  });

  test('Rev. #1079 (achado 1): Fluxo SSE trata 409 como fatal (1 tentativa, parado, sem loop) e Conversa oculta reconexão com mensagem de área arquivada', async () => {
    const fetchOrig = globalThis.fetch;
    const estados = [];
    const fatais = [];
    let chamadas = 0;
    globalThis.fetch = async () => {
      chamadas++;
      return new Response(JSON.stringify({ ok: false, erro: { codigo: 'recurso.conflito', mensagem: 'Esta área está arquivada.' } }), { status: 409, headers: { 'content-type': 'application/json' } });
    };
    try {
      const f = new Fluxo({
        url: '/api/v1/fluxo?area=arq',
        ultimoId: () => 0,
        aoEvento: () => {},
        aoEstado: (st) => estados.push(st),
        aoErroFatal: (st) => fatais.push(st),
      });
      await f.conectar();
      assert.equal(chamadas, 1, 'exatamente 1 tentativa no 409');
      assert.equal(f.tentativas, 1);
      assert.equal(f.parado, true, 'fluxo parado no 409');
      assert.equal(f.timer, null, 'nenhum timer de reconexão agendado');
      assert.deepEqual(fatais, [409], 'aoErroFatal recebe 409');
      assert.ok(!estados.includes('reconectando'), `não entra em reconectando: ${estados}`);

      const des = instalarDomFalso();
      try {
        const { Conversa } = await import(new URL('../crates/servico/web/ativos/js/conversa.js', import.meta.url));
        const raiz = document.createElement('section');
        document.body.append(raiz);
        const c = new Conversa('s-arq', raiz, { aoVoltar: () => {}, ao401: () => {} });
        c.faixaReconexao.hidden = false;
        c.iniciarFluxo();
        await new Promise((r) => setTimeout(r, 20));
        assert.equal(c.fluxo.parado, true, 'fluxo da conversa parado no 409');
        assert.equal(c.faixaReconexao.hidden, true, 'faixa de reconexão oculta no 409');
        assert.match(c.faixas.textContent, /Esta área está arquivada\./, 'mensagem clara de área arquivada');
        c.fechar();
      } finally {
        des();
      }
    } finally {
      globalThis.fetch = fetchOrig;
    }
  });

  test('Rev. #1079 (achado 2a): trocarArea recusada (403/409) mantém área ativa intacta, não chama carregarTudo na recusada e atualiza áreas', async () => {
    const respJson = (corpo, status = 200) => new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });
    const des = instalarDomFalso();
    const E = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
    const { trocarArea, pararFluxoGlobal } = await import(new URL('../crates/servico/web/ativos/js/main.js', import.meta.url));
    const { Sidebar } = await import(new URL('../crates/servico/web/ativos/js/sidebar.js', import.meta.url));
    const fetchOrig = globalThis.fetch;
    const assentar = () => new Promise((r) => setTimeout(r, 25));
    try {
      for (const id of ['casca', 'rail', 'rail-apps-lista', 'area-nome', 'area-cor', 'menu-area', 'area-sinal', 'bt-area', 'faixa-global', 'avisos']) {
        const el = document.createElement('div');
        el.id = id;
        document.body.append(el);
      }
      for (const statusRecusa of [403, 409]) {
        E.limparEstado();
        E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'usuario', tipo_ator: 'pessoa', capacidades: {} };
        E.estado.areaAtiva = 'trabalho';
        E.estado.areas = [
          { id: 'trabalho', nome: 'Trabalho', cor: 'ouro', arquivada: false, pendencias: 0 },
          { id: 'fin', nome: 'Fin', cor: 'azul', arquivada: false, pendencias: 0 },
        ];
        E.estado.sessoes.set('s-trab', { sessao: 's-trab', area: 'trabalho', titulo: 'Sessão Trabalho', estado: 'livre' });
        const sb = new Sidebar({});
        sb.renderArea();
        const pedidos = [];
        globalThis.fetch = async (url, opts = {}) => {
          const u = new URL(String(url), 'http://127.0.0.1');
          const metodo = (opts.method || 'GET').toUpperCase();
          pedidos.push({ metodo, caminho: u.pathname, busca: u.searchParams.toString() });
          if (metodo === 'PUT' && u.pathname === '/api/v1/sessao-web/area-ativa') {
            return respJson({ ok: false, erro: { codigo: statusRecusa === 409 ? 'recurso.conflito' : 'acesso.proibido', mensagem: statusRecusa === 409 ? 'Esta área está arquivada.' : 'Sem acesso à área.' } }, statusRecusa);
          }
          if (metodo === 'GET' && u.pathname === '/api/v1/areas') {
            return respJson({ ok: true, areas: [{ id: 'trabalho', nome: 'Trabalho', cor: 'ouro' }] });
          }
          return respJson({ ok: true });
        };

        const ok = await trocarArea('fin');
        await assentar();
        assert.equal(ok, false, `trocarArea recusada (${statusRecusa}) devolve false`);
        assert.equal(E.estado.areaAtiva, 'trabalho', `área ativa preservada no ${statusRecusa}`);
        assert.ok(E.estado.sessoes.has('s-trab'), `sessões da área atual mantidas no ${statusRecusa}`);
        assert.deepEqual(E.estado.areas.map((a) => a.id), ['trabalho'], `área recusada removida da lista no ${statusRecusa}`);
        assert.equal(document.getElementById('area-nome').textContent.trim(), 'Trabalho');
        assert.ok(
          !pedidos.some((p) => p.busca.includes('area=fin') || p.caminho.startsWith('/api/v1/fluxo') || p.caminho === '/api/v1/sessoes' || p.caminho === '/api/orq/estado'),
          `nenhuma carga/fluxo disparada na área recusada (${statusRecusa}): ${JSON.stringify(pedidos)}`,
        );
        assert.ok(document.getElementById('avisos').textContent.length > 0, `aviso de erro exibido no ${statusRecusa}`);
        document.getElementById('avisos').replaceChildren();
      }

      // Corrida A→B→C (C-F5): B demora mais que C; apenas C aplica.
      E.limparEstado();
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'usuario', tipo_ator: 'pessoa', capacidades: {} };
      E.estado.areaAtiva = 'a';
      E.estado.areas = [
        { id: 'a', nome: 'A', cor: 'ouro', arquivada: false, pendencias: 0 },
        { id: 'b', nome: 'B', cor: 'azul', arquivada: false, pendencias: 0 },
        { id: 'c', nome: 'C', cor: 'verde', arquivada: false, pendencias: 0 },
      ];
      let liberarB;
      const esperaB = new Promise((r) => { liberarB = r; });
      globalThis.fetch = async (url, opts = {}) => {
        const u = new URL(String(url), 'http://127.0.0.1');
        const metodo = (opts.method || 'GET').toUpperCase();
        if (metodo === 'PUT' && u.pathname === '/api/v1/sessao-web/area-ativa') {
          const corpo = JSON.parse(opts.body || '{}');
          if (corpo.area === 'b') await esperaB;
          return respJson({ ok: true, area_ativa: corpo.area });
        }
        if (u.pathname === '/api/v1/fluxo') {
          return new Response(new ReadableStream({ start() {} }), { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
        }
        if (u.pathname === '/api/v1/areas') return respJson({ ok: true, areas: E.estado.areas });
        if (u.pathname === '/api/v1/sessoes') return respJson({ ok: true, sessoes: [] });
        if (u.pathname === '/api/v1/nos') return respJson({ ok: true, nos: [] });
        if (u.pathname === '/api/v1/nos/pareamentos') return respJson({ ok: true, pareamentos: [] });
        if (u.pathname === '/api/v1/permissoes') return respJson({ ok: true, permissoes: [] });
        if (u.pathname === '/api/orq/estado') return respJson({ ok: true, duvidas: [], avisos: [] });
        if (u.pathname === '/api/v1/apps') return respJson({ ok: true, apps: [] });
        return respJson({ ok: true });
      };
      const pB = trocarArea('b');
      const pC = trocarArea('c');
      assert.equal(await pC, true, 'C aplica');
      liberarB();
      assert.equal(await pB, false, 'B atrasada é descartada');
      assert.equal(E.estado.areaAtiva, 'c', 'área final é C');
    } finally {
      pararFluxoGlobal();
      globalThis.fetch = fetchOrig;
      E.limparEstado();
      des();
    }
  });

  test('Rev. #1079 (achado 2b): aoErroFatal(403/409) do fluxo global migra para outra área ativa e limpa + mostra Sem área quando não sobra nenhuma', async () => {
    const respJson = (corpo, status = 200) => new Response(JSON.stringify(corpo), { status, headers: { 'content-type': 'application/json' } });
    const des = instalarDomFalso();
    const E = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
    const { iniciarFluxoGlobal, pararFluxoGlobal } = await import(new URL('../crates/servico/web/ativos/js/main.js', import.meta.url));
    const { Sidebar } = await import(new URL('../crates/servico/web/ativos/js/sidebar.js', import.meta.url));
    const fetchOrig = globalThis.fetch;
    const assentar = () => new Promise((r) => setTimeout(r, 35));
    try {
      for (const id of ['casca', 'rail', 'rail-apps-lista', 'area-nome', 'area-cor', 'menu-area', 'area-sinal', 'bt-area', 'faixa-global', 'avisos']) {
        const el = document.createElement('div');
        el.id = id;
        document.body.append(el);
      }

      // Caso 1: 409 em `fin` → migra automaticamente para `trabalho`, atualiza sidebar e abre fluxo da nova área.
      E.limparEstado();
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'usuario', tipo_ator: 'pessoa', capacidades: {} };
      E.estado.areaAtiva = 'fin';
      E.estado.areas = [
        { id: 'fin', nome: 'Fin', cor: 'azul', arquivada: false, pendencias: 0 },
        { id: 'trabalho', nome: 'Trabalho', cor: 'ouro', arquivada: false, pendencias: 0 },
      ];
      E.estado.sessoes.set('s-fin', { sessao: 's-fin', area: 'fin', titulo: 'Velha', estado: 'livre' });
      const sb = new Sidebar({});
      sb.renderArea();
      const fluxosAbertos = [];
      const puts = [];
      globalThis.fetch = async (url, opts = {}) => {
        const u = new URL(String(url), 'http://127.0.0.1');
        const metodo = (opts.method || 'GET').toUpperCase();
        if (u.pathname === '/api/v1/fluxo') {
          const area = u.searchParams.get('area');
          fluxosAbertos.push(area);
          if (area === 'fin') return new Response('', { status: 409 });
          return new Response(new ReadableStream({ start() {} }), { status: 200, headers: { 'Content-Type': 'text/event-stream' } });
        }
        if (metodo === 'GET' && u.pathname === '/api/v1/areas') {
          return respJson({ ok: true, areas: [{ id: 'trabalho', nome: 'Trabalho', cor: 'ouro' }] });
        }
        if (metodo === 'PUT' && u.pathname === '/api/v1/sessao-web/area-ativa') {
          const corpo = JSON.parse(opts.body || '{}');
          puts.push(corpo.area);
          return respJson({ ok: true, area_ativa: corpo.area });
        }
        if (u.pathname === '/api/v1/sessoes') return respJson({ ok: true, sessoes: [] });
        if (u.pathname === '/api/v1/nos') return respJson({ ok: true, nos: [] });
        if (u.pathname === '/api/v1/nos/pareamentos') return respJson({ ok: true, pareamentos: [] });
        if (u.pathname === '/api/v1/permissoes') return respJson({ ok: true, permissoes: [] });
        if (u.pathname === '/api/orq/estado') return respJson({ ok: true, duvidas: [], avisos: [] });
        if (u.pathname === '/api/v1/apps') return respJson({ ok: true, apps: [] });
        return respJson({ ok: true });
      };
      iniciarFluxoGlobal();
      await assentar();
      assert.equal(E.estado.areaAtiva, 'trabalho', 'migrou estado.areaAtiva para trabalho');
      assert.deepEqual(puts, ['trabalho'], 'sincronizou trabalho no servidor');
      assert.deepEqual(fluxosAbertos, ['fin', 'trabalho'], 'reabriu o fluxo na nova área sem loop em fin');
      assert.equal(document.getElementById('area-nome').textContent.trim(), 'Trabalho', 'sidebar sincronizada');
      assert.equal(document.getElementById('faixa-global').hidden, true, 'faixa de reconexão oculta');
      assert.ok(!E.estado.sessoes.has('s-fin'), 'sessão da área arquivada limpa');

      // Caso 2: 403 sem nenhuma área restante → limpa tela/estado, não fica em "Reconectando…" e sidebar mostra "Sem área".
      pararFluxoGlobal();
      E.estado.sessoes.set('s-trab', { sessao: 's-trab', area: 'trabalho', titulo: 'Secreta', estado: 'livre' });
      E.estado.orqEstado = { duvidas: [{ id: 1 }] };
      document.getElementById('faixa-global').hidden = false;
      document.getElementById('avisos').replaceChildren();
      let tentativasSemArea = 0;
      globalThis.fetch = async (url, opts = {}) => {
        const u = new URL(String(url), 'http://127.0.0.1');
        const metodo = (opts.method || 'GET').toUpperCase();
        if (u.pathname === '/api/v1/fluxo') {
          tentativasSemArea++;
          return new Response('', { status: 403 });
        }
        if (metodo === 'GET' && u.pathname === '/api/v1/areas') {
          return respJson({ ok: true, areas: [] });
        }
        return respJson({ ok: true });
      };
      iniciarFluxoGlobal();
      await assentar();
      assert.equal(tentativasSemArea, 1, 'sem loop de reconexão no 403');
      assert.deepEqual(E.estado.areas, [], 'lista de áreas zerada');
      assert.equal(E.estado.areaAtiva, '', 'areaAtiva limpa quando não resta área');
      assert.equal(E.estado.sessoes.size, 0, 'sessões da área revogada limpas');
      assert.equal(E.estado.orqEstado, null, 'orqEstado da área revogada limpo');
      assert.equal(document.getElementById('faixa-global').hidden, true, 'não fica preso em Reconectando');
      assert.equal(document.getElementById('area-nome').textContent.trim(), 'Sem área', 'sidebar exibe Sem área');
      assert.equal(document.getElementById('area-cor').getAttribute('data-cor-area'), 'neutro', 'cor neutra sem área');
      assert.ok(document.getElementById('avisos').textContent.length > 0, 'aviso claro mantido');
    } finally {
      pararFluxoGlobal();
      globalThis.fetch = fetchOrig;
      E.limparEstado();
      des();
    }
  });

  // Fica por último no arquivo: as vistas criadas aqui seguem ouvindo o estado depois do teste.
  test('W-95 / PS-C2: sair e 401 zeram o cache em memória dos módulos sob demanda, sem buscar deslogado, e a 2ª pessoa não vê nada da 1ª', async () => {
    const E = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
    const lazy = async (nome) => import(new URL(`../crates/servico/web/ativos/js/lazy/${nome}.js`, import.meta.url));
    const { VistaConexoes } = await lazy('conexoes');
    const { VistaConhecimento } = await lazy('orq-conhecimento');
    const { VistaEquipe } = await lazy('orq-equipe');
    const { VistaSubir } = await lazy('orq-subir');
    const { VistaApps } = await lazy('apps-ext');
    const { VistaConfig } = await lazy('config');
    const { VistaAgenda } = await lazy('orq-agenda');
    const MARCA = { ana: 'ANA-7F3', bia: 'BIA-2C9' };
    let quem = 'ana';
    const respostas = (m) => ({
      // Conexões no contrato N4 (CADERNO-TELA-N4 §4): /api/v1/conexoes/*
      // c7_conexoes.rs `listar`: perfis, sessões e ajudas.
      '/api/v1/conexoes/navegadores': { ok: true, perfis: [{ id: 'nv-1', tipo: 'persistente_funcionario', motor: 'chrome', nome: `Navegador ${m}`, no_id: 'no-1', estado: 'ligado', max_abas: 8, abas_abertas_qtd: 1, ultimo_uso_em: null }], sessoes: [], ajudas: [] },
      // c7_extensao.rs `listar_sessoes`, `listar_sessoes_nuvem` e `listar_chaves_nuvem`.
      '/api/v1/conexoes/navegadores/extensao/sessoes': { ok: true, sessoes: [{ id: 1, nome: `Chrome ${m}`, navegador: 'Chrome', estado: 'ativo', modo: 'todas', abas_total: 1, perguntar_dominio_novo: true }] },
      '/api/v1/conexoes/navegadores/nuvem/sessoes': { ok: true, sessoes: [{ id: 3, provedor: 'browserbase', tipo: 'navegador', site: `site-${m}.teste`, estado: 'ativa', custo: '0.10' }] },
      '/api/v1/conexoes/navegadores/nuvem/chaves': { ok: true, chaves: [{ id: 2, provedor: 'browserbase', apelido: `Chave ${m}`, estado: 'ok' }] },
      '/api/v1/conexoes/conectores': { ok: true, conectores: [{ id: 'gh', nome: `Conector ${m}`, estado: 'ligado', escopo: 'equipe', permissoes: {}, chave_nome: 'TOKEN' }], funcionarios: [] },
      '/api/v1/conexoes/conectores/usos': { ok: true, usos: [] },
      '/api/v1/conexoes/chaves/pedidos': { ok: true, pedidos: [] },
      // formas do backend (drive.rs ListaDrive, nucleo_rotas_api.rs): pastas + arquivos, `{ busca }`, `?consulta=`
      '/api/orq/drive': { modo: 'pasta', pasta: '', q: null, pastas: [{ nome: `pasta-${m}`, caminho: `pasta-${m}`, itens: 1 }], arquivos: [{ id: 7, nome: `contrato-${m}.pdf`, caminho: `contrato-${m}.pdf`, tamanho: 10, tipo: 'application/pdf', versao: 1, atualizado_em: Date.now(), por: { nome: m, funcionario: '', via: 'tela' }, texto: false, apagado_em: null, some_em: null }], total: 2, lixeira: 0, uso: { bytes: 10 }, ignorados: 0, ignorados_porque: '' },
      '/api/orq/wiki/projetos': { ok: true, projetos: [{ slug: 'proj-1', nome: `Projeto ${m}` }] },
      '/api/orq/wiki/paginas': { ok: true, paginas: [{ slug: 'p1', titulo: `Página ${m}` }] },
      '/api/orq/equipe': { ok: true, funcionarios: [{ apelido: 'f1', nome: `Funcionário ${m}`, agente: 'claude' }] },
      '/api/orq/memorias': { ok: true, memorias: [{ id: 1, titulo: `Memória ${m}`, conteudo: `anotação ${m}` }] },
      '/api/orq/subidas/fiscal': { ok: true, estado: 'ok', resumo: `Fiscal ${m}` },
      '/api/v1/subir/politica': { ok: true, modo_automatico: 'sem_migracao', etag: `politica-${m}` },
      '/api/v1/areas': { ok: true, areas: [{ id: 'trabalho', nome: 'Trabalho' }, { id: 'arquivo-x', nome: `Área arquivada ${m}`, arquivada: true, caminho: `/srv/privado-${m}` }] },
      '/api/orq/tarefas': { tarefas: [{ id: 't1', titulo: `Tarefa ${m}`, status: 'aberta' }] },
    });
    const chamadas = [];
    let segurar = null; // a próxima resposta fica presa até liberar (requisição em voo no sair)
    const trava = () => {
      let liberar;
      const promessa = new Promise((r) => { liberar = r; });
      return { promessa, liberar };
    };
    const fetchOrig = globalThis.fetch;
    const tempo = { si: globalThis.setInterval, ci: globalThis.clearInterval };
    globalThis.setInterval = () => 0;
    globalThis.clearInterval = () => {};
    globalThis.fetch = async (url) => {
      const caminho = new URL(String(url), 'http://x').pathname;
      chamadas.push({ caminho, logado: Boolean(E.estado.eu) });
      const corpo = respostas(MARCA[quem])[caminho];
      if (segurar) {
        const s = segurar;
        segurar = null;
        await s.promessa;
      }
      if (!corpo) return new Response(JSON.stringify({ ok: false, erro: { codigo: 'rota.inexistente', mensagem: caminho } }), { status: 404, headers: { 'content-type': 'application/json' } });
      return new Response(JSON.stringify(corpo), { status: 200, headers: { 'content-type': 'application/json' } });
    };
    const des = instalarDomFalso();
    const assentar = async () => { for (let i = 0; i < 40; i++) await new Promise((r) => setTimeout(r, 1)); };
    const entrar = (pessoa) => {
      quem = pessoa;
      E.estado.eu = { pessoa, nome: `${pessoa} ${MARCA[pessoa]}`, papel: pessoa === 'ana' ? 'administrador' : 'usuario', modo_auth: 'cookie', tipo_ator: 'pessoa' };
      E.estado.areaAtiva = 'trabalho';
      E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', cor: 'ouro' }];
      E.estado.apps = [{ slug: `app-${pessoa}`, nome: `App ${MARCA[pessoa]}`, origem: 'instalado' }];
    };
    // o que o naoAutenticado() do main.js faz depois de limparEstado(), mais um orq-estado perdido
    const sair401 = () => {
      E.limparEstado();
      for (const t of ['sessoes-lista', 'permissoes-lista', 'nos-lista', 'orq-estado']) E.emitir(t);
      E.emitir('contador', 0);
    };
    try {
      E.limparEstado();
      entrar('ana');
      const raiz = () => {
        const r = document.createElement('section');
        document.body.append(r);
        return r;
      };
      const R = { conexoes: raiz(), conhecimento: raiz(), equipe: raiz(), subir: raiz(), apps: raiz(), config: raiz(), agenda: raiz() };
      const v = {
        conexoes: new VistaConexoes(R.conexoes, {}),
        conhecimento: new VistaConhecimento(R.conhecimento),
        equipe: new VistaEquipe(R.equipe),
        subir: new VistaSubir(R.subir),
        apps: new VistaApps(R.apps, {}),
        config: new VistaConfig(R.config, {}),
        agenda: new VistaAgenda(R.agenda),
      };
      const textos = () => Object.entries(R).map(([k, r]) => [k, r.textContent]);

      // 1ª pessoa carrega tudo
      v.conexoes.definirSubvista('navegadores');
      await assentar();
      v.conexoes.definirSubvista('conectores');
      v.conhecimento.definirSubvista('wiki');
      v.subir.definirSubvista('esperando');
      await assentar();
      v.conhecimento.definirSubvista('drive');
      v.equipe.definirSubvista('memoria');
      v.subir.definirSubvista('subindo');
      v.apps.definirSubvista('apps');
      v.config.definirSecao('areas');
      v.agenda.definirSubvista('tarefas');
      await assentar();
      v.conexoes.vistaNos.resultados.set('no-ana', document.createElement('div'));
      v.conexoes.vistaNos.errosTentativa.set('par-ana', 'erro');
      for (const [k, t] of textos()) assert.ok(t.includes(MARCA.ana), `${k}: dados da 1ª pessoa carregados (${t.slice(0, 100)})`);
      assert.ok(v.conexoes.paineis.navegadores.rec.dados && v.conexoes.paineis.conectores.rec.dados, 'conexões com cache (navegadores e conectores)');
      assert.ok(v.conhecimento.driveItens.length && v.conhecimento.wikiProjetos.length && v.conhecimento.wikiPaginas.length, 'Drive & Wiki com cache');
      assert.ok(v.equipe.equipe && v.equipe.memorias.length, 'Equipe com cache');
      assert.ok(v.subir.fiscal, 'Subir com o Fiscal');
      assert.equal(v.subir.n3b && v.subir.n3b.politica && v.subir.n3b.politica.etag, `politica-${MARCA.ana}`, 'Subir com a política de subida (lida em Esperando)');
      assert.equal(v.config.areasAdmin.length, 2, 'Configurações com a lista admin (arquivadas e pastas)');
      assert.ok(v.agenda.dados.tarefas, 'Agenda com cache');

      // requisição em voo na hora do sair: a resposta chega depois e não grava nada
      const t = trava();
      segurar = t;
      v.conhecimento.carregar('drive', true);
      await assentar();
      const antes = chamadas.length;
      sair401();
      t.liberar();
      await assentar();
      assert.equal(chamadas.length, antes, `nenhuma chamada de rede deslogada (${chamadas.slice(antes).map((c) => c.caminho).join(', ')})`);
      assert.deepEqual(Object.values(v.conexoes.paineis).map((p) => [p.rec.dados, p.rec.situacao]), Object.keys(v.conexoes.paineis).map(() => [null, 'inicial']), 'painéis de Conexões zerados');
      assert.equal(v.conexoes.contadores, null);
      assert.equal(v.conexoes.vistaNos.resultados.size + v.conexoes.vistaNos.errosTentativa.size, 0, 'sondagens e erros de pareamento apagados');
      assert.deepEqual(
        [v.conhecimento.driveItens.length, v.conhecimento.wikiProjetos.length, v.conhecimento.wikiPaginas.length, v.conhecimento.pastaDrive, v.conhecimento.buscaWiki, v.conhecimento.projetoAtivo],
        [0, 0, 0, '', '', ''],
        'Drive & Wiki zerado, inclusive a resposta que estava em voo',
      );
      assert.deepEqual([v.equipe.equipe, v.equipe.memorias.length, v.equipe.filtroMem], [null, 0, '']);
      assert.equal(v.subir.fiscal, null);
      assert.equal(v.subir.n3b, null, 'política de subida e "Sem entrega declarada" zerados');
      assert.equal(v.config.areasAdmin, null);
      assert.equal(v.agenda.dados.tarefas, null);
      for (const [k, txt] of textos()) assert.ok(!txt.includes(MARCA.ana), `${k}: nada da 1ª pessoa depois do sair/401 (${txt.slice(0, 120)})`);

      // 2ª pessoa na mesma aba, sem recarregar: só os dados dela
      entrar('bia');
      v.conexoes.render();
      v.conhecimento.render();
      v.equipe.render();
      v.subir.render();
      v.apps.render();
      v.config.render();
      v.agenda.render();
      await assentar();
      for (const [k, txt] of textos()) {
        assert.ok(!txt.includes(MARCA.ana), `${k}: a 2ª pessoa não vê nada da 1ª (${txt.slice(0, 120)})`);
        assert.ok(txt.includes(MARCA.bia), `${k}: a 2ª pessoa vê os próprios dados (${txt.slice(0, 120)})`);
      }
      assert.ok(chamadas.every((c) => c.logado), 'toda chamada de rede saiu com pessoa logada');
    } finally {
      globalThis.fetch = fetchOrig;
      globalThis.setInterval = tempo.si;
      globalThis.clearInterval = tempo.ci;
      E.limparEstado();
      des();
    }
  });
});

describe('Menu de contexto (botão direito em abas, chats e botões)', () => {
  test('posicionarMenuContexto quantiza nos 4 quadrantes sem inline style', async () => {
    const M = await import('../crates/servico/web/ativos/js/lazy/menuContexto.js');
    const supEsq = M.posicionarMenuContexto(120, 80, 1440, 900);
    assert.equal(supEsq.ancX, 'esq');
    assert.equal(supEsq.ancY, 'cima');
    assert.equal(Number(supEsq.mx) % 2, 0);
    assert.equal(Number(supEsq.my) % 2, 0);

    const infDir = M.posicionarMenuContexto(1390, 860, 1440, 900);
    assert.equal(infDir.ancX, 'dir');
    assert.equal(infDir.ancY, 'baixo');
    assert.ok(Number(infDir.mx) >= 0 && Number(infDir.mx) <= 96);
    assert.ok(Number(infDir.my) >= 0 && Number(infDir.my) <= 96);

    // Com dimensões reais do menu, nunca vaza da viewport em nenhum ponto (740x700 e 1440x900)
    for (const [vw, vh] of [[740, 700], [1024, 768], [1440, 900]]) {
      const mw = 280;
      const mh = 460;
      for (const [x, y] of [[0, 0], [vw * 0.65, vh * 0.58], [vw * 0.61, vh * 0.61], [vw - 10, vh - 10], [vw / 2, vh / 2]]) {
        const p = M.posicionarMenuContexto(x, y, vw, vh, mw, mh);
        const mx = Number(p.mx);
        const my = Number(p.my);
        const left = p.ancX === 'esq' ? (mx / 100) * vw : vw - (mx / 100) * vw - mw;
        const top = p.ancY === 'cima' ? (my / 100) * vh : vh - (my / 100) * vh - mh;
        assert.ok(left >= 0 && left + mw <= vw, `X dentro da viewport (${vw}x${vh} @ ${x},${y}): left=${left}, right=${left + mw}`);
        assert.ok(top >= 0 && top + mh <= vh, `Y dentro da viewport (${vw}x${vh} @ ${x},${y}): top=${top}, bottom=${top + mh}`);
      }
    }
  });

  test('abrirMenuContexto navega por teclado, aplica M-73 e fecha no Escape restaurando foco', async () => {
    const des = instalarDomFalso();
    try {
      const M = await import('../crates/servico/web/ativos/js/lazy/menuContexto.js');
      const origem = document.createElement('button');
      document.body.append(origem);
      origem.focus();

      let clicado = 0;
      const menu = M.abrirMenuContexto({
        titulo: 'chat\u202Eperigo',
        subtitulo: 'Rodando',
        ancora: origem,
        evento: { clientX: 200, clientY: 160 },
        itens: [
          { tipo: 'separador' },
          { id: 'um', rotulo: 'Abrir conversa', icone: 'conversas', acao: () => { clicado = 1; } },
          { tipo: 'separador' },
          { tipo: 'separador' },
          { id: 'dois', rotulo: 'Encerrar conversa', perigo: true, acao: () => { clicado = 2; } },
          { tipo: 'separador' },
        ],
      });
      assert.ok(menu && M.menuContextoAberto(), 'menu aberto');
      assert.equal(menu.getAttribute('role'), 'menu');
      assert.equal(menu.querySelectorAll('[role="separator"]').length, 1, 'separadores duplicados e das pontas colapsados');
      assert.ok(menu.textContent.includes('U+202E'), 'M-73 revela bidi no título do cabeçalho');

      const itens = menu.querySelectorAll('[role="menuitem"]');
      assert.equal(itens.length, 2);
      assert.equal(document.activeElement, itens[0], 'primeiro item recebe foco');
      menu.dispatch('keydown', { key: 'ArrowDown' });
      assert.equal(document.activeElement, itens[1], 'ArrowDown avança o foco');
      menu.dispatch('keydown', { key: 'Escape' });
      assert.equal(M.menuContextoAberto(), false, 'Escape fecha o menu');
      assert.equal(document.activeElement, origem, 'foco volta à origem');

      // Clique executa ação e fecha o menu
      const menu2 = M.abrirMenuContexto({
        titulo: 'Chat',
        ancora: origem,
        itens: [{ id: 'a1', rotulo: 'Ação 1', acao: () => { clicado = 99; } }],
      });
      menu2.querySelector('[role="menuitem"]').dispatch('click');
      assert.equal(clicado, 99);
      assert.equal(M.menuContextoAberto(), false);
    } finally {
      des();
    }
  });

  test('construirMenuSessao / construirMenuAba / construirMenuBotaoRail respeitam papel somente_leitura e estado', async () => {
    const E = await import('../crates/servico/web/ativos/js/estado.js');
    const M = await import('../crates/servico/web/ativos/js/lazy/menuContexto.js');
    E.limparEstado();
    E.estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo', capacidades: {} };
    E.estado.areaAtiva = 'trabalho';
    E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', cor: 'ouro', arquivada: false, somente_leitura: false }];
    E.estado.sessoes.set('s-1', { sessao: 's-1', titulo: 'Ajuste API', estado: 'rodando', agente: 'claude', pasta: '/srv/app' });

    const mEscrita = M.construirMenuSessao('s-1', { ehDesktopLargo: () => true, abrirEmAba: () => {}, cancelarTurno: () => {}, encerrarSessao: () => {} });
    const idsEsc = mEscrita.itens.filter((x) => x.id).map((x) => x.id);
    assert.ok(idsEsc.includes('abrir-em-aba') && idsEsc.includes('abrir-ao-lado'));
    assert.ok(idsEsc.includes('copiar-link') && idsEsc.includes('copiar-pasta'));
    assert.ok(idsEsc.includes('fixar-conversa') && idsEsc.includes('alternar-lida'));
    assert.ok(idsEsc.includes('cancelar-turno') && idsEsc.includes('encerrar-conversa'));

    // Em área somente leitura, ações destrutivas/escrita não aparecem
    E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', cor: 'ouro', arquivada: false, somente_leitura: true }];
    const mLeitura = M.construirMenuSessao('s-1', { ehDesktopLargo: () => true, cancelarTurno: () => {}, encerrarSessao: () => {} });
    const idsLeit = mLeitura.itens.filter((x) => x.id).map((x) => x.id);
    assert.ok(!idsLeit.includes('cancelar-turno') && !idsLeit.includes('encerrar-conversa'), 'somente_leitura oculta mutações');

    // Aba de conversa combina opções do chat + ações de aba/painel
    E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', cor: 'ouro', arquivada: false, somente_leitura: false }];
    const painel = {
      id: 'p1',
      ativaId: 'aba-1',
      abas: [
        { id: 'aba-1', tipo: 'conversa', sessao: 's-1', titulo: 'Ajuste API' },
        { id: 'aba-2', tipo: 'orq', vista: 'caixa', titulo: 'Caixa' },
      ],
    };
    const mAba = M.construirMenuAba(painel.abas[0], painel, {
      ehDesktopLargo: () => true,
      totalPaineis: () => 1,
      dividirPainel: () => {},
      fecharAba: () => {},
      fecharOutras: () => {},
      fecharADireita: () => {},
    });
    const idsAba = mAba.itens.filter((x) => x.id).map((x) => x.id);
    assert.ok(idsAba.includes('fixar-conversa') && idsAba.includes('encerrar-conversa'));
    assert.ok(idsAba.includes('dividir-h') && idsAba.includes('fechar-aba') && idsAba.includes('fechar-outras') && idsAba.includes('fechar-direita'));

    // Aba de conversa inativa: "Abrir conversa" ativa a aba no painel
    let ativada = null;
    const painelInat = { ...painel, ativaId: 'aba-2' };
    const mAbaInat = M.construirMenuAba(painelInat.abas[0], painelInat, {
      ehDesktopLargo: () => true,
      ativarAba: (aid, pid) => { ativada = `${pid}:${aid}`; },
      abrirSessao: () => { ativada = 'so-sessao'; },
    });
    mAbaInat.itens.find((x) => x.id === 'abrir-conversa').acao();
    assert.equal(ativada, 'p1:aba-1', 'aba de conversa inativa é ativada junto ao abrir');

    // Botão Conversas na rail traz Nova conversa e lista lateral
    const mRail = M.construirMenuBotaoRail({ tipo: 'vista', vista: 'conversas', rotulo: 'Conversas' }, {
      ehDesktopLargo: () => true,
      rotaDaVista: () => '/conversas',
      novaConversa: () => {},
      abrirPainelLat: () => {},
      recarregarVista: () => {},
    });
    const idsRail = mRail.itens.filter((x) => x.id).map((x) => x.id);
    assert.ok(idsRail.includes('abrir-vista') && idsRail.includes('abrir-vista-lado') && idsRail.includes('nova-conversa') && idsRail.includes('lat-conversas'));

    // Botões Nova aba e Mesa (mobile)
    const mNova = M.construirMenuBotaoRail({ tipo: 'nova-aba' }, { novaAba: () => {}, novaConversa: () => {}, irNovoPedido: () => {} });
    const idsNova = mNova.itens.filter((x) => x.id).map((x) => x.id);
    assert.ok(idsNova.includes('nova-aba') && idsNova.includes('nova-conversa') && idsNova.includes('novo-pedido-caixa'));

    const mMesa = M.construirMenuBotaoRail({ tipo: 'mesa' }, { navegar: () => {}, abrirPainelLat: () => {} });
    const idsMesa = mMesa.itens.filter((x) => x.id).map((x) => x.id);
    assert.ok(idsMesa.includes('abrir-arquivos') && idsMesa.includes('abrir-navegador') && idsMesa.includes('abrir-terminal') && idsMesa.includes('lat-conversas'));
    E.limparEstado();
  });

  test('fixar e marcar não lida persistem por (pessoa, area) e limpam no sair/401 (W-95)', async () => {
    const E = await import('../crates/servico/web/ativos/js/estado.js');
    const store = new Map();
    const lsOrig = globalThis.localStorage;
    globalThis.localStorage = {
      get length() { return store.size; },
      key: (i) => [...store.keys()][i] ?? null,
      getItem: (k) => (store.has(k) ? store.get(k) : null),
      setItem: (k, v) => store.set(String(k), String(v)),
      removeItem: (k) => store.delete(k),
    };
    try {
      E.limparEstado();
      E.estado.eu = { pessoa: 'leo', nome: 'Leo', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo', capacidades: {} };
      E.estado.areaAtiva = 'trabalho';
      E.alternarFixarSessao('s-fix');
      E.marcarSessaoLida('s-nl', true);
      assert.equal(E.sessaoFixada('s-fix'), true);
      assert.equal(E.sessaoNaoLida('s-nl'), true);
      assert.ok(store.has('nucleo.conv.v1.leo.trabalho'), 'gravou na chave fechada de (pessoa, area)');

      // Recarrega do storage
      E.estado.conversasFixadas.clear();
      E.estado.conversasNaoLidas.clear();
      E.carregarPrefsConversas('trabalho');
      assert.equal(E.sessaoFixada('s-fix'), true);
      assert.equal(E.sessaoNaoLida('s-nl'), true);

      // Sair limpa memória e localStorage (W-95)
      E.limparArmazenamentoSessao();
      E.limparEstado();
      assert.equal(store.has('nucleo.conv.v1.leo.trabalho'), false, 'chave removida no sair/401');
      assert.equal(E.sessaoFixada('s-fix'), false);
      assert.equal(E.sessaoNaoLida('s-nl'), false);
    } finally {
      globalThis.localStorage = lsOrig;
      E.limparEstado();
    }
  });

  test('GerenciadorAbas.fecharOutras e fecharADireita fecham exatamente o esperado', async () => {
    const des = instalarDomFalso();
    try {
      const palco = document.createElement('div');
      palco.id = 'palco-abas';
      document.body.append(palco);
      const { GerenciadorAbas } = await import('../crates/servico/web/ativos/js/abas.js');
      const g = new GerenciadorAbas({ ehDesktopLargo: () => true });
      const a1 = g.abrir({ tipo: 'orq', vista: 'caixa', chave: 'orq:caixa', titulo: 'Caixa' }, { persistir: false });
      const a2 = g.abrir({ tipo: 'orq', vista: 'conversas', chave: 'orq:conversas', titulo: 'Conversas' }, { persistir: false });
      const a3 = g.abrir({ tipo: 'orq', vista: 'agenda', chave: 'orq:agenda', titulo: 'Agenda' }, { persistir: false });
      const a4 = g.abrir({ tipo: 'orq', vista: 'equipe', chave: 'orq:equipe', titulo: 'Equipe' }, { persistir: false });
      assert.equal(g.paineis[0].abas.length, 4);

      const nDir = await g.fecharADireita(a2.id);
      assert.equal(nDir, 2);
      assert.deepEqual(g.paineis[0].abas.map((x) => x.id), [a1.id, a2.id]);

      const nOut = await g.fecharOutras(a2.id);
      assert.equal(nOut, 1);
      assert.deepEqual(g.paineis[0].abas.map((x) => x.id), [a2.id]);
    } finally {
      des();
    }
  });
});

// ============================================================================
// Onda 2 Frontend · Árvore VPS, Markdown DOM seguro, 8 Visualizadores e PS-C2/PS-C4
// ============================================================================
describe('Onda 2 Frontend · Arquivos da VPS, Markdown seguro, Visualizadores e PS-C2/PS-C4', () => {
  test('C-33 / PS-C4: pacote inicial <= 150 KiB, >= 14 módulos lazy (<= 60 KiB cada) e 0 violações', () => {
    const ini = medirPacote();
    const laz = medirModulosLazy();
    const aud = auditar();
    assert.ok(ini.dentro, `inicial ${ini.gzipKiB.toFixed(2)} KiB > ${ORCAMENTO_KIB} KiB`);
    assert.ok(laz.arquivos.length >= 14, `esperado >= 14 módulos lazy, veio ${laz.arquivos.length}`);
    for (const m of laz.arquivos) {
      assert.ok(m.dentro, `módulo lazy ${m.arquivo} estourou: ${m.gzipKiB.toFixed(2)} KiB`);
    }
    assert.ok(laz.arquivos.some((m) => m.arquivo === 'ativos/js/lazy/arvore-vps.js'));
    assert.ok(laz.arquivos.some((m) => m.arquivo === 'ativos/js/lazy/markdown-doc.js'));
    assert.ok(laz.arquivos.some((m) => m.arquivo === 'ativos/js/lazy/arquivos-vis.js'));
    assert.deepEqual(aud.violacoes, [], `violações estáticas: ${JSON.stringify(aud.violacoes)}`);
  });

  test('markdown-doc.js: HTML cru como texto, XSS neutralizado, imagem externa bloqueada (CT-3), imagem relativa só extensão imagem, frontmatter, TOC, GFM, M-73 e tetos PS-A8', async () => {
    const {
      renderizarMarkdown, resolverCaminhoRelativo, ehExtensaoImagem,
      MAX_BYTES_MD, MAX_NOS_MD, MAX_PROF_MD,
    } = await import(new URL('../crates/servico/web/ativos/js/lazy/markdown-doc.js', import.meta.url));
    const des = instalarDomFalso();
    try {
      const abertos = [];
      const md = [
        '---',
        'titulo: Teste',
        '---',
        '# Título 1',
        '## Título 2',
        '### Título 3',
        '',
        '<script>alert(1)</script><img src=x onerror=alert(2)>',
        '',
        '- [x] Feito',
        '- [ ] Pendente',
        '',
        '> Citação segura',
        '',
        '| A | B |',
        '| :--- | ---: |',
        '| 1 | 2 |',
        '',
        '[Externo](https://exemplo.invalid/doc)',
        '[Interno](../src/app.js#L42-L58)',
        '[Malicioso](javascript:alert(1))',
        '[Escape](../../../../etc/passwd)',
        '',
        '![Foto relativa](../midia/logo.png)',
        '![Nao imagem](../src/app.js)',
        '![Externa bloqueada](https://cdn.exemplo.invalid/x.png)',
        '',
        '```js',
        'const x\u202E = 1;',
        '```',
      ].join('\n');

      const r = renderizarMarkdown(md, {
        area: 'trabalho',
        caminho: 'docs/guia.md',
        aoAbrirRelativo: (cam, linha) => abertos.push({ cam, linha }),
      });

      assert.equal(r.truncado, false);
      assert.equal(r.titulos.length, 3, 'coleta 3 títulos para TOC lateral');
      assert.ok(r.ocultos >= 1, 'revela caractere bidi M-73 no bloco de código');
      assert.ok(r.el.querySelector('details.md-frontmatter'), 'frontmatter YAML em <details>');
      assert.equal(r.el.querySelectorAll('script').length, 0, 'nenhum elemento <script> criado');
      assert.ok(r.el.textContent.includes('<script>alert(1)</script>'), 'HTML cru mantido como texto literal');
      assert.equal(r.el.querySelectorAll('input[type="checkbox"]').length, 2, 'checklists renderizados');
      assert.ok(r.el.querySelector('blockquote.md-cit'), 'citação renderizada');
      assert.ok(r.el.querySelector('table.md-tabela'), 'tabela GFM renderizada');

      const imgs = r.el.querySelectorAll('img');
      assert.equal(imgs.length, 1, 'apenas a imagem relativa com extensão de imagem vira <img>');
      assert.equal(imgs[0].getAttribute('src'), '/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2Flogo.png');
      assert.equal(r.el.querySelectorAll('[data-img-externa="bloqueada"]').length, 1, 'imagem externa bloqueada vira placeholder CT-3');

      const links = r.el.querySelectorAll('a');
      assert.ok(links.every((a) => !/^javascript:/i.test(a.getAttribute('href') || '')), 'zero href javascript:');
      const linkExt = links.find((a) => a.getAttribute('href') === 'https://exemplo.invalid/doc');
      assert.ok(linkExt && linkExt.getAttribute('target') === '_blank' && linkExt.getAttribute('rel') === 'noopener noreferrer');
      const linkRel = r.el.querySelector('a[data-caminho-rel="src/app.js"]');
      assert.ok(linkRel, 'link relativo resolvido para src/app.js');
      linkRel.dispatch('click');
      assert.deepEqual(abertos, [{ cam: 'src/app.js', linha: { inicio: 42, fim: 58 } }]);

      assert.equal(resolverCaminhoRelativo('docs/guia.md', '../../etc/passwd'), null, 'escape acima da raiz recusado');
      assert.equal(ehExtensaoImagem('a/b.png'), true);
      assert.equal(ehExtensaoImagem('a/b.env'), false);

      // Tetos rígidos PS-A8
      const grande = 'a'.repeat(1024);
      const rBytes = renderizarMarkdown(grande, { maxBytes: 500 });
      assert.equal(rBytes.truncado, true);
      assert.equal(rBytes.motivo, 'teto_bytes');
      assert.equal(MAX_BYTES_MD, 2 * 1024 * 1024);

      const muitosNos = Array.from({ length: 80 }, (_, i) => `Linha ${i} com **negrito** e \`cod\`.`).join('\n\n');
      const rNos = renderizarMarkdown(muitosNos, { maxNos: 50 });
      assert.equal(rNos.truncado, true);
      assert.equal(rNos.motivo, 'teto_nos');
      assert.equal(MAX_NOS_MD, 20000);

      const fundo = '> '.repeat(40) + 'profundo';
      const rProf = renderizarMarkdown(fundo, { maxProf: MAX_PROF_MD });
      assert.ok(rProf.el.textContent.includes('profundo'), 'aninhamento > 32 achata sem estourar pilha');
      assert.equal(MAX_PROF_MD, 32);
    } finally {
      des();
    }
  });

  test('arvore-vps.js: ordem natural, data-nivel 0..12+, faixa > 3.000, trancado, symlink, M-73, busca e limpeza PS-C2', async () => {
    const E = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
    const {
      ArvoreVps, nivelArvore, ordenarItensArvore, NIVEIS_ARVORE,
    } = await import(new URL('../crates/servico/web/ativos/js/lazy/arvore-vps.js', import.meta.url));

    assert.deepEqual(NIVEIS_ARVORE, ['0', '1', '2', '3', '4', '5', '6', '7', '8', '9', '10', '11', '12', '12+']);
    assert.equal(nivelArvore(0), '0');
    assert.equal(nivelArvore(12), '12');
    assert.equal(nivelArvore(13), '12+');
    assert.equal(nivelArvore(99), '12+');
    assert.equal(nivelArvore(-3), '0');

    const ord = ordenarItensArvore([
      { nome: 'arquivo10.txt', tipo: 'arquivo' },
      { nome: 'arquivo2.txt', tipo: 'arquivo' },
      { nome: 'z-pasta', tipo: 'pasta' },
      { nome: 'a-pasta', tipo: 'pasta' },
    ]);
    assert.deepEqual(ord.map((x) => x.nome), ['a-pasta', 'z-pasta', 'arquivo2.txt', 'arquivo10.txt']);

    const fetchOrig = globalThis.fetch;
    const des = instalarDomFalso();
    let arv = null;
    try {
      E.limparEstado();
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo', capacidades: { arquivos_vps: true } };
      E.estado.areaAtiva = 'trabalho';
      E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', cor: 'ouro', somente_leitura: false }];

      globalThis.fetch = async (url) => {
        const u = new URL(String(url), 'http://127.0.0.1');
        if (u.pathname.endsWith('/arquivos/arvore')) {
          return new Response(JSON.stringify({
            ok: true,
            area: 'trabalho',
            caminho: '',
            total: 3500,
            truncado: true,
            itens: [
              { nome: '.env', caminho: '.env', tipo: 'arquivo', trancado: true, tamanho: null, modificado_em: null },
              { nome: 'atalho.md', caminho: 'atalho.md', tipo: 'link', destino_interno: 'docs/guia.md' },
              { nome: 'bidi\u202E.txt', caminho: 'bidi\u202E.txt', tipo: 'arquivo' },
            ],
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        return new Response(JSON.stringify({ ok: true, itens: [] }), { status: 200, headers: { 'content-type': 'application/json' } });
      };

      const raiz = document.createElement('div');
      document.body.append(raiz);
      const abertos = [];
      arv = new ArvoreVps(raiz, { aoAbrirArquivo: (it) => abertos.push(it.caminho) });
      await arv.carregarPasta('', true);

      assert.ok(raiz.textContent.includes('3.000 itens'), 'faixa explícita quando > 3.000 itens');
      assert.ok(raiz.textContent.includes('Trancado'), 'item trancado sinalizado');
      assert.ok(raiz.textContent.includes('Ir ao destino'), 'symlink interno oferece Ir ao destino');
      assert.ok(raiz.textContent.includes('U+202E') && raiz.textContent.includes('M-73'), 'nome bidi revelado M-73');

      // Clicar em Ir ao destino abre o destino interno
      const btDest = raiz.querySelector('button[data-acao="ir-destino"]');
      btDest.dispatch('click');
      assert.deepEqual(abertos, ['docs/guia.md']);

      // Limpeza em estado-limpo (W-95 / PS-C2)
      E.limparEstado();
      assert.equal(arv.cachePastas.size, 0, 'estado-limpo zera cache da árvore');
      assert.equal(arv.resultadosBusca, null, 'estado-limpo zera busca');
    } finally {
      if (arv) arv.destruir();
      globalThis.fetch = fetchOrig;
      E.limparEstado();
      des();
    }
  });

  test('arquivos-vis.js: atributos fechados PS-C4, iframe HTML sandbox antes de src, CSV sem fórmula, 409 preserva rascunho, PS-C2 limpa mídia/iframes e PS-C1 bloqueia caminho inválido', async () => {
    const E = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
    const {
      VisualizadorArquivo, classificarArquivo, validarZoom, validarFundoImg,
      criarIframePreviaHtml, analisarCsv, ZOOMS_VALIDOS, FUNDOS_IMG,
    } = await import(new URL('../crates/servico/web/ativos/js/lazy/arquivos-vis.js', import.meta.url));
    const { caminhoArquivoValido } = await import(new URL('../crates/servico/web/ativos/js/main.js', import.meta.url));

    assert.equal(classificarArquivo('a/v.mp4'), 'video');
    assert.equal(classificarArquivo('a/f.png'), 'imagem');
    assert.equal(classificarArquivo('a/d.svg'), 'svg');
    assert.equal(classificarArquivo('a/s.mp3'), 'audio');
    assert.equal(classificarArquivo('a/g.md'), 'markdown');
    assert.equal(classificarArquivo('a/p.html'), 'html');
    assert.equal(classificarArquivo('a/m.pdf'), 'pdf');
    assert.equal(classificarArquivo('a/t.csv'), 'csv');
    assert.equal(classificarArquivo('a/c.rs'), 'texto');
    assert.equal(classificarArquivo('a/b.zip'), 'binario');

    assert.deepEqual(ZOOMS_VALIDOS, ['ajustar', '50', '75', '100', '125', '150', '200', '250']);
    assert.deepEqual(FUNDOS_IMG, ['xadrez', 'claro', 'escuro']);
    assert.equal(validarZoom('999'), 'ajustar');
    assert.equal(validarFundoImg('vermelho'), 'xadrez');

    // PS-C1: caminhoArquivoValido rejeita /pdf/original, escape .., absoluto e esquemas
    assert.equal(caminhoArquivoValido('docs/guia.md'), true);
    assert.equal(caminhoArquivoValido('../etc/passwd'), false);
    assert.equal(caminhoArquivoValido('/api/v1/areas/trabalho/arquivos/pdf/original'), false);
    assert.equal(caminhoArquivoValido('docs/pdf/original'), false);
    assert.equal(caminhoArquivoValido('https://exemplo.invalid/a.md'), false);

    // CSV RFC 4180 imune a formula injection
    const csv = analisarCsv('a,b\n"=CMD|x",+1+1\n');
    assert.deepEqual(csv, [['a', 'b'], ['=CMD|x', '+1+1']]);

    const fetchOrig = globalThis.fetch;
    const des = instalarDomFalso();
    let visHtml = null;
    let visTxt = null;
    try {
      // Prova ordem exata PS-C4: sandbox="" e referrerpolicy="no-referrer" gravados ANTES de src
      const ordem = [];
      const origCreate = document.createElement.bind(document);
      document.createElement = (tag) => {
        const el = origCreate(tag);
        if (String(tag).toLowerCase() === 'iframe') {
          const origSet = el.setAttribute.bind(el);
          el.setAttribute = (k, v) => { ordem.push(`${k}=${v}`); return origSet(k, v); };
          Object.defineProperty(el, 'src', {
            get() { return el.getAttribute('src') || ''; },
            set(v) { ordem.push(`src=${v}`); origSet('src', v); },
          });
        }
        return el;
      };
      const ifr = criarIframePreviaHtml('trabalho', 'docs/previa.html', 'previa.html');
      document.createElement = origCreate;
      const idxSandbox = ordem.indexOf('sandbox=');
      const idxRef = ordem.indexOf('referrerpolicy=no-referrer');
      const idxSrc = ordem.findIndex((x) => x.startsWith('src=/api/v1/areas/trabalho/arquivos/previa?caminho='));
      assert.ok(idxSandbox >= 0 && idxRef >= 0 && idxSrc > idxSandbox && idxSrc > idxRef, `sandbox e referrerpolicy antes de src (${JSON.stringify(ordem)})`);
      assert.equal(ifr.getAttribute('sandbox'), '');
      assert.equal(ifr.getAttribute('referrerpolicy'), 'no-referrer');
      assert.equal(ifr.hasAttribute('allow'), false);
      assert.equal(ifr.hasAttribute('srcdoc'), false);

      // Conflito 409 Conflict preservando rascunho + limpeza PS-C2
      E.limparEstado();
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'administrador', tipo_ator: 'pessoa', escopo_acesso: 'completo', capacidades: { arquivos_vps: true } };
      E.estado.areaAtiva = 'trabalho';
      E.estado.areas = [{ id: 'trabalho', nome: 'Trabalho', cor: 'ouro', somente_leitura: false }];

      let etagSrv = '"v1"';
      let conteudoSrv = 'linha 1\nlinha 2';
      globalThis.fetch = async (url, opts = {}) => {
        const u = new URL(String(url), 'http://127.0.0.1');
        if (u.pathname.endsWith('/arquivos/texto')) {
          return new Response(JSON.stringify({
            ok: true, caminho: 'src/app.js', conteudo: conteudoSrv, etag: etagSrv,
            tamanho: conteudoSrv.length, modificado_em: new Date().toISOString(),
            somente_leitura: false, execucao_automatica: false, anomalia_unicode: false,
          }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        if (u.pathname.endsWith('/arquivos/conteudo') && opts.method === 'PUT') {
          const corpo = JSON.parse(opts.body);
          if (corpo.etag_base !== etagSrv) {
            return new Response(JSON.stringify({
              ok: false, erro: { codigo: 'arquivo.conflito', mensagem: 'Mudou no disco', detalhes: { etag_atual: etagSrv } },
            }), { status: 409, headers: { 'content-type': 'application/json' } });
          }
          conteudoSrv = corpo.conteudo;
          etagSrv = '"v3"';
          return new Response(JSON.stringify({ ok: true, etag: etagSrv, tamanho: conteudoSrv.length }), { status: 200, headers: { 'content-type': 'application/json' } });
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'content-type': 'application/json' } });
      };

      const hostTxt = document.createElement('div');
      document.body.append(hostTxt);
      const sujas = [];
      visTxt = new VisualizadorArquivo(hostTxt, { area: 'trabalho', caminho: 'src/app.js', aoMudarSuja: (s) => sujas.push(s) });
      await new Promise((r) => setTimeout(r, 20));
      await visTxt.definirModo('editar');
      visTxt.rascunho = 'meu rascunho importante';
      visTxt.definirSuja(true);
      // Simula mudança concorrente no disco
      etagSrv = '"v2-remoto"';
      conteudoSrv = 'versao remota no disco';
      await visTxt.salvar();
      assert.ok(visTxt.conflito409, '409 abre resolução de conflito');
      assert.equal(visTxt.rascunho, 'meu rascunho importante', 'rascunho preservado integralmente no 409');
      assert.ok(hostTxt.querySelector('[data-acao="conflito-diff"]'), 'ação Ver diferença');
      assert.ok(hostTxt.querySelector('[data-acao="conflito-recarregar"]'), 'ação Recarregar do disco');
      assert.ok(hostTxt.querySelector('[data-acao="conflito-copia"]'), 'ação Salvar como cópia');
      assert.ok(hostTxt.querySelector('[data-acao="conflito-sobrescrever"]'), 'ação Sobrescrever');
      await visTxt.sobrescreverConflito();
      assert.equal(visTxt.conflito409, null, 'sobrescrever resolve conflito com etag_atual');
      assert.equal(conteudoSrv, 'meu rascunho importante');
      assert.equal(visTxt.suja, false);

      // Troca de área destrói iframe /previa e limpa visualizador (PS-C2)
      const hostHtml = document.createElement('div');
      document.body.append(hostHtml);
      visHtml = new VisualizadorArquivo(hostHtml, { area: 'trabalho', caminho: 'docs/previa-hostil.html' });
      assert.equal(hostHtml.querySelectorAll('iframe').length, 1);
      E.iniciarTrocaArea('clientes');
      assert.equal(visHtml.destruido, true, 'troca de área destrói visualizador da área anterior');
      assert.equal(hostHtml.querySelectorAll('iframe').length, 0, 'iframe /previa removido do DOM na troca');
      assert.equal(visTxt.destruido, true, 'visualizador texto da área anterior destruído');
      assert.equal(visTxt.conteudoDisco, '', 'conteúdo em memória zerado na troca');
    } finally {
      if (visHtml) visHtml.destruir();
      if (visTxt) visTxt.destruir();
      globalThis.fetch = fetchOrig;
      E.limparEstado();
      des();
    }
  });
});

describe('Onda 3 (Trilha 3A): Navegador ao Vivo, Terminal, Apps no Palco (CM-20.5/CM-22.4..22.6) e Espaços Salvos', () => {
  test('navegador-aba: mapearCoordenadasCanvas, FilaEntradaNavegador (>= 50 ms, <= 32 eventos), URL segura e pausa automática', async () => {
    const N = await import(new URL('../crates/servico/web/ativos/js/lazy/navegador-aba.js', import.meta.url));
    assert.equal(N.normalizarUrlNavegacao('exemplo.com/teste'), 'https://exemplo.com/teste');
    assert.equal(N.normalizarUrlNavegacao('javascript:alert(1)'), null, 'rejeita javascript:');
    assert.equal(N.normalizarUrlNavegacao('file:///etc/passwd'), null, 'rejeita file:');
    assert.equal(N.normalizarUrlNavegacao('data:text/html,x'), null, 'rejeita data:');

    const pt = N.mapearCoordenadasCanvas(640, 400, { left: 0, top: 0, width: 1280, height: 800 }, 1280, 800, 'caber');
    assert.deepEqual(pt, { x: 640, y: 400 });
    const ptClamp = N.mapearCoordenadasCanvas(-50, 9999, { left: 0, top: 0, width: 640, height: 400 }, 1280, 800, 'caber');
    assert.deepEqual(ptClamp, { x: 0, y: 800 });

    assert.equal(N.PAUSA_OCULTA_DESKTOP_MS, 120_000, 'pausa desktop = 2 min (PLT-TELA-26)');
    assert.equal(N.PAUSA_OCULTA_MOBILE_MS, 30_000, 'pausa mobile = 30 s (PLT-TELA-26)');

    const lotes = [];
    const fila = new N.FilaEntradaNavegador(async (evs) => { lotes.push(evs); }, 50, 32);
    // Movimentos consecutivos coalescem em 1 evento
    for (let i = 0; i < 10; i++) fila.enfileirar({ tipo: 'mouse', acao: 'mover', x: i, y: i });
    assert.equal(fila.fila.length, 1, 'movimentos consecutivos coalescidos');
    // 39 eventos adicionais não-coalescíveis -> total 40 -> 2 lotes (32 + 8) com intervalo >= 50 ms
    for (let i = 0; i < 39; i++) fila.enfileirar({ tipo: 'tecla', acao: 'pressionar', codigo: `Key${i}` });
    assert.equal(fila.fila.length, 40);
    const fimEspera = Date.now() + 800;
    while (lotes.length < 2 && Date.now() < fimEspera) await new Promise((r) => setTimeout(r, 30));
    assert.equal(lotes.length, 2, '40 eventos drenados em 2 lotes');
    assert.equal(lotes[0].length, 32, 'primeiro lote limitado exatamente a 32 eventos (PS-N3)');
    assert.equal(lotes[1].length, 8, 'restante drenado após intervalo >= 50 ms');
    fila.parar();
  });

  test('terminal-aba: parser ANSI seguro em segmentos (sem HTML cru) e limites cols×rows', async () => {
    const T = await import(new URL('../crates/servico/web/ativos/js/lazy/terminal-aba.js', import.meta.url));
    const segs = T.analisarAnsi('\x1b[1;32mOK\x1b[0m \x1b[31m<script>alert(1)</script>\x1b[0m');
    assert.equal(segs.length, 3);
    assert.equal(segs[0].texto, 'OK');
    assert.match(segs[0].classe, /ansi-bold/);
    assert.match(segs[0].classe, /ansi-fg-2/);
    assert.equal(segs[2].texto, '<script>alert(1)</script>');
    assert.match(segs[2].classe, /ansi-fg-1/);

    assert.deepEqual(T.limitarDimensoesTerminal(100, 24), { cols: 100, rows: 24 });
    assert.deepEqual(T.limitarDimensoesTerminal(5, 1), { cols: 20, rows: 5 });
    assert.deepEqual(T.limitarDimensoesTerminal(999, 999), { cols: 300, rows: 120 });
  });

  test('apps-palco: lista fechada postMessage (CM-22.5), altura somente em APP-34, fallback sem laço e Espaços Salvos + W-95', async () => {
    const des = instalarDomFalso();
    const lsOrig = globalThis.localStorage;
    const mapaLs = new Map();
    globalThis.localStorage = {
      get length() { return mapaLs.size; },
      key: (i) => [...mapaLs.keys()][i] ?? null,
      getItem: (k) => (mapaLs.has(String(k)) ? mapaLs.get(String(k)) : null),
      setItem: (k, v) => { mapaLs.set(String(k), String(v)); },
      removeItem: (k) => { mapaLs.delete(String(k)); },
      clear: () => { mapaLs.clear(); },
    };
    const E = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
    const A = await import(new URL('../crates/servico/web/ativos/js/lazy/apps-palco.js', import.meta.url));
    try {
      E.limparEstado();
      E.estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'admin' };
      E.estado.areaAtiva = 'trabalho';
      E.estado.origensAppsPermitidas = ['https://app.teste.local'];

      // Espaços salvos por (pessoa, area) em localStorage + limpeza em W-95
      const salvo = A.salvarEspacoAtual('Foco Onda 3', {
        v: 1,
        paineis: [{ id: 'p0', abas: [{ id: 'caixa', tipo: 'caixa', titulo: 'Caixa', fixa: true }, { id: 'nav-1', tipo: 'navegador', titulo: 'Navegador' }], ativa: 'caixa' }],
        ativoPainel: 0,
      });
      assert.ok(salvo && salvo.nome === 'Foco Onda 3');
      assert.equal(A.listarEspacosSalvos().length, 1);
      E.limparArmazenamentoSessao();
      assert.equal(A.listarEspacosSalvos().length, 0, 'W-95: sair/401 limpa nucleo.espacos.v1.*');

      // Validação de altura quantizada (CM-22.5 sem element.style)
      assert.deepEqual(A.limitarAlturaCartao(50), { px: 80, degrau: '80' });
      assert.deepEqual(A.limitarAlturaCartao(9999), { px: 1200, degrau: '1200' });
      assert.deepEqual(A.limitarAlturaCartao(420), { px: 420, degrau: '440' });

      // PostMessage: tipo fora da lista fechada é ignorado sem responder; altura no palco é ignorada; altura em APP-34 aplica data-altura-px
      const hostPalco = document.createElement('div');
      const hostCartao = document.createElement('div');
      document.body.append(hostPalco, hostCartao);
      const enviadasPalco = [];
      const enviadasCartao = [];
      const winPalco = { postMessage: (d, o) => enviadasPalco.push({ d, o }) };
      const winCartao = { postMessage: (d, o) => enviadasCartao.push({ d, o }) };

      A.limparAppsPalco({ resetarTentativas: true });
      const mPalco = A.montarAppNoPalco(
        { id: 'app-achados', slug: 'achados', titulo: 'Achados', urlIsolada: 'https://app.teste.local/achados', modoAbertura: 'aba_isolada' },
        hostPalco,
        {},
      );
      assert.ok(mPalco && mPalco.iframe, 'montou iframe do palco');
      Object.defineProperty(mPalco.iframe, 'contentWindow', { value: winPalco, configurable: true });

      const mCartao = A.montarCartaoApp34(hostCartao, { id: 'card-1', slug: 'achados', nome: 'Achados', urlIsolada: 'https://app.teste.local/achados' });
      assert.ok(mCartao && mCartao.iframe, 'montou iframe do cartão APP-34');
      Object.defineProperty(mCartao.iframe, 'contentWindow', { value: winCartao, configurable: true });

      // Mensagem fora da lista fechada -> ignorada silenciosamente (0 respostas)
      await A.tratarMensagemIframe({ origin: 'https://app.teste.local', source: winPalco, data: { tipo: 'app:shell', cmd: 'id' } });
      assert.equal(enviadasPalco.length, 0, 'tipo desconhecido não recebe resposta');

      // nucleo:altura no palco -> ignorado
      await A.tratarMensagemIframe({ origin: 'https://app.teste.local', source: winPalco, data: { tipo: 'nucleo:altura', px: 600 } });
      assert.equal(mPalco.iframe.getAttribute('data-altura-px'), null, 'nucleo:altura ignorado no palco');

      // nucleo:altura em APP-34 -> clamp 80..1200 sem style
      await A.tratarMensagemIframe({ origin: 'https://app.teste.local', source: winCartao, data: { tipo: 'nucleo:altura', px: 9999 } });
      assert.equal(mCartao.iframe.getAttribute('data-altura-px'), '1200');
      assert.equal(mCartao.iframe.getAttribute('data-altura-cartao'), '1200');

      // nucleo:tela trunca titulo <= 120 e detalhe <= 140
      await A.tratarMensagemIframe({
        origin: 'https://app.teste.local',
        source: winPalco,
        data: { tipo: 'nucleo:tela', titulo: 'T'.repeat(200), detalhe: 'D'.repeat(200) },
      });
      const telaReg = E.estado.telasApp.get('achados');
      assert.ok(telaReg, 'contexto de tela registrado em estado.telasApp');
      assert.equal(telaReg.titulo.length, 120);
      assert.equal(telaReg.detalhe.length, 140);

      // nucleo:sem_sessao -> fallback sem laço; 2ª tentativa na mesma carga já cai direto em fallback sem iframe
      await A.tratarMensagemIframe({ origin: 'https://app.teste.local', source: winPalco, data: { tipo: 'nucleo:sem_sessao' } });
      assert.equal(hostPalco.querySelectorAll('iframe').length, 0, 'iframe removido após nucleo:sem_sessao');
      assert.ok(hostPalco.querySelector('.app-fallback-box'), 'exibe fallback Abrir em aba própria');

      const hostPalco2 = document.createElement('div');
      const mPalco2 = A.montarAppNoPalco(
        { id: 'app-achados-2', slug: 'achados', titulo: 'Achados', urlIsolada: 'https://app.teste.local/achados', modoAbertura: 'aba_isolada' },
        hostPalco2,
        {},
      );
      assert.equal(mPalco2, null, 'CM-20.5: máximo 1 tentativa por app por carga da página');
      assert.equal(hostPalco2.querySelectorAll('iframe').length, 0);
      assert.ok(hostPalco2.querySelector('.app-fallback-box'));

      A.limparAppsPalco({ resetarTentativas: true });
    } finally {
      if (lsOrig === undefined) delete globalThis.localStorage;
      else globalThis.localStorage = lsOrig;
      E.limparEstado();
      des();
    }
  });

  test('Simulador Onda 3: rotas navegador (S-23, R12, PS-N4), terminal (teto 8, Last-Event-ID), bilhete, rascunho 404 não-oráculo e host cross-origin', async () => {
    const appSrv = criarServidorAppCrossOrigin({ slug: 'achados', nome: 'Achados' });
    const origemApp = await appSrv.escutar(0, '127.0.0.1');
    const sim = criarServidor({
      origensApps: [origemApp],
      aoRevogarSessao: (p) => appSrv.revogarSessoes(p),
    });
    const base = await sim.escutar(0, '127.0.0.1');
    appSrv.definirMundo(sim.mundo);
    appSrv.definirOrigemPortal(base);

    const api = async (token, metodo, caminho, corpo) => {
      const r = await fetch(base + caminho, {
        method: metodo,
        headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json', 'Idempotency-Key': `o3-${Date.now()}-${Math.random()}` },
        body: corpo === undefined ? undefined : JSON.stringify(corpo),
      });
      return { status: r.status, json: await r.json().catch(() => null), texto: null };
    };
    const tokAna = sim.credenciais.token;
    const tokBia = (await (await fetch(`${base}/_sim/credenciais`, {
      method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ pessoa: 'bia' }),
    })).json()).token;

    try {
      // Navegador: R12 bloqueia loopback; S-23 bloqueia outra pessoa; PS-N4 bloqueia upload de .env
      const rLoop = await api(tokAna, 'POST', '/api/v1/areas/trabalho/navegador/abas', { perfil: 'padrao', url: 'http://127.0.0.1:9999/' });
      assert.equal(rLoop.status, 400, 'R12: loopback recusado');

      const rAba = await api(tokAna, 'POST', '/api/v1/areas/trabalho/navegador/abas', { perfil: 'padrao', url: 'https://exemplo.org/' });
      assert.equal(rAba.status, 200);
      const abaId = rAba.json.aba.aba_id;

      const rBia = await api(tokBia, 'POST', `/api/v1/areas/trabalho/navegador/abas/${abaId}/navegar`, { url: 'https://exemplo.net/' });
      assert.equal(rBia.status, 403, 'S-23: outra pessoa não opera aba alheia');

      const rEnv = await api(tokAna, 'POST', `/api/v1/areas/trabalho/navegador/abas/${abaId}/upload`, { pedido_id: 'up-1', origem: 'area', caminho: '.env' });
      assert.equal(rEnv.status, 403, 'PS-N4: arquivo trancado .env bloqueado no upload');

      const rCap = await api(tokAna, 'POST', `/api/v1/areas/trabalho/navegador/abas/${abaId}/captura`, { formato: 'png', salvar_na_area: { caminho: 'capturas/teste.png' } });
      assert.equal(rCap.status, 200);
      assert.equal(rCap.json.caminho_salvo, 'capturas/teste.png');

      // Terminal: teto 8 sessões vivas + 429 na 9ª + S-23
      const idsTerm = [];
      for (let i = 0; i < 8; i++) {
        const rt = await api(tokAna, 'POST', '/api/v1/areas/trabalho/terminal/sessoes', { cols: 80, rows: 24 });
        assert.equal(rt.status, 200);
        idsTerm.push(rt.json.sessao.id);
      }
      const r9 = await api(tokAna, 'POST', '/api/v1/areas/trabalho/terminal/sessoes', { cols: 80, rows: 24 });
      assert.equal(r9.status, 429, 'teto de 8 terminais vivos retorna 429');
      const rTermBia = await api(tokBia, 'POST', `/api/v1/areas/trabalho/terminal/sessoes/${idsTerm[0]}/entrada`, { dados: 'ls\n' });
      assert.equal(rTermBia.status, 403, 'S-23: outra pessoa não opera terminal alheio');

      // Bilhete + rascunho de uso único + 404 não-oráculo para outra pessoa
      const rBil = await api(tokAna, 'POST', '/api/v1/apps/achados/bilhete', { modo_embutido: true });
      assert.equal(rBil.status, 200);
      assert.ok(rBil.json.bilhete);

      const rCriaRasc = await (await fetch(`${base}/_sim/rascunho`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ pessoa: 'ana', app_slug: 'achados', app_nome: 'Achados', origem_app: origemApp, texto: 'Checar oferta #7' }),
      })).json();
      assert.equal(rCriaRasc.ok, true);

      const rRascBia = await api(tokBia, 'POST', `/api/v1/conversas/rascunhos/${rCriaRasc.id}/abrir`, {});
      assert.equal(rRascBia.status, 404, 'CM-22.4: 404 não-oráculo para rascunho de outra pessoa');

      const rRascAna1 = await api(tokAna, 'POST', `/api/v1/conversas/rascunhos/${rCriaRasc.id}/abrir`, {});
      assert.equal(rRascAna1.status, 200);
      assert.equal(rRascAna1.json.texto, 'Checar oferta #7');

      const rRascAna2 = await api(tokAna, 'POST', `/api/v1/conversas/rascunhos/${rCriaRasc.id}/abrir`, {});
      assert.equal(rRascAna2.status, 404, 'CM-22.4: rascunho de uso único retorna 404 na 2ª tentativa');

      // Publicado fora da ponte (CM-22.4): /_nucleo/ponte/* retorna 404
      appSrv.definirPublicado(true);
      const rPub = await fetch(`${origemApp}/_nucleo/ponte/rascunho`, { method: 'POST' });
      assert.equal(rPub.status, 404, 'Publicado nunca expõe /_nucleo/ponte/*');
      const rEmbPub = await fetch(`${origemApp}/_nucleo/embutir`);
      assert.equal(rEmbPub.status, 403, 'Publicado não pode ser emoldurado');
    } finally {
      await sim.fechar();
      await appSrv.fechar();
    }
  });
});

// =====================================================================
// Aparência configurável (v2 sobre a C-33): paleta Grade (OKLCH, matiz da marca), cantos e texto
// em css/lazy/config.css; no pacote inicial só o tema.js copia `portal.aparencia` para o <html>.
// =====================================================================
describe('Aparência (#3163) · Grade em toda matiz passa no W-2, tema.js antes da pintura e tela de Configurações', () => {
  const CSS_CONFIG = () => readFileSync(join(WEB, 'ativos', 'css', 'lazy', 'config.css'), 'utf8');

  test('o bloco gerado no css/lazy/config.css confere com scripts/gerar-aparencia.mjs e nada dele vai no app.css', async () => {
    const g = await import(new URL('../scripts/gerar-aparencia.mjs', import.meta.url));
    const css = CSS_CONFIG();
    assert.equal(g.aplicar(css, g.gerarBloco()), css, 'rode node scripts/gerar-aparencia.mjs');
    assert.equal(css.split(g.INICIO).length, 2, 'um bloco só');
    assert.doesNotMatch(CSS, /data-paleta|data-matiz|data-cantos|data-texto|\.paleta-opcao|\.amostra-matiz/, 'Aparência fora do pacote inicial (C-33)');
    assert.ok(!medirPacote(WEB).arquivos.some((x) => /config\.css$/.test(x.arquivo)), 'config.css não é arquivo inicial');
  });

  test('cada matiz aceita × claro/escuro: os tokens da Grade passam em 100% dos pares W-2', async () => {
    const g = await import(new URL('../scripts/gerar-aparencia.mjs', import.meta.url));
    const css = CSS_CONFIG();
    const corpo = (sel) => {
      const i = css.indexOf(`${sel} {`);
      assert.ok(i >= 0, `bloco ${sel}`);
      const ini = css.indexOf('{', i) + 1;
      const tokens = {};
      for (const linha of css.slice(ini, css.indexOf('}', ini)).split(';')) {
        const k = linha.indexOf(':');
        if (k > 0 && linha.trim().startsWith('--')) tokens[linha.slice(0, k).trim()] = linha.slice(k + 1).trim();
      }
      return tokens;
    };
    const claro = corpo(g.SEL_GRADE.join(',\n'));
    const escuro = { ...claro, ...corpo(g.SEL_GRADE.map((x) => `${x}[data-tema="escuro"]`).join(',\n')) };
    const base = extrairTokens(CSS);
    for (const tema of ['claro', 'escuro']) {
      const t = tema === 'claro' ? claro : escuro;
      for (const k of Object.keys(base[tema].tokens)) {
        if (/^--(sombra|veu)/.test(k)) continue; // sombras e véu vêm da paleta do app.css
        assert.ok(k in t, `Grade ${tema} define ${k} (mesmos tokens de cor da paleta do app.css)`);
      }
    }
    let pares = 0;
    let menor = Infinity;
    assert.match(claro['--marca-le'], new RegExp(`^calc\\(${g.LE_BASE} \\+ ${g.LE_AMPLITUDE} \\* cos\\(var\\(--matiz\\) \\* 1deg\\)\\)$`));
    for (const H of g.MATIZES) {
      assert.ok(css.includes(`:root[data-matiz="${H}"]{--matiz:${H}}`), `regra da matiz ${H}`);
      const le = g.LE_BASE + g.LE_AMPLITUDE * Math.cos((H * Math.PI) / 180);
      for (const [tema, toks] of [['claro', claro], ['escuro', escuro]]) {
        const cores = {};
        for (const [k, v] of Object.entries(toks)) {
          if (!/^oklch\(/.test(v) || v.includes('/')) continue;
          cores[k] = v.replace('calc(var(--marca-le) - 0.05)', String(le - 0.05)).replace('var(--marca-le)', String(le)).replace('var(--matiz)', String(H));
        }
        const r = avaliarPares(cores, H);
        pares += r.length;
        const ruins = r.filter((x) => !x.ok);
        menor = Math.min(menor, ...r.map((x) => x.razao / x.minimo));
        assert.deepEqual(ruins, [], `matiz ${H} ${tema}: ${ruins.map((x) => `${x.frente}/${x.fundo}=${x.razao}`).join(', ')}`);
      }
    }
    assert.ok(g.MATIZES.includes(268) && g.MATIZES.length === 73, `${g.MATIZES.length} matizes`);
    assert.ok(pares > 73 * 2 * 60 && menor >= 1, `pares ${pares}, menor folga ${menor}`);
  });

  test('atalhos, padrão e validação iguais no lazy/config.js e no gerador', async () => {
    const g = await import(new URL('../scripts/gerar-aparencia.mjs', import.meta.url));
    const E = await import(new URL('../crates/servico/web/ativos/js/lazy/config.js', import.meta.url));
    const { chavePrefPermitida } = await import(new URL('../crates/servico/web/ativos/js/estado.js', import.meta.url));
    assert.deepEqual(E.MATIZES_NOMEADAS, g.MATIZES_NOMEADAS);
    assert.equal(E.APARENCIA_PADRAO.matiz, g.MATIZ_PADRAO);
    assert.equal(E.APARENCIA_PADRAO.paleta, 'grade', 'padrão Grade (opção (a) da #3163)');
    for (const H of g.MATIZES) assert.equal(E.matizValida(H), true, `${H} aceita`);
    for (const ruim of [-5, 360, 267, 2.5, '12a', null, undefined, '1e2']) assert.equal(E.matizValida(ruim), false, `${ruim} recusada`);
    assert.deepEqual(E.normalizarAparencia(null), { ...E.APARENCIA_PADRAO });
    assert.deepEqual(E.normalizarAparencia({ paleta: 'neon', matiz: 999, cantos: 'x', texto: 'enorme' }), { ...E.APARENCIA_PADRAO });
    assert.deepEqual(E.normalizarAparencia({ paleta: 'grade', matiz: '165', cantos: 'retos', texto: 'grande' }), { paleta: 'grade', matiz: 165, cantos: 'retos', texto: 'grande' });
    assert.equal(chavePrefPermitida('portal.aparencia'), true);
    assert.deepEqual(E.atributosAparencia({ paleta: 'grade', matiz: 30, cantos: 'retos', texto: 'padrao' }), { 'data-paleta': 'grade', 'data-matiz': '30', 'data-cantos': 'retos', 'data-texto': 'padrao' });
  });

  test('tema.js: tema e aparência guardados no <html> antes da pintura; CSS da Aparência só com escolha guardada', async () => {
    const { runInNewContext } = await import('node:vm');
    const src = readFileSync(join(WEB, 'ativos', 'js', 'tema.js'), 'utf8');
    const rodar = (guardado, { escuroNoSistema = false, semArmazenamento = false } = {}) => {
      const dataset = {};
      const links = [];
      const mapa = new Map(Object.entries(guardado));
      runInNewContext(src, {
        localStorage: { getItem: (k) => { if (semArmazenamento) throw new Error('privado'); return mapa.has(k) ? mapa.get(k) : null; } },
        matchMedia: () => ({ matches: escuroNoSistema }),
        JSON,
        document: {
          documentElement: { dataset },
          currentScript: { src: 'http://x/ativos/v123/js/tema.js' },
          head: { append: (el) => { links.push(el); } },
          createElement: (tag) => ({ tag }),
        },
        Object,
      });
      return { dataset: { ...dataset }, links };
    };
    assert.equal(rodar({}).links.length, 1, 'padrão Grade: o CSS da Aparência entra em toda carga');
    assert.deepEqual(rodar({}).dataset, { tema: 'claro' }, 'sem escolha: só o tema; a Grade vem do seletor :not([data-paleta])');
    assert.deepEqual(rodar({}, { escuroNoSistema: true }).dataset, { tema: 'escuro' });
    assert.deepEqual(rodar({ 'portal.tema': 'claro' }, { escuroNoSistema: true }).dataset, { tema: 'claro' });
    assert.deepEqual(rodar({}, { semArmazenamento: true, escuroNoSistema: true }).dataset, { tema: 'escuro' }, 'navegação privada segue o sistema');
    const r = rodar({ 'portal.tema': 'escuro', 'portal.aparencia': JSON.stringify({ paleta: 'grade', matiz: 200, cantos: 'retos', texto: 'grande' }) });
    assert.deepEqual(Object.fromEntries(Object.entries(r.dataset).map(([k, v]) => [k, String(v)])), { tema: 'escuro', paleta: 'grade', matiz: '200', cantos: 'retos', texto: 'grande' });
    assert.equal(r.links.length, 1);
    // Caminho tirado do próprio tema.js: o servidor só serve /ativos/<versão>/… (web.rs).
    assert.deepEqual(r.links[0], { tag: 'link', blocking: 'render', rel: 'stylesheet', href: 'http://x/ativos/v123/js/tema.js/../../css/lazy/config.css' });
    assert.equal(new URL(r.links[0].href).pathname, '/ativos/v123/css/lazy/config.css');
    assert.deepEqual(Object.keys(r.links[0]).slice(1, 3), ['blocking', 'rel'], 'blocking antes de o link começar a carregar');
    assert.deepEqual(rodar({ 'portal.aparencia': '{quebrado' }).dataset, { tema: 'claro' }, 'JSON quebrado: fica o padrão');
    // Lista fechada: JSON adulterado não põe outro data-* no <html> nem troca o tema.
    const adulterado = rodar({ 'portal.tema': 'escuro', 'portal.aparencia': JSON.stringify({ tema: 'claro', foo: 'x', onclick: 'y', paleta: 'grade', matiz: 30, cantos: 'retos', texto: 'padrao' }) });
    assert.deepEqual(Object.keys(adulterado.dataset).sort(), ['cantos', 'matiz', 'paleta', 'tema', 'texto']);
    assert.equal(adulterado.dataset.tema, 'escuro');
    // Valor torto vira atributo sem regra no CSS (o seletor é a lista fechada) e a tela normaliza ao abrir.
    const css = CSS_CONFIG();
    assert.ok(!css.includes('data-matiz="267"') && !css.includes('data-paleta="neon"'));
  });

  test('Configurações › Aparência: paleta, atalhos de matiz, cantos, texto e voltar ao padrão, sem estilo inline', async () => {
    const E = await import(new URL('../crates/servico/web/ativos/js/lazy/config.js', import.meta.url));
    const des = instalarDomFalso();
    try {
      limparEstado();
      estado.eu = { pessoa: 'ana', nome: 'Ana', papel: 'usuario', tipo_ator: 'pessoa' };
      let ap = { ...E.APARENCIA_PADRAO };
      const mudancas = [];
      const rc = document.createElement('div');
      document.body.append(rc);
      const vc = new E.VistaConfig(rc, {
        obterPreferenciaTema: () => 'sistema',
        obterAparencia: () => ap,
        aoMudarAparencia: (p) => { mudancas.push(p); ap = E.normalizarAparencia({ ...ap, ...p }); },
      });
      vc.definirSecao('aparencia');
      const clicar = (el) => el.dispatch('click');
      assert.equal(rc.querySelector('[data-paleta-config="grade"]').getAttribute('aria-pressed'), 'true', 'Grade é o padrão');
      assert.equal(rc.querySelector('[data-acao="aparencia-padrao"]').disabled, true, 'padrão: nada a voltar');
      clicar(rc.querySelector('[data-paleta-config="oldschool"]'));
      assert.deepEqual(mudancas.at(-1), { paleta: 'oldschool' });
      assert.equal(rc.querySelector('[data-matiz-config]'), null, 'na Old School não há matiz');
      clicar(rc.querySelector('[data-paleta-config="grade"]'));
      assert.deepEqual(mudancas.at(-1), { paleta: 'grade' });
      assert.equal(rc.querySelectorAll('[data-matiz-config]').length, E.MATIZES_NOMEADAS.length);
      assert.equal(rc.querySelector('[data-matiz-config="268"]').getAttribute('aria-pressed'), 'true');
      assert.ok(rc.querySelector('.matiz-regua'), 'régua de ajuste fino');

      clicar(rc.querySelector('[data-matiz-config="165"]'));
      assert.deepEqual(mudancas.at(-1), { matiz: 165 });
      assert.equal(rc.querySelector('[data-matiz-config="165"]').getAttribute('aria-pressed'), 'true');
      clicar(rc.querySelector('[data-cantos-config="retos"]'));
      clicar(rc.querySelector('[data-texto-config="grande"]'));
      assert.deepEqual(ap, { paleta: 'grade', matiz: 165, cantos: 'retos', texto: 'grande' });
      assert.ok(!rc.querySelector('[data-acao="aparencia-padrao"]').disabled, 'com escolha própria, dá pra voltar ao padrão');
      clicar(rc.querySelector('[data-acao="aparencia-padrao"]'));
      assert.deepEqual(ap, { ...E.APARENCIA_PADRAO });
      assert.match(rc.textContent, /salvas só neste navegador/);
      rc.remove();
    } finally {
      limparEstado();
      des();
    }
    const src = readFileSync(join(WEB, 'ativos', 'js', 'lazy', 'config.js'), 'utf8') + readFileSync(join(WEB, 'ativos', 'js', 'tema.js'), 'utf8');
    assert.doesNotMatch(src, /\.style\b|style=|setProperty|insertRule|adoptedStyleSheets/, 'aparência só por atributo (W-11, C-8)');
  });

  test('definirAparencia grava só o que difere do padrão e põe os atributos no <html>', async () => {
    const E = await import(new URL('../crates/servico/web/ativos/js/lazy/config.js', import.meta.url));
    const des = instalarDomFalso();
    const lsOrig = globalThis.localStorage;
    const mapa = new Map();
    globalThis.localStorage = {
      getItem: (k) => (mapa.has(k) ? mapa.get(k) : null),
      setItem: (k, v) => { mapa.set(k, String(v)); },
      removeItem: (k) => { mapa.delete(k); },
    };
    try {
      const ap = E.definirAparencia({ paleta: 'grade', matiz: 30 });
      assert.deepEqual(ap, { ...E.APARENCIA_PADRAO, matiz: 30 });
      assert.deepEqual(JSON.parse(localStorage.getItem('portal.aparencia')), { ...ap, v: E.VERSAO_APARENCIA });
      assert.equal(document.documentElement.getAttribute('data-paleta'), 'grade');
      assert.equal(document.documentElement.getAttribute('data-matiz'), '30');
      assert.deepEqual(E.lerAparencia(), ap);
      E.definirAparencia({ ...E.APARENCIA_PADRAO });
      assert.equal(localStorage.getItem('portal.aparencia'), null, 'padrão apaga a chave (o tema.js não liga o CSS lazy)');
      assert.equal(document.documentElement.getAttribute('data-paleta'), 'grade');
    } finally {
      if (lsOrig === undefined) delete globalThis.localStorage;
      else globalThis.localStorage = lsOrig;
      des();
    }
  });
});
