// Testes unitários e de integração (DOM simulado) da proteção de credenciais e
// segredos no texto do chat (CONV-24 + máscara inline + /segredo + alerta ao vivo).
// Node 22 puro (node --test).

import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { instalarDomFalso } from './dom-falso.mjs';
import { WEB } from './medir.mjs';

const modUrl = (rel) => pathToFileURL(join(WEB, 'ativos', 'js', rel)).href;

const {
  acharSegredos,
  mascararExibicao,
  construirNosMascarados,
  mascararElemento,
  mascararSegredosNaConversa,
  mascararSegredosNaFila,
  CARACTERE_MASCARA,
} = await import(modUrl('lazy/n3a-mascara-segredo.js'));

describe('Detector linear de credenciais e atribuições sensíveis', () => {
  test('reconhece todos os formatos publicados (CorpPane + DeepSeek Harness)', () => {
    const casos = [
      ['ANTHROPIC_API_KEY', `sk-ant-api03-${'a1'.repeat(20)}`],
      ['OPENROUTER_API_KEY', `sk-or-v1-${'b2'.repeat(18)}`],
      ['OPENAI_API_KEY', `sk-proj-${'Z'.repeat(40)}`],
      ['OPENAI_API_KEY', `sk-0123456789abcdef0123456789abcdef`],
      ['GOOGLE_API_KEY', `AIza${'A1b2c'.repeat(7)}`],
      ['GITHUB_TOKEN', `ghp_${'A1b2'.repeat(9)}`],
      ['GITHUB_TOKEN', `github_pat_${'A1b2_'.repeat(5)}`],
      ['GITLAB_TOKEN', `glpat-${'x9Y8_'.repeat(5)}`],
      ['NPM_TOKEN', `npm_${'a1B2'.repeat(9)}`],
      ['HUGGINGFACE_TOKEN', `hf_${'c3D4'.repeat(8)}`],
      ['AWS_ACCESS_KEY_ID', 'AKIA0123456789ABCDEF'],
      ['AWS_ACCESS_KEY_ID', 'ASIA0123456789ABCDEF'],
      ['ALIBABA_ACCESS_KEY_ID', 'LTAI5tAbCdEfGh1234'],
      ['TENCENT_SECRET_ID', `AKID${'1a2B'.repeat(8)}`],
      ['SLACK_TOKEN', 'xoxb-1234567890-abcdefghijk'],
      ['STRIPE_SECRET_KEY', `sk_live_${'9zY8'.repeat(4)}`],
      ['STRIPE_SECRET_KEY', `rk_test_${'7xW6'.repeat(4)}`],
      ['STRIPE_WEBHOOK_SECRET', `whsec_${'5vU4'.repeat(6)}`],
      ['GROQ_API_KEY', `gsk_${'1a2B'.repeat(10)}`],
      ['XAI_API_KEY', `xai-${'3c4D'.repeat(10)}`],
      ['CLOUDFLARE_API_TOKEN', `cfut_${'5e6F'.repeat(8)}`],
      ['SENDGRID_API_KEY', `SG.${'a1'.repeat(9)}.${'b2'.repeat(9)}`],
      ['JWT_SEGREDO', 'eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U'],
      ['TELEGRAM_BOT_TOKEN', `123456789:AAH${'x'.repeat(32)}`],
      ['CHAVE_PRIVADA', '-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0\n-----END PRIVATE KEY-----'],
    ];
    for (const [tipoEsperado, seg] of casos) {
      const texto = `usa ${seg} aqui`;
      const achados = acharSegredos(texto);
      assert.equal(achados.length, 1, `esperava 1 achado para ${tipoEsperado}`);
      assert.equal(achados[0].tipo, tipoEsperado);
      assert.equal(texto.slice(achados[0].ini, achados[0].fim), seg);
    }
  });

  test('evita falso positivo em sk- sem dígito e em texto comum', () => {
    const inocentes = [
      'identificador sk-nome-de-alguma-variavel-longa sem digitos',
      'texto normal sobre token usage: 1500 tokens e password_policy=strict',
      'config: secret_name=OPENAI_API_KEY e api_key_env=MINHA_CHAVE',
      'API_KEY=<MINHA_CHAVE> e DB_PASSWORD={{cofre:BANCO}} e SECRET=changeme',
      'API_KEY=OPENAI_API_KEY e PASSWORD=sua_senha_aqui e TOKEN=xxxxxxxxxxxx',
      'API_URL=https://api.exemplo.com/v1/clientes',
      'https://ana@exemplo.com/rota e mailto:ana@exemplo.com',
      'https://exemplo.com:8080#contato@exemplo.com',
      'sha 3f2a9c1d8e7b6a5f4e3d2c1b0a9f8e7d6c5b4a3f',
    ];
    for (const t of inocentes) {
      assert.deepEqual(acharSegredos(t), [], `falso positivo em: ${t}`);
    }
  });

  test('detecta Bearer e atribuições nomeadas sensíveis e sugere nome da variável', () => {
    const tBearer = 'Header Authorization: Bearer abcdef1234567890xyz';
    const ab = acharSegredos(tBearer);
    assert.equal(ab.length, 1);
    assert.equal(ab[0].tipo, 'BEARER_TOKEN');
    assert.equal(tBearer.slice(ab[0].ini, ab[0].fim), 'abcdef1234567890xyz');

    const tAtrib = 'DB_PASSWORD=S3nhaForte#2026\nminha_senha: "outra_s3nha_99"';
    const aa = acharSegredos(tAtrib);
    assert.equal(aa.length, 2);
    assert.equal(aa[0].tipo, 'SEGREDO_ATRIBUIDO');
    assert.equal(aa[0].nomeSugerido, 'DB_PASSWORD');
    assert.equal(tAtrib.slice(aa[0].ini, aa[0].fim), 'S3nhaForte#2026');
    assert.equal(aa[1].nomeSugerido, 'MINHA_SENHA');
    assert.equal(tAtrib.slice(aa[1].ini, aa[1].fim), 'outra_s3nha_99');

    const tEnv = `STRIPE_WEBHOOK_SECRET=whsec_${'5vU4'.repeat(6)}`;
    const ae = acharSegredos(tEnv);
    assert.equal(ae.length, 1);
    assert.equal(ae[0].tipo, 'STRIPE_WEBHOOK_SECRET');
    assert.equal(ae[0].nomeSugerido, 'STRIPE_WEBHOOK_SECRET');

    const tUrl = 'DATABASE_URL=postgres://app:s3nhaForte#99@db:5432/prod';
    const au = acharSegredos(tUrl);
    assert.equal(au.length, 1);
    assert.equal(au[0].tipo, 'CREDENCIAL_URL');
    assert.equal(au[0].modoMascara, 'total');
    assert.equal(au[0].nomeSugerido, 'DATABASE_URL_SENHA');
    assert.equal(tUrl.slice(au[0].ini, au[0].fim), 's3nhaForte#99');
  });

  test('token usado como senha em URL vence com modoMascara total (mascara 100%)', () => {
    const gh = `ghp_${'A1b2'.repeat(9)}`;
    const t = `git clone https://u:${gh}@github.com/org/repo.git`;
    const a = acharSegredos(t);
    assert.equal(a.length, 1);
    assert.equal(a[0].tipo, 'CREDENCIAL_URL');
    assert.equal(a[0].modoMascara, 'total');
    assert.equal(t.slice(a[0].ini, a[0].fim), gh);
  });

  test('permanece linear em entradas hostis de ~1 MB', () => {
    const casos = [
      '-----BEGIN '.repeat(20000),
      'PASSWORD='.repeat(60000),
      'Bearer '.repeat(80000),
      'a://'.repeat(150000) + 'u:p@h',
      'x'.repeat(1 << 20),
    ];
    for (const c of casos) {
      const t0 = performance.now();
      acharSegredos(c);
      assert.ok(performance.now() - t0 < 1000, `lento em entrada de ${c.length} B`);
    }
  });
});

describe('Máscara de exibição inline e DOM seguro', () => {
  test('mascararExibicao preserva comprimento exato e estrutura PEM', () => {
    const k = 'sk-0123456789abcdef0123456789abcdef';
    const mk = mascararExibicao(k, 'prefixo');
    assert.equal(mk.length, k.length);
    assert.equal(mk.slice(0, 8), 'sk-01234');
    assert.equal(mk.slice(8), CARACTERE_MASCARA.repeat(k.length - 8));

    const mu = mascararExibicao('s3nhaForte', 'total');
    assert.equal(mu, CARACTERE_MASCARA.repeat(10));

    const pem = '-----BEGIN PRIVATE KEY-----\nMIIEvQIB\nADANBgkq\n-----END PRIVATE KEY-----';
    const mp = mascararExibicao(pem, 'pem');
    assert.equal(mp, '-----BEGIN PRIVATE KEY-----\n********\n********\n-----END PRIVATE KEY-----');
  });

  test('bolha .balao mascara por padrão, não vaza no DOM/data-* e alterna Mostrar/Ocultar', () => {
    const restaurar = instalarDomFalso();
    try {
      const key = 'sk-0123456789abcdef0123456789abcdef';
      const lt = document.createElement('div');
      const balao = document.createElement('div');
      balao.className = 'balao';
      const meta = document.createElement('div');
      meta.className = 'balao-meta';
      meta.textContent = '10:30';
      balao.append(document.createTextNode(`usa ${key} no build`), meta);
      lt.append(balao);

      const qtd = mascararSegredosNaConversa(lt);
      assert.equal(qtd, 1);
      // Valor bruto nunca aparece no textContent nem em atributos DOM.
      assert.ok(!balao.textContent.includes(key), 'segredo não pode aparecer mascarado');
      assert.ok(balao.textContent.includes('sk-01234'), 'mantém prefixo de 8 chars');
      assert.ok(balao.querySelector('.balao-meta'), 'preserva .balao-meta');
      const run = balao.querySelector('[data-segredo="1"]');
      assert.ok(run);
      for (const [, v] of run.attrs) {
        assert.ok(!String(v).includes(key), 'valor bruto não entra em data-*');
      }
      // Idempotência: segunda passada não duplica nem perde estado.
      assert.equal(mascararSegredosNaConversa(lt), 1);

      const bt = balao.querySelector('button[data-acao="segredo-revelar"]');
      assert.ok(bt);
      assert.equal(bt.getAttribute('aria-pressed'), 'false');
      assert.equal(bt.getAttribute('aria-label'), 'Mostrar segredo');

      // Revelar
      bt.dispatch('click');
      assert.equal(bt.getAttribute('aria-pressed'), 'true');
      assert.equal(bt.getAttribute('aria-label'), 'Ocultar segredo');
      assert.ok(balao.textContent.includes(key));

      // Ocultar de novo
      bt.dispatch('click');
      assert.equal(bt.getAttribute('aria-pressed'), 'false');
      assert.ok(!balao.textContent.includes(key));
    } finally {
      restaurar();
    }
  });

  test('fila .fila-item .txt mascara sem botão de revelar e é idempotente', () => {
    const restaurar = instalarDomFalso();
    try {
      const wh = `whsec_${'5vU4'.repeat(6)}`;
      const fila = document.createElement('div');
      const li = document.createElement('li');
      li.className = 'fila-item';
      const txtEl = document.createElement('span');
      txtEl.className = 'txt';
      txtEl.textContent = `validar ${wh}`;
      li.append(txtEl);
      fila.append(li);

      assert.equal(mascararSegredosNaFila(fila), 1);
      assert.ok(!txtEl.textContent.includes(wh));
      assert.equal(txtEl.querySelector('button'), null, 'fila não mostra botão revelar');
      // Segunda chamada mantém idempotência usando WeakMap.
      assert.equal(mascararSegredosNaFila(fila), 1);
      assert.ok(!txtEl.textContent.includes(wh));
      assert.equal(construirNosMascarados('texto sem segredo'), null);
    } finally {
      restaurar();
    }
  });

  test('mascararElemento ignora texto limpo sem mutar DOM', () => {
    const restaurar = instalarDomFalso();
    try {
      const el = document.createElement('div');
      el.textContent = 'nada sensivel por aqui';
      assert.equal(mascararElemento(el), 0);
      assert.equal(el.querySelector('[data-segredo]'), null);
    } finally {
      restaurar();
    }
  });
});
