// Testes unitários, de segurança e de integração (com o dsh instalado: 0.3.0-rc.5 ou, enquanto
// a troca não acontece, 0.3.0-rc.4) do adaptador DeepSeek Harness do CorpPane
// (`dados/adaptadores/dsh`). `CORPPANE_TEST_DSH_DIR` aponta outra instalação (a de staging).
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync, spawn, spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  MAX_RESPONSE_BYTES,
  buscarModelosLyber,
  carregarYaml,
  converterModeloLyberParaDsh,
  ehModeloZdrHosted,
  escreverAtomicoSeguro,
  mapearReasoningEfforts,
  modeloSemSuporteATools,
  resolverPatchParaLancador,
  sincronizarModelosNoPatchYaml,
} from './sync-lyber.mjs';

const HERE = path.dirname(fileURLToPath(import.meta.url));
const BASE_PATCH_REPO = path.join(HERE, 'lyber.patch.yml');
const LANCADOR_REPO = path.join(HERE, 'dsh');
const SYNC_REPO = path.join(HERE, 'sync-lyber.mjs');

function acharInstalacaoDsh() {
  const candidatos = [
    process.env.CORPPANE_TEST_DSH_DIR,
    '/opt/corppane/adaptadores/dsh-0.3.0-rc.5',
    '/opt/corppane/adaptadores/dsh-0.3.0-rc.4',
    '/var/lib/corppane-no/prod/wt/_instalar-dsh-0.3.0-rc.5',
    '/var/lib/corppane-no/prod/wt/_instalar-dsh-0.3.0-rc.4',
  ].filter(Boolean);
  for (const dir of candidatos) {
    const pkg = path.join(dir, 'app', 'node_modules', '@deepseek-ai', 'dsh', 'package.json');
    const bin = path.join(dir, 'app', 'node_modules', '@deepseek-ai', 'dsh', 'lib', 'bin.js');
    const node = path.join(dir, 'node', 'bin', 'node');
    if (fs.existsSync(pkg) && fs.existsSync(bin)) {
      return { dir, pkg, bin, node: fs.existsSync(node) ? node : process.execPath };
    }
  }
  return null;
}

const DSH_INSTALADO = acharInstalacaoDsh();
const YAML_MOD = DSH_INSTALADO ? carregarYaml(DSH_INSTALADO.pkg) : null;
const DSH_VERSAO = DSH_INSTALADO ? JSON.parse(fs.readFileSync(DSH_INSTALADO.pkg, 'utf8')).version : null;
// Node que vem na instalação (`<pasta>/node/bin/node`): é o que o lançador usa em produção.
const NODE_DA_INSTALACAO = DSH_INSTALADO && fs.existsSync(path.join(DSH_INSTALADO.dir, 'node', 'bin', 'node'))
  ? path.join(DSH_INSTALADO.dir, 'node', 'bin', 'node')
  : null;

const FIXTURE_LYBER_CATALOG = [
  {
    id: 'cyberseek-1214',
    name: 'CyberSeek 1214',
    context_length: 1040000,
    lyber: {
      ready: true,
      offering: 'hosted',
      image_input: true,
      reasoning_effort_options: ['none', 'low', 'high', 'xhigh', 'max'],
      thinking_token_budget_max: 262144,
      max_output_tokens: 262144,
      presentation: { display_name: 'CyberSeek 1214' },
    },
  },
  {
    id: 'deepseek-v4.1-flash-1214-abliterated',
    name: 'DeepSeek V4.1 Flash 1214 Abliterated',
    context_length: 1048576,
    lyber: {
      ready: true,
      offering: 'hosted',
      image_input: true,
      reasoning_effort_options: ['none', 'low', 'high', 'xhigh', 'max'],
      thinking_token_budget_max: 262144,
      max_output_tokens: 262144,
      presentation: { display_name: 'DeepSeek V4.1 Flash 1214' },
    },
  },
  {
    id: 'deepseek-v4.1-flash-1214-fast-abliterated',
    name: 'DeepSeek V4.1 Flash 1214 Fast',
    context_length: 1040000,
    lyber: {
      ready: true,
      offering: 'hosted',
      image_input: true,
      reasoning_effort_options: ['none', 'low', 'high', 'xhigh', 'max'],
      thinking_token_budget_max: 262144,
      max_output_tokens: 262144,
      presentation: { display_name: 'DeepSeek V4.1 Flash 1214 Fast' },
    },
  },
  {
    id: 'ergo-abliterated',
    name: 'Ergo Abliterated',
    context_length: 1048576,
    lyber: {
      ready: true,
      offering: 'hosted',
      image_input: false,
      reasoning_effort_options: ['high'],
      max_output_tokens: 131072,
      presentation: { display_name: 'Ergo Abliterated' },
    },
  },
  {
    id: 'hy4-flash-abliterated',
    name: 'HY4 Flash Abliterated',
    context_length: 1048576,
    lyber: {
      ready: false,
      offering: 'self_hosted',
      image_input: true,
      reasoning_effort_options: ['high'],
    },
  },
  {
    id: 'kimi-k31-pro-abliterated',
    name: 'Kimi K31 Pro',
    context_length: 1048576,
    lyber: {
      ready: true,
      offering: 'hosted',
      reasoning_effort_options: ['none', 'low', 'high', 'max'],
      max_output_tokens: 262144,
    },
  },
  {
    id: 'qwen4-35b-a3b-abliterated',
    name: 'Qwen4 35B A3B Abliterated',
    context_length: 1048576,
    lyber: {
      ready: true,
      offering: 'self_hosted',
      image_input: true,
      video_input: true,
      reasoning_effort_options: ['none', 'low', 'high', 'xhigh'],
      default_max_output_tokens: 262144,
      max_output_tokens: 524288,
    },
  },
  {
    id: 'deepseek-v5-abliterated',
    name: 'DeepSeek V5 Abliterated',
    context_length: 1048576,
    lyber: {
      ready: true,
      offering: 'hosted',
      image_input: true,
      reasoning_effort_options: ['none', 'low', 'high', 'max'],
      thinking_token_budget_max: 131072,
      max_output_tokens: 131072,
      presentation: { display_name: 'DeepSeek V5 Abliterated' },
    },
  },
];

test('converterModeloLyberParaDsh e sincronizarModelosNoPatchYaml: thinkingTokenBudgetField só nos compatíveis, visão Kimi, ready:false e proteção de uso', { skip: !YAML_MOD }, () => {
  assert.deepEqual(mapearReasoningEfforts(['none', 'low', 'high', 'xhigh', 'max', 'invalido']), {
    off: null,
    low: 'low',
    high: 'high',
    xhigh: 'xhigh',
    max: 'max',
  });
  assert.equal(mapearReasoningEfforts(['none']), null);

  const cyber = converterModeloLyberParaDsh(FIXTURE_LYBER_CATALOG.find((m) => m.id === 'cyberseek-1214'));
  assert.equal(cyber.contextWindow, 1040000);
  assert.equal(cyber.maxTokens, 40000);
  assert.deepEqual(cyber.compat, { thinkingTokenBudgetField: 'thinking_token_budget' });
  assert.deepEqual(cyber.input, ['text', 'image']);

  const fast = converterModeloLyberParaDsh(FIXTURE_LYBER_CATALOG.find((m) => m.id === 'deepseek-v4.1-flash-1214-fast-abliterated'));
  assert.deepEqual(fast, {
    id: 'deepseek-v4.1-flash-1214-fast-abliterated',
    name: 'DeepSeek V4.1 Flash 1214 Fast',
    contextWindow: 1040000,
    maxTokens: 40000,
    compat: { thinkingTokenBudgetField: 'thinking_token_budget' },
    reasoningEfforts: { off: null, low: 'low', high: 'high', xhigh: 'xhigh', max: 'max' },
    input: ['text', 'image'],
  });

  const ergo = converterModeloLyberParaDsh(FIXTURE_LYBER_CATALOG.find((m) => m.id === 'ergo-abliterated'));
  assert.equal(ergo.maxTokens, 40000);
  assert.equal(ergo.compat, undefined);
  assert.deepEqual(ergo.input, ['text']);
  assert.deepEqual(ergo.reasoningEfforts, { high: 'high' });

  const qwen = converterModeloLyberParaDsh(FIXTURE_LYBER_CATALOG.find((m) => m.id === 'qwen4-35b-a3b-abliterated'));
  assert.equal(qwen.compat, undefined);
  assert.deepEqual(qwen.input, ['text', 'image']);

  const kimi = converterModeloLyberParaDsh(FIXTURE_LYBER_CATALOG.find((m) => m.id === 'kimi-k31-pro-abliterated'));
  assert.equal(kimi.compat, undefined);
  assert.deepEqual(kimi.input, ['text', 'image']);

  // Mescla sobre a base oficial do repositório: adiciona deepseek-v5-abliterated, ignora hy4-flash (ready:false), preserva 1017 e hy4-abliterated.
  // O Fast já está na base igual ao que a Lyber anuncia: não entra em `adicionados` nem em `atualizados`.
  const baseYaml = fs.readFileSync(BASE_PATCH_REPO, 'utf8');
  const res = sincronizarModelosNoPatchYaml(baseYaml, FIXTURE_LYBER_CATALOG, { yamlMod: YAML_MOD });
  assert.equal(res.mudou, true);
  assert.deepEqual(res.provedores, ['lyber']);
  assert.deepEqual(res.adicionados, ['deepseek-v5-abliterated']);
  assert.deepEqual(res.atualizados, []);
  assert.deepEqual(res.ignoradosIndisponiveis, ['hy4-flash-abliterated']);
  assert.deepEqual(res.aposentados.sort(), ['deepseek-v4.1-flash-1017-abliterated', 'hy4-abliterated']);
  assert.deepEqual(res.removidos, []);

  // Idempotência na segunda passada
  const res2 = sincronizarModelosNoPatchYaml(res.yaml, FIXTURE_LYBER_CATALOG, { yamlMod: YAML_MOD });
  assert.equal(res2.mudou, false);
  assert.equal(res2.motivo, 'ja_sincronizado');

  // --podar-aposentados protege modelo ainda referenciado em config.model / agent-default-model
  const yamlComRef = [
    '- id: acp',
    '  config:',
    '    provider: lyber',
    '    model: deepseek-v4.1-flash-1017-abliterated',
    res.yaml.trim(),
  ].join('\n') + '\n';
  const resPodar = sincronizarModelosNoPatchYaml(yamlComRef, FIXTURE_LYBER_CATALOG, {
    yamlMod: YAML_MOD,
    podarAposentados: true,
  });
  assert.deepEqual(resPodar.removidos, ['hy4-abliterated']);
  assert.deepEqual(resPodar.preservadosEmUso, ['deepseek-v4.1-flash-1017-abliterated']);
  assert.equal(resPodar.avisos.length, 1);
  assert.match(resPodar.avisos[0], /acp\.config\.model/);
});

test('segurança: recusa redirect 3xx, URL HTTP, .credentials.yaml, symlinks e redige chave em erros', { skip: !YAML_MOD }, async () => {
  const CHAVE = 'lyber_segredo_teste_nao_pode_vazar_777';

  // 1) Recusa redirect 3xx para não vazar Authorization: Bearer
  await assert.rejects(
    () => buscarModelosLyber({
      apiKey: CHAVE,
      origem: 'models',
      fetchImpl: async (_url, init) => {
        assert.equal(init.redirect, 'manual');
        return { ok: false, status: 302, text: async () => '' };
      },
    }),
    /redirect recusado/,
  );

  // 2) Recusa URL não-HTTPS
  await assert.rejects(
    () => buscarModelosLyber({
      baseUrl: 'http://api.lyber.ai/v1',
      apiKey: CHAVE,
      origem: 'models',
      fetchImpl: async () => { throw new Error('não deveria chamar fetch'); },
    }),
    /não HTTPS recusada/,
  );

  // 3) Redige a chave em qualquer erro
  await assert.rejects(
    () => buscarModelosLyber({
      apiKey: CHAVE,
      origem: 'models',
      fetchImpl: async () => { throw new Error(`erro com ${CHAVE}`); },
    }),
    (err) => !err.message.includes(CHAVE) && err.message.includes('<REDACTED>'),
  );

  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'corppane-dsh-sec-'));
  try {
    // 4) Recusa absoluta em .credentials.yaml
    assert.throws(
      () => escreverAtomicoSeguro(path.join(dir, '.credentials.yaml'), 'x\n'),
      /nunca altera \.credentials\.yaml/,
    );

    // 5) Recusa symlink no destino e no diretório de cache
    const vitima = path.join(dir, 'vitima.yml');
    fs.writeFileSync(vitima, 'intocado\n');
    const linkDest = path.join(dir, 'lyber.patch.yml');
    fs.symlinkSync(vitima, linkDest);
    assert.throws(
      () => escreverAtomicoSeguro(linkDest, 'sobrescrito\n'),
      /Recusado: destino é symlink/,
    );
    assert.equal(fs.readFileSync(vitima, 'utf8'), 'intocado\n');

    // 6) Escrita atômica segura grava 0600 e não deixa temporários residuais
    const regular = path.join(dir, 'seguro.yml');
    escreverAtomicoSeguro(regular, 'ok: true\n', 0o600);
    assert.equal(fs.statSync(regular).mode & 0o777, 0o600);
    assert.deepEqual(fs.readdirSync(dir).filter((f) => f.includes('.lyber-sync.')), []);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('resolverPatchParaLancador: sem chave pula rede, cache TTL 15 min, invalidação por SHA da base, anti-symlink e fail-open', { skip: !YAML_MOD }, async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'corppane-dsh-res-'));
  try {
    const optDir = path.join(dir, 'opt-readonly');
    const dshHome = path.join(dir, 'perfil');
    fs.mkdirSync(optDir, { recursive: true });
    fs.mkdirSync(dshHome, { recursive: true, mode: 0o700 });
    const basePatch = path.join(optDir, 'lyber.patch.yml');
    fs.copyFileSync(BASE_PATCH_REPO, basePatch);
    fs.chmodSync(basePatch, 0o444);

    // 1) Sem LYBER_API_KEY: zero chamadas de rede, devolve base direto
    let chamadas = 0;
    const semChave = await resolverPatchParaLancador({
      basePatch,
      dshHome,
      apiKey: '',
      yamlMod: YAML_MOD,
      fetchImpl: async () => { chamadas += 1; throw new Error('não deveria chamar'); },
    });
    assert.equal(semChave.patchPath, basePatch);
    assert.equal(semChave.motivo, 'sem_chave_lyber');
    assert.equal(chamadas, 0);

    // 2) Com LYBER_API_KEY: sincroniza via /v1/models e grava cache 0600 em $DSH_HOME/cache/lyber.patch.yml
    const CHAVE = 'lyber_chave_perfil_teste_12345';
    const t0 = 1_797_700_000_000;
    let authVista = '';
    const r1 = await resolverPatchParaLancador({
      basePatch,
      dshHome,
      apiKey: CHAVE,
      nowMs: t0,
      yamlMod: YAML_MOD,
      fetchImpl: async (url, init) => {
        chamadas += 1;
        assert.equal(url, 'https://api.lyber.ai/v1/models');
        authVista = init.headers.Authorization;
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ object: 'list', data: FIXTURE_LYBER_CATALOG }),
        };
      },
    });
    assert.equal(r1.origem, 'sincronizado');
    assert.equal(r1.atualizado, true);
    assert.equal(chamadas, 1);
    assert.equal(authVista, `Bearer ${CHAVE}`);
    const cachePath = path.join(dshHome, 'cache', 'lyber.patch.yml');
    assert.equal(r1.patchPath, cachePath);
    assert.equal(fs.statSync(cachePath).mode & 0o777, 0o600);
    const cacheTxt = fs.readFileSync(cachePath, 'utf8');
    assert.match(cacheTxt, /deepseek-v5-abliterated/);
    assert.doesNotMatch(cacheTxt, new RegExp(CHAVE));

    // 3) Dentro do TTL (5 min depois): usa cache sem chamar rede
    const r2 = await resolverPatchParaLancador({
      basePatch,
      dshHome,
      apiKey: CHAVE,
      nowMs: t0 + 5 * 60 * 1000,
      yamlMod: YAML_MOD,
      fetchImpl: async () => { chamadas += 1; throw new Error('não deveria chamar'); },
    });
    assert.equal(r2.origem, 'cache_fresco');
    assert.equal(r2.patchPath, cachePath);
    assert.equal(chamadas, 1);

    // 4) Após TTL (20 min depois) com rede fora do ar: fail-open usa cache expirado da mesma base
    const r3 = await resolverPatchParaLancador({
      basePatch,
      dshHome,
      apiKey: CHAVE,
      nowMs: t0 + 20 * 60 * 1000,
      yamlMod: YAML_MOD,
      fetchImpl: async () => { chamadas += 1; throw new Error(`ECONNREFUSED ${CHAVE}`); },
    });
    assert.equal(r3.origem, 'cache_expirado_fallback');
    assert.equal(r3.patchPath, cachePath);
    assert.equal(chamadas, 2);
    assert.ok(r3.erro && !r3.erro.includes(CHAVE));

    // 5) Base atualizada (deploy do CorpPane) + rede fora do ar: invalida cache antigo e cai para base nova
    fs.chmodSync(basePatch, 0o644);
    fs.appendFileSync(basePatch, '# atualizado-no-deploy\n');
    fs.chmodSync(basePatch, 0o444);
    const r4 = await resolverPatchParaLancador({
      basePatch,
      dshHome,
      apiKey: CHAVE,
      nowMs: t0 + 2 * 60 * 1000,
      yamlMod: YAML_MOD,
      fetchImpl: async () => { chamadas += 1; throw new Error('offline'); },
    });
    assert.equal(r4.origem, 'base');
    assert.equal(r4.patchPath, basePatch);
    assert.equal(chamadas, 3);

    // 6) Symlink em $DSH_HOME/cache: recusado, cai para base
    const dshHomeLink = path.join(dir, 'perfil-link');
    fs.mkdirSync(dshHomeLink, { recursive: true });
    fs.symlinkSync(dir, path.join(dshHomeLink, 'cache'));
    const r5 = await resolverPatchParaLancador({
      basePatch,
      dshHome: dshHomeLink,
      apiKey: CHAVE,
      yamlMod: YAML_MOD,
      fetchImpl: async () => { throw new Error('não deveria chamar'); },
    });
    assert.equal(r5.patchPath, basePatch);
    assert.equal(r5.motivo, 'cache_inseguro');
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('lançador shell dados/adaptadores/dsh/dsh: fail-open sem sync-lyber.mjs, usa cache fresco e recusa symlink', { skip: !YAML_MOD }, () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'corppane-dsh-sh-'));
  try {
    const adapt = path.join(dir, 'adaptador');
    const pkgDir = path.join(adapt, 'app', 'node_modules', '@deepseek-ai', 'dsh');
    fs.mkdirSync(path.join(pkgDir, 'lib'), { recursive: true });
    // Symlink para o node_modules real apenas para o módulo yaml no stub
    if (DSH_INSTALADO) {
      fs.symlinkSync(
        path.join(DSH_INSTALADO.dir, 'app', 'node_modules', 'yaml'),
        path.join(adapt, 'app', 'node_modules', 'yaml'),
      );
    }
    fs.writeFileSync(path.join(pkgDir, 'package.json'), '{"name":"@deepseek-ai/dsh","version":"0.3.0-rc.5"}\n');
    fs.writeFileSync(path.join(pkgDir, 'lib', 'bin.js'), 'console.log(JSON.stringify(process.argv.slice(2)));\n');
    fs.copyFileSync(LANCADOR_REPO, path.join(adapt, 'dsh'));
    fs.chmodSync(path.join(adapt, 'dsh'), 0o755);
    fs.copyFileSync(BASE_PATCH_REPO, path.join(adapt, 'lyber.patch.yml'));

    const dshHome = path.join(dir, 'perfil');
    fs.mkdirSync(path.join(dshHome, 'cache'), { recursive: true, mode: 0o700 });
    const baseEnv = {
      PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin`,
      DSH_HOME: dshHome,
    };

    // 1) Sem sync-lyber.mjs: funciona com a base (fail-open)
    const out1 = JSON.parse(execFileSync(path.join(adapt, 'dsh'), ['--profile', 'acp'], {
      env: { ...baseEnv, LYBER_API_KEY: 'lyber_stub_123456' },
      encoding: 'utf8',
    }));
    assert.deepEqual(out1, ['--profile', 'acp', '--patch', path.join(adapt, 'lyber.patch.yml')]);

    // 2) Com sync-lyber.mjs e cache fresco válido: passa o cache em --patch sem sair pra rede
    fs.copyFileSync(SYNC_REPO, path.join(adapt, 'sync-lyber.mjs'));
    fs.chmodSync(path.join(adapt, 'sync-lyber.mjs'), 0o755);
    const baseTxt = fs.readFileSync(path.join(adapt, 'lyber.patch.yml'), 'utf8');
    const cacheFile = path.join(dshHome, 'cache', 'lyber.patch.yml');
    // Gera cache fresco usando resolverPatchParaLancador offline-stub via sync
    const resSync = sincronizarModelosNoPatchYaml(baseTxt, FIXTURE_LYBER_CATALOG, { yamlMod: YAML_MOD });
    const hash = createHash('sha256').update(baseTxt, 'utf8').digest('hex');
    fs.writeFileSync(
      cacheFile,
      `# corppane-dsh-lyber-sync base_sha256=${hash} synced_at=${Date.now()}\n${resSync.yaml}`,
      { mode: 0o600 },
    );

    const out2 = JSON.parse(execFileSync(path.join(adapt, 'dsh'), ['--profile', 'acp'], {
      env: { ...baseEnv, LYBER_API_KEY: 'lyber_stub_123456' },
      encoding: 'utf8',
    }));
    assert.deepEqual(out2, ['--profile', 'acp', '--patch', cacheFile]);

    // 3) Sem LYBER_API_KEY: usa base direto
    const out3 = JSON.parse(execFileSync(path.join(adapt, 'dsh'), ['--profile', 'acp'], {
      env: baseEnv,
      encoding: 'utf8',
    }));
    assert.deepEqual(out3, ['--profile', 'acp', '--patch', path.join(adapt, 'lyber.patch.yml')]);

    // 4) Symlink plantado no cacheFile: recusado, cai na base
    fs.unlinkSync(cacheFile);
    fs.symlinkSync(path.join(adapt, 'lyber.patch.yml'), cacheFile);
    const out4 = JSON.parse(execFileSync(path.join(adapt, 'dsh'), ['--profile', 'acp'], {
      env: { ...baseEnv, LYBER_API_KEY: 'lyber_stub_123456' },
      encoding: 'utf8',
    }));
    assert.deepEqual(out4, ['--profile', 'acp', '--patch', path.join(adapt, 'lyber.patch.yml')]);

    // 5) #105752: sem cache, o lançador NÃO bloqueia a partida do ACP esperando sync-lyber.mjs
    //    (mesmo que sync-lyber.mjs durma 5 s, o dsh sobe imediato com a base e sincroniza em 2º plano).
    //    O teto é 4 s, não 1 s: quem bloqueia espera os 5 s do stub, então abaixo de 4 s já prova que
    //    não bloqueou, e sobra folga para a máquina cheia (com 1 s o passo reprovou em 2,45 s na fila
    //    estrangulada, sem defeito nenhum; fora da fila ele leva 0,1 s).
    fs.unlinkSync(cacheFile);
    fs.writeFileSync(
      path.join(adapt, 'sync-lyber.mjs'),
      'setTimeout(() => {}, 5000);\n',
      { mode: 0o755 },
    );
    const t0 = Date.now();
    const out5 = JSON.parse(execFileSync(path.join(adapt, 'dsh'), ['--profile', 'acp'], {
      env: { ...baseEnv, LYBER_API_KEY: 'lyber_stub_123456' },
      encoding: 'utf8',
    }));
    const dtMs = Date.now() - t0;
    assert.deepEqual(out5, ['--profile', 'acp', '--patch', path.join(adapt, 'lyber.patch.yml')]);
    assert.ok(dtMs < 4000, `lançador dsh não pode bloquear no sync-lyber.mjs (levou ${dtMs} ms)`);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

// Devolve a escrita às pastas antes de apagar: o cache de compilação é posto só leitura de propósito.
function apagarArvore(dir) {
  const soltar = (d) => {
    let st;
    try { st = fs.lstatSync(d); } catch { return; }
    if (!st.isDirectory()) return;
    try { fs.chmodSync(d, 0o700); } catch {}
    for (const n of fs.readdirSync(d)) soltar(path.join(d, n));
  };
  soltar(dir);
  fs.rmSync(dir, { recursive: true, force: true });
}

test('lançador shell dados/adaptadores/dsh/dsh (#105983): liga o cache de compilação do Node só com <pasta>/v8-cache de verdade e sem trocar o que o ambiente já traz', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'corppane-dsh-v8-'));
  try {
    const adapt = path.join(dir, 'adaptador');
    const pkgDir = path.join(adapt, 'app', 'node_modules', '@deepseek-ai', 'dsh');
    fs.mkdirSync(path.join(pkgDir, 'lib'), { recursive: true });
    fs.writeFileSync(path.join(pkgDir, 'package.json'), '{"name":"@deepseek-ai/dsh","version":"0.3.0-rc.5"}\n');
    fs.writeFileSync(
      path.join(pkgDir, 'lib', 'bin.js'),
      'console.log(JSON.stringify({ argv: process.argv.slice(2), cache: process.env.NODE_COMPILE_CACHE ?? null, portatil: process.env.NODE_COMPILE_CACHE_PORTABLE ?? null }));\n',
    );
    fs.copyFileSync(LANCADOR_REPO, path.join(adapt, 'dsh'));
    fs.chmodSync(path.join(adapt, 'dsh'), 0o755);
    fs.copyFileSync(BASE_PATCH_REPO, path.join(adapt, 'lyber.patch.yml'));
    const baseEnv = { PATH: `${path.dirname(process.execPath)}:/usr/bin:/bin` };
    const rodar = (args, extra = {}) => JSON.parse(execFileSync(path.join(adapt, 'dsh'), args, {
      env: { ...baseEnv, ...extra },
      encoding: 'utf8',
    }));
    const cacheV8 = path.join(adapt, 'v8-cache');
    const patchBase = path.join(adapt, 'lyber.patch.yml');

    // 1) Instalação sem a pasta: o lançador não inventa cache
    assert.deepEqual(rodar(['--version']), { argv: ['--version'], cache: null, portatil: null });

    // 2) Com a pasta: cache e modo portátil exportados, com e sem `--profile`
    fs.mkdirSync(cacheV8);
    assert.deepEqual(rodar(['--version']), { argv: ['--version'], cache: cacheV8, portatil: '1' });
    assert.deepEqual(rodar(['--profile', 'acp']), {
      argv: ['--profile', 'acp', '--patch', patchBase],
      cache: cacheV8,
      portatil: '1',
    });

    // 3) O ambiente já aponta outro cache: fica o do ambiente, sem modo portátil forçado
    const doAmbiente = path.join(dir, 'cache-do-ambiente');
    assert.deepEqual(rodar(['--version'], { NODE_COMPILE_CACHE: doAmbiente }), {
      argv: ['--version'],
      cache: doAmbiente,
      portatil: null,
    });

    // 4) Symlink plantado no lugar da pasta: ignorado
    apagarArvore(cacheV8);
    fs.mkdirSync(path.join(dir, 'fora'));
    fs.symlinkSync(path.join(dir, 'fora'), cacheV8);
    assert.deepEqual(rodar(['--version']), { argv: ['--version'], cache: null, portatil: null });
    assert.deepEqual(fs.readdirSync(path.join(dir, 'fora')), []);
  } finally {
    apagarArvore(dir);
  }
});

test('lançador + Node da instalação (#105983): cache de compilação gerado numa pasta vale em outra, só leitura, e só serve ao usuário que gerou', { skip: !NODE_DA_INSTALACAO }, () => {
  // É o caminho da instalação: o cache nasce na pasta de staging, com o usuário do motor, e a
  // árvore é copiada para /opt (dono root, só leitura). Sem `NODE_COMPILE_CACHE_PORTABLE=1` o Node
  // amarra cada entrada ao caminho absoluto e o cache copiado fica parado, sem erro nenhum.
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'corppane-dsh-v8p-'));
  try {
    const preparo = path.join(dir, 'staging', 'dsh-x');
    const lib = path.join(preparo, 'app', 'node_modules', '@deepseek-ai', 'dsh', 'lib');
    fs.mkdirSync(lib, { recursive: true });
    fs.writeFileSync(path.join(lib, 'dep.js'), 'module.exports = function soma(a, b) { return a + b; };\n');
    fs.writeFileSync(path.join(lib, 'bin.js'), 'const soma = require("./dep.js");\nconsole.log(soma(2, 3));\n');
    fs.mkdirSync(path.join(preparo, 'node', 'bin'), { recursive: true });
    fs.symlinkSync(NODE_DA_INSTALACAO, path.join(preparo, 'node', 'bin', 'node'));
    fs.copyFileSync(LANCADOR_REPO, path.join(preparo, 'dsh'));
    fs.chmodSync(path.join(preparo, 'dsh'), 0o755);
    fs.mkdirSync(path.join(preparo, 'v8-cache'));

    const rodar = (base) => {
      const r = spawnSync(path.join(base, 'dsh'), [], {
        env: { PATH: '/usr/bin:/bin', NODE_DEBUG_NATIVE: 'COMPILE_CACHE' },
        encoding: 'utf8',
      });
      assert.equal(r.status, 0, r.stderr);
      assert.equal(r.stdout.trim(), '5');
      const linhas = r.stderr.split('\n').filter((l) => l.includes('[compile cache]'));
      return {
        aceitos: linhas.filter((l) => l.includes('was accepted')).length,
        gravados: linhas.filter((l) => l.includes('Renaming') && l.includes('success')).length,
        linhas,
      };
    };

    // 1ª partida: nada para ler, grava as duas entradas (bin.js e dep.js)
    const gerou = rodar(preparo);
    assert.equal(gerou.aceitos, 0, gerou.linhas.join('\n'));
    assert.equal(gerou.gravados, 2, gerou.linhas.join('\n'));
    const porUsuario = fs.readdirSync(path.join(preparo, 'v8-cache'));
    assert.equal(porUsuario.length, 1);
    assert.match(porUsuario[0], new RegExp(`-${process.getuid()}$`), 'a subpasta do cache leva o uid de quem gerou');

    // Tranca em só leitura e muda a árvore de lugar, como a cópia do staging para /opt
    const travar = (d) => {
      for (const n of fs.readdirSync(d)) {
        const f = path.join(d, n);
        if (fs.lstatSync(f).isDirectory()) travar(f);
        else fs.chmodSync(f, 0o444);
      }
      fs.chmodSync(d, 0o555);
    };
    travar(path.join(preparo, 'v8-cache'));
    const instalado = path.join(dir, 'opt', 'dsh-x');
    fs.mkdirSync(path.dirname(instalado));
    fs.renameSync(preparo, instalado);

    const usou = rodar(instalado);
    assert.equal(usou.aceitos, 2, `o cache movido tem de valer para bin.js e dep.js:\n${usou.linhas.join('\n')}`);
    assert.equal(usou.gravados, 0);
  } finally {
    apagarArvore(dir);
  }
});

test('integração real com o dsh instalado (0.3.0-rc.5; rc.4 até a troca): ACP lista os 8+1 modelos e envia thinking_token_budget só em CyberSeek e nos dois DeepSeek 1214 (não em Kimi/Ergo/Qwen4)', { skip: !DSH_INSTALADO }, async (t) => {
  t.diagnostic(`dsh ${DSH_VERSAO} em ${DSH_INSTALADO.dir}`);
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'corppane-dsh-real-'));
  const pedidos = [];
  const srv = http.createServer((req, res) => {
    let body = '';
    req.on('data', (c) => { body += c.toString(); });
    req.on('end', () => {
      const json = body ? JSON.parse(body) : {};
      pedidos.push({ url: req.url, auth: req.headers.authorization, body: json });
      res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' });
      const chunk1 = {
        id: 'chatcmpl-test',
        object: 'chat.completion.chunk',
        created: Math.floor(Date.now() / 1000),
        model: json.model || 'test',
        choices: [{ index: 0, delta: { role: 'assistant', content: 'ok' }, finish_reason: null }],
      };
      const chunk2 = {
        id: 'chatcmpl-test',
        object: 'chat.completion.chunk',
        created: Math.floor(Date.now() / 1000),
        model: json.model || 'test',
        choices: [{ index: 0, delta: {}, finish_reason: 'stop' }],
        usage: { prompt_tokens: 10, completion_tokens: 2, total_tokens: 12 },
      };
      res.write(`data: ${JSON.stringify(chunk1)}\n\n`);
      res.write(`data: ${JSON.stringify(chunk2)}\n\n`);
      res.write('data: [DONE]\n\n');
      res.end();
    });
  });

  await new Promise((resolve) => srv.listen(0, '127.0.0.1', resolve));
  const { port } = srv.address();
  let proc = null;
  try {
    // Gera um patch sincronizado apontando para o servidor falso local (mantendo toda a estrutura real do sync-lyber)
    const baseYaml = fs.readFileSync(BASE_PATCH_REPO, 'utf8');
    const synced = sincronizarModelosNoPatchYaml(baseYaml, FIXTURE_LYBER_CATALOG, { yamlMod: YAML_MOD });
    const patchLocal = path.join(dir, 'lyber.local.yml');
    fs.writeFileSync(
      patchLocal,
      synced.yaml.replaceAll('https://api.lyber.ai/v1', `http://127.0.0.1:${port}/v1`),
      { mode: 0o600 },
    );

    const home = path.join(dir, 'home');
    fs.mkdirSync(path.join(home, 'agentes'), { recursive: true, mode: 0o700 });
    proc = spawn(DSH_INSTALADO.node, [DSH_INSTALADO.bin, '--profile', 'acp', '--patch', patchLocal], {
      env: {
        PATH: '/usr/bin:/bin',
        DSH_HOME: home,
        DSH_AGENTS_HOME: path.join(home, 'agentes'),
        DSH_PERMISSION_MODE: 'read-only',
        DSH_TELEMETRY_MODE: 'DISABLED',
        DSH_TELEMETRY_DISABLED: '1',
        LYBER_API_KEY: 'lyber_local_wire_proof_key',
      },
      stdio: ['pipe', 'pipe', 'pipe'],
    });

    let buf = '';
    let stderr = '';
    let waiters = [];
    proc.stderr.on('data', (c) => { stderr += c.toString(); });
    proc.stdout.on('data', (c) => {
      buf += c.toString();
      for (;;) {
        const nl = buf.indexOf('\n');
        if (nl < 0) break;
        const line = buf.slice(0, nl).trim();
        buf = buf.slice(nl + 1);
        if (!line) continue;
        try {
          const obj = JSON.parse(line);
          if (obj.id !== undefined) {
            waiters = waiters.filter((w) => {
              if (w.id === obj.id) { w.res(obj); return false; }
              return true;
            });
          }
        } catch {}
      }
    });
    const rpc = (id, method, params) => new Promise((resolve, reject) => {
      const t = setTimeout(() => reject(new Error(`timeout em ${method}; stderr=${stderr.slice(-600)}`)), 40000);
      waiters.push({ id, res: (o) => { clearTimeout(t); resolve(o); } });
      proc.stdin.write(`${JSON.stringify({ jsonrpc: '2.0', id, method, params })}\n`);
    });

    const init = await rpc(1, 'initialize', { protocolVersion: 1, clientCapabilities: {} });
    assert.equal(init.result?.agentInfo?.version, '0.0.1');

    const sess = await rpc(2, 'session/new', { cwd: home, mcpServers: [] });
    const sessionId = sess.result?.sessionId;
    assert.ok(sessionId, 'sessionId ausente');

    const modelOpt = (sess.result?.configOptions || []).find((o) => o.category === 'model' || o.id === 'model');
    const valores = (modelOpt?.options || []).flatMap((g) => (g.options ? g.options : [g])).map((o) => o.value);
    for (const id of [
      'deepseek-v4.1-flash-1214-abliterated',
      'cyberseek-1214',
      'kimi-k31-pro-abliterated',
      'ergo-abliterated',
      'qwen4-35b-a3b-abliterated',
      'deepseek-v4.1-flash-1017-abliterated',
      'hy4-abliterated',
      'deepseek-v4.1-flash-1214-fast-abliterated',
      'deepseek-v5-abliterated',
    ]) {
      assert.ok(valores.includes(`["lyber","${id}"]`), `modelo ${id} ausente no ACP session/new`);
    }

    // Testa os 6 modelos ativos no fio: cyberseek e os dois deepseek-1214 (COM thinking_token_budget),
    // kimi/ergo/qwen4 (SEM thinking_token_budget)
    let rpcId = 10;
    const modelosNoFio = [
      'cyberseek-1214',
      'deepseek-v4.1-flash-1214-abliterated',
      'deepseek-v4.1-flash-1214-fast-abliterated',
      'kimi-k31-pro-abliterated',
      'ergo-abliterated',
      'qwen4-35b-a3b-abliterated',
    ];
    for (const modeloId of modelosNoFio) {
      const rMod = await rpc(rpcId++, 'session/set_config_option', {
        sessionId,
        configId: 'model',
        value: `["lyber","${modeloId}"]`,
      });
      assert.equal(rMod.error, undefined, `erro set model ${modeloId}: ${JSON.stringify(rMod.error)}`);
      const rEsf = await rpc(rpcId++, 'session/set_config_option', {
        sessionId,
        configId: 'reasoning_effort',
        value: 'high',
      });
      assert.equal(rEsf.error, undefined, `erro set reasoning_effort ${modeloId}: ${JSON.stringify(rEsf.error)}`);
      const promptRes = await rpc(rpcId++, 'session/prompt', {
        sessionId,
        prompt: [{ type: 'text', text: 'responda apenas ok' }],
      });
      assert.equal(promptRes.error, undefined, `erro em ${modeloId}: ${JSON.stringify(promptRes.error)}`);
    }

    // Um pedido por turno e nada além deles: o servidor falso é o único endereço da rota, e
    // telemetria ou sondagem que passasse por ela apareceria aqui.
    assert.equal(pedidos.length, modelosNoFio.length);
    assert.deepEqual([...new Set(pedidos.map((p) => p.url))], ['/v1/chat/completions']);
    const porModelo = new Map(pedidos.map((p) => [p.body.model, p]));

    // Todos enviam Bearer, max_tokens: 40000, reasoning_effort: 'high' e omitindo store
    for (const modeloId of modelosNoFio) {
      const req = porModelo.get(modeloId);
      assert.ok(req, `pedido ausente para ${modeloId}`);
      assert.equal(req.url, '/v1/chat/completions');
      assert.equal(req.auth, 'Bearer lyber_local_wire_proof_key');
      assert.equal(req.body.max_tokens, 40000);
      assert.equal(req.body.reasoning_effort, 'high');
      assert.equal('store' in req.body, false);
    }
    // Somente cyberseek-1214 e os dois deepseek-v4.1-flash-1214 levam thinking_token_budget: 24000
    for (const comBudget of ['cyberseek-1214', 'deepseek-v4.1-flash-1214-abliterated', 'deepseek-v4.1-flash-1214-fast-abliterated']) {
      assert.equal(porModelo.get(comBudget).body.thinking_token_budget, 24000, `${comBudget} deve enviar thinking_token_budget`);
    }
    for (const semBudget of ['kimi-k31-pro-abliterated', 'ergo-abliterated', 'qwen4-35b-a3b-abliterated']) {
      assert.equal('thinking_token_budget' in porModelo.get(semBudget).body, false, `${semBudget} não deve enviar thinking_token_budget`);
    }
  } finally {
    if (proc) proc.kill();
    srv.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test('revisão #104081: allowlist ZDR, rótulo (sem ZDR), sem raciocínio/tools, preservação de thinkingTokenBudgetField, cache corrompido, streaming 2 MiB e exit imediato', { skip: !YAML_MOD }, async () => {
  // 1) Allowlist ZDR estrita (`offering === "hosted"`) + rótulo `(sem ZDR)` preservado/acrescentado
  assert.equal(ehModeloZdrHosted({ id: 'novo-hosted', lyber: { offering: 'hosted' } }), true);
  assert.equal(ehModeloZdrHosted({ id: 'novo-self', lyber: { offering: 'self_hosted' } }), false);
  assert.equal(ehModeloZdrHosted({ id: 'novo-sem-offering', lyber: { ready: true } }), false);
  assert.equal(ehModeloZdrHosted({ id: 'qwen4-35b-a3b-abliterated', lyber: { offering: 'hosted' } }), false);

  const qwenConvertido = converterModeloLyberParaDsh(
    { id: 'qwen4-35b-a3b-abliterated', name: 'Qwen4 35B', lyber: { ready: true, offering: 'self_hosted', reasoning_effort_options: ['none', 'low', 'high'] } },
    { id: 'qwen4-35b-a3b-abliterated', name: 'Qwen4 35B A3B Abliterated', contextWindow: 1048576, maxTokens: 40000 },
  );
  assert.equal(qwenConvertido.name, 'Qwen4 35B A3B Abliterated (sem ZDR)');

  // 2) Modelos novos sem ZDR ou sem suporte a tools ficam fora da auto-descoberta;
  //    modelo sem raciocínio (só `none`) não recebe `{ high: 'high' }` fabricado
  assert.equal(modeloSemSuporteATools({ id: 'sem-tools-a', capabilities: { tools: false } }), true);
  assert.equal(modeloSemSuporteATools({ id: 'sem-tools-b', lyber: { tool_call: false } }), true);
  assert.equal(modeloSemSuporteATools({ id: 'com-tools', lyber: { offering: 'hosted' } }), false);

  const baseYaml = fs.readFileSync(BASE_PATCH_REPO, 'utf8');
  const catalogoMisto = [
    ...FIXTURE_LYBER_CATALOG,
    {
      id: 'novo-self-hosted-barato',
      name: 'Novo Self Hosted',
      context_length: 1048576,
      lyber: { ready: true, offering: 'self_hosted', reasoning_effort_options: ['high'] },
    },
    {
      id: 'novo-sem-offering',
      name: 'Novo Sem Offering',
      context_length: 1048576,
      lyber: { ready: true, reasoning_effort_options: ['high'] },
    },
    {
      id: 'novo-sem-tools',
      name: 'Novo Sem Tools',
      context_length: 1048576,
      capabilities: { tools: false },
      lyber: { ready: true, offering: 'hosted', reasoning_effort_options: ['high'] },
    },
    {
      id: 'novo-sem-raciocinio',
      name: 'Novo Direto',
      context_length: 1048576,
      lyber: { ready: true, offering: 'hosted', image_input: false, reasoning_effort_options: ['none'] },
    },
    {
      id: 'novo-por-supported-params',
      name: 'Novo Supported Params',
      context_length: 1048576,
      supported_parameters: ['max_tokens', 'thinking_token_budget'],
      lyber: { ready: true, offering: 'hosted', reasoning_effort_options: ['none', 'high'] },
    },
  ];
  const resMisto = sincronizarModelosNoPatchYaml(baseYaml, catalogoMisto, { yamlMod: YAML_MOD });
  assert.deepEqual(resMisto.ignoradosSemZdr.sort(), ['novo-self-hosted-barato', 'novo-sem-offering']);
  assert.deepEqual(resMisto.ignoradosSemTools, ['novo-sem-tools']);
  assert.ok(resMisto.adicionados.includes('novo-sem-raciocinio'));
  assert.ok(resMisto.adicionados.includes('novo-por-supported-params'));
  assert.ok(!resMisto.adicionados.includes('novo-self-hosted-barato'));
  assert.ok(!resMisto.adicionados.includes('novo-sem-offering'));
  assert.ok(!resMisto.adicionados.includes('novo-sem-tools'));

  const docMisto = YAML_MOD.parse(resMisto.yaml);
  const modelosMisto = docMisto.find((i) => i.id === 'llm-pi-ai').config.providers.lyber.models;
  const modSemRac = modelosMisto.find((m) => m.id === 'novo-sem-raciocinio');
  assert.equal('reasoningEfforts' in modSemRac, false, 'não deve fabricar reasoningEfforts: { high: high }');
  const modSupported = modelosMisto.find((m) => m.id === 'novo-por-supported-params');
  assert.deepEqual(modSupported.compat, { thinkingTokenBudgetField: 'thinking_token_budget' });

  // 3) Preserva `compat.thinkingTokenBudgetField` da base quando API omite, e remove só quando negado explicitamente (0 / false)
  const existenteComBudget = {
    id: 'deepseek-v4.1-flash-1214-abliterated',
    name: 'DeepSeek 1214',
    contextWindow: 1048576,
    maxTokens: 40000,
    compat: { thinkingTokenBudgetField: 'thinking_token_budget' },
    reasoningEfforts: { off: null, high: 'high' },
    input: ['text', 'image'],
  };
  const semCampoBudget = converterModeloLyberParaDsh(
    { id: 'deepseek-v4.1-flash-1214-abliterated', lyber: { ready: true, offering: 'hosted', reasoning_effort_options: ['none', 'high'] } },
    existenteComBudget,
  );
  assert.deepEqual(semCampoBudget.compat, { thinkingTokenBudgetField: 'thinking_token_budget' });
  const comBudgetZero = converterModeloLyberParaDsh(
    { id: 'deepseek-v4.1-flash-1214-abliterated', lyber: { ready: true, offering: 'hosted', thinking_token_budget_max: 0, reasoning_effort_options: ['none', 'high'] } },
    existenteComBudget,
  );
  assert.equal(comBudgetZero.compat, undefined);

  // 4) Limite de 2 MiB em streaming via resp.body.getReader() cancela antes de acumular tudo em memória
  let leituras = 0;
  let cancelado = false;
  const chunk512k = new Uint8Array(512 * 1024);
  await assert.rejects(
    () => buscarModelosLyber({
      apiKey: 'lyber_stream_test_1234',
      origem: 'models',
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        body: {
          getReader() {
            return {
              async read() {
                leituras += 1;
                return { done: false, value: chunk512k };
              },
              async cancel() { cancelado = true; },
              releaseLock() {},
            };
          },
        },
      }),
    }),
    new RegExp(`excede o teto de ${MAX_RESPONSE_BYTES}`),
  );
  assert.equal(cancelado, true);
  assert.equal(leituras, 5, 'deve abortar assim que ultrapassa 2 MiB (5 x 512 KiB)');

  // 5) Cache regular corrompido (YAML quebrado) não trava na base: busca na rede e sobrescreve atomicamente
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'corppane-dsh-corrupt-'));
  try {
    const basePatch = path.join(dir, 'lyber.patch.yml');
    const dshHome = path.join(dir, 'perfil');
    const cacheDir = path.join(dshHome, 'cache');
    const cacheFile = path.join(cacheDir, 'lyber.patch.yml');
    fs.copyFileSync(BASE_PATCH_REPO, basePatch);
    fs.mkdirSync(cacheDir, { recursive: true, mode: 0o700 });
    fs.writeFileSync(cacheFile, ':::yaml_corrompido::: [[[\n', { mode: 0o600 });

    const rRecup = await resolverPatchParaLancador({
      basePatch,
      dshHome,
      apiKey: 'lyber_chave_recup_987654',
      yamlMod: YAML_MOD,
      fetchImpl: async () => ({
        ok: true,
        status: 200,
        text: async () => JSON.stringify({ object: 'list', data: FIXTURE_LYBER_CATALOG }),
      }),
    });
    assert.equal(rRecup.origem, 'sincronizado');
    assert.equal(rRecup.patchPath, cacheFile);
    assert.match(fs.readFileSync(cacheFile, 'utf8'), /deepseek-v5-abliterated/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }

  // 6) Timeout real rápido no AbortController + saída imediata após flush no --resolver
  const srvPendurado = http.createServer(() => {
    // Nunca responde para provar cancelamento rápido pelo timeoutMs
  });
  await new Promise((resolve) => srvPendurado.listen(0, '127.0.0.1', resolve));
  const { port } = srvPendurado.address();
  try {
    const tInicio = Date.now();
    await assert.rejects(
      () => buscarModelosLyber({
        baseUrl: `http://127.0.0.1:${port}/v1`,
        apiKey: 'lyber_timeout_1234',
        origem: 'models',
        timeoutMs: 250,
        permitirHttpLocal: true,
      }),
      /timeout após 250 ms|aborted/i,
    );
    const duracaoMs = Date.now() - tInicio;
    assert.ok(duracaoMs < 2000, `timeout demorou demais: ${duracaoMs} ms`);
  } finally {
    srvPendurado.close();
  }
  const syncSrc = fs.readFileSync(SYNC_REPO, 'utf8');
  assert.match(syncSrc, /process\.stdout\.write\(`\$\{res\.patchPath\}\\n`, \(\) => process\.exit\(0\)\)/);
});
