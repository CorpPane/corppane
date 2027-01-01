// Testes do empacotador reproduzível para Chrome Web Store (scripts/empacotar-extensao-cws.mjs).

import test from 'node:test';
import assert from 'node:assert/strict';
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { empacotarCws, lerEntradasZip, validarZipCws } from '../scripts/empacotar-extensao-cws.mjs';

const DIR_TESTES = dirname(fileURLToPath(import.meta.url));
const RAIZ_REPO = resolve(DIR_TESTES, '..');
const DIR_EXTENSAO = join(RAIZ_REPO, 'extensao');

test('empacotarCws gera ZIP determinístico sem "key", preserva extensao/manifest.json e inclui content scripts do Muse', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'corppane-cws-test-'));
  try {
    const manifestoAntes = readFileSync(join(DIR_EXTENSAO, 'manifest.json'), 'utf8');
    const zip1 = join(tmp, 'build-1.zip');
    const zip2 = join(tmp, 'build-2.zip');

    const res1 = empacotarCws({ origem: DIR_EXTENSAO, saida: zip1 });
    const res2 = empacotarCws({ origem: DIR_EXTENSAO, saida: zip2 });

    // Reprodutibilidade bit a bit
    assert.equal(res1.sha256, res2.sha256);
    assert.equal(res1.tamanho_bytes, res2.tamanho_bytes);

    // manifest.json de desenvolvimento não pode ser alterado
    const manifestoDepois = readFileSync(join(DIR_EXTENSAO, 'manifest.json'), 'utf8');
    assert.equal(manifestoDepois, manifestoAntes);
    assert.ok(JSON.parse(manifestoDepois).key, 'manifest.json de desenvolvimento deve manter campo "key"');

    // ZIP de CWS não contém "key" nem "update_url"
    assert.equal(res1.sem_key, true);
    assert.equal(res1.sem_update_url, true);
    assert.deepEqual(res1.campos_removidos, ['key']);

    const entradas = lerEntradasZip(readFileSync(zip1));
    const manifestZip = JSON.parse(entradas.get('manifest.json').toString('utf8'));
    assert.equal(Object.prototype.hasOwnProperty.call(manifestZip, 'key'), false);
    assert.equal(Object.prototype.hasOwnProperty.call(manifestZip, 'update_url'), false);
    assert.equal(manifestZip.version, JSON.parse(manifestoAntes).version);

    // Arquivos obrigatórios do manifest presentes no ZIP
    for (const esperado of [
      'manifest.json',
      'background.js',
      'sidepanel.html',
      'content-muse-main.js',
      'content-muse.js',
      'content-muse.css',
      'content-citar.js',
      'content-overlay.js',
      'ativos/icones/icone-16.png',
      'ativos/icones/icone-48.png',
      'ativos/icones/icone-128.png',
    ]) {
      assert.ok(entradas.has(esperado), `Entrada obrigatória ausente no ZIP: ${esperado}`);
    }

    // Revalidação direta no arquivo gerado
    const reval = validarZipCws(zip1);
    assert.equal(reval.sha256, res1.sha256);
    assert.equal(reval.total_arquivos, res1.total_arquivos);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('empacotarCws falha se arquivo declarado em content_scripts estiver ausente', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'corppane-cws-fail-'));
  try {
    const copia = join(tmp, 'ext');
    cpSync(DIR_EXTENSAO, copia, { recursive: true });
    rmSync(join(copia, 'content-muse.css'));

    assert.throws(
      () => empacotarCws({ origem: copia, saida: join(tmp, 'falha.zip') }),
      /ausentes no ZIP: content-muse\.css/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test('empacotarCws rejeita symlink ou arquivo oculto dentro da pasta da extensão', () => {
  const tmp = mkdtempSync(join(tmpdir(), 'corppane-cws-dot-'));
  try {
    const copia = join(tmp, 'ext');
    cpSync(DIR_EXTENSAO, copia, { recursive: true });
    writeFileSync(join(copia, '.env'), 'SEGREDINHO=1\n');

    assert.throws(
      () => empacotarCws({ origem: copia, saida: join(tmp, 'dot.zip') }),
      /oculto ou temporário proibido/,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
