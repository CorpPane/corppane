//  (passo 1 do quadro de clientes): a tela instala como app (PWA) no Android e no iPhone.
// Falha se o manifesto apontar ícone que não existe, só SVG, PNG com tamanho declarado diferente
// do real, faltar 192/512/maskable, faltar o apple-touch-icon do iOS, o manifesto deixar de pedir
// o cookie (crossorigin="use-credentials", para a borda com login entregar o manifesto) ou se
// algum PNG entrar na conta do pacote inicial (C-33).
// Rodar: node scripts/a fila de testes.mjs --prioridade rapido -- node --test portal-testes/pwa-icones.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync, existsSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { medirPacote, medirModulosLazy, ehModuloLazy, ORCAMENTO_LAZY_KIB } from './medir.mjs';

const WEB = fileURLToPath(new URL('../crates/servico/web/', import.meta.url));
const man = JSON.parse(readFileSync(join(WEB, 'manifest.webmanifest'), 'utf8'));
const html = readFileSync(join(WEB, 'index.html'), 'utf8').replace(/<!--[\s\S]*?-->/g, '');

/** Largura e altura do cabeçalho IHDR de um PNG (falha se não for PNG). */
function ladosPng(b) {
  assert.deepEqual([...b.subarray(0, 8)], [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a], 'assinatura PNG');
  assert.equal(b.toString('latin1', 12, 16), 'IHDR');
  return [b.readUInt32BE(16), b.readUInt32BE(20)];
}

const arquivoDe = (src) => join(WEB, src.replace(/^\//, ''));

test('manifesto: todo ícone existe, é PNG e mede o que declara', () => {
  assert.ok(man.icons.length > 0);
  for (const i of man.icons) {
    const f = arquivoDe(i.src);
    assert.ok(existsSync(f), `ícone inexistente: ${i.src}`);
    assert.equal(i.type, 'image/png', `${i.src}: só PNG instala em todo sistema`);
    const [l, a] = ladosPng(readFileSync(f));
    assert.equal(i.sizes, `${l}x${a}`, `${i.src}: declara ${i.sizes}, mede ${l}x${a}`);
  }
});

test('manifesto: tem 192 e 512 para instalar e um maskable de 512', () => {
  const qual = (p) => man.icons.filter((i) => (i.purpose || 'any').split(' ').includes(p)).map((i) => i.sizes);
  assert.ok(qual('any').includes('192x192'), '192 any');
  assert.ok(qual('any').includes('512x512'), '512 any');
  assert.ok(qual('maskable').includes('512x512'), '512 maskable');
});

test('HTML: manifesto com cookie e apple-touch-icon 180 que existe', () => {
  assert.match(html, /<link rel="manifest" href="\/manifest\.webmanifest" crossorigin="use-credentials">/);
  const m = /<link rel="apple-touch-icon" href="([^"]+)">/.exec(html);
  assert.ok(m, 'apple-touch-icon no HTML');
  assert.ok(existsSync(arquivoDe(m[1])), `apple-touch-icon inexistente: ${m[1]}`);
  assert.deepEqual(ladosPng(readFileSync(arquivoDe(m[1]))), [180, 180]);
});

test('PNG do PWA na Faixa 2 pela regra do Rust (C-33, #4618)', () => {
  // casca.rs ct01/ps_g10 soma na Faixa 1 todo embutido fora de `ativos/<x>/lazy/` (menos .txt/.woff2):
  // ícone de manifesto só baixa na instalação, então mora em ativos/pwa/lazy/.
  const srcs = [...man.icons.map((i) => i.src), /<link rel="apple-touch-icon" href="([^"]+)">/.exec(html)[1]];
  for (const s of srcs) assert.ok(ehModuloLazy(s.replace(/^\//, '')), `${s} fora de ativos/<x>/lazy/: entra na Faixa 1 do Rust`);
  const p = medirPacote(WEB);
  assert.ok(!p.arquivos.some((a) => a.arquivo.endsWith('.png')), 'PNG contado no pacote inicial');
  assert.ok(p.gzip <= 152373, `pacote inicial ${p.gzip} B > 152.373 B`);
  const pngs = medirModulosLazy(WEB).arquivos.filter((a) => a.arquivo.endsWith('.png'));
  assert.equal(pngs.length, 4);
  for (const a of pngs) assert.ok(a.gzip <= ORCAMENTO_LAZY_KIB * 1024, `${a.arquivo} ${a.gzip} B`);
});

test('régua JS = régua do Rust: binário fora de lazy entra na Faixa 1', () => {
  // sem isto o PNG em ativos/pwa/ passou no JS (152.056 B) e estourou no Rust (175.087 B)
  const ini = medirPacote(WEB).arquivos.map((a) => a.arquivo);
  assert.ok(ini.includes('ativos/icone.svg') && ini.includes('index.html') && ini.includes('manifest.webmanifest'));
  assert.ok(!ini.some((a) => a.endsWith('.woff2') || a.endsWith('.txt') || /^ativos\/[^/]+\/lazy\//.test(a)));
  assert.ok(ehModuloLazy('ativos/pwa/lazy/x.png') && ehModuloLazy('ativos/css/lazy/x.css') && !ehModuloLazy('ativos/pwa/x.png'));
});

test('o leitor de PNG recusa o que não é PNG', () => {
  assert.throws(() => ladosPng(Buffer.from('<svg xmlns="http://www.w3.org/2000/svg"/>')));
});
