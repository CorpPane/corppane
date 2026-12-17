import { describe, test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  decodificarChavePublicaMinisign,
  gerarParDuploMinisign,
  gerarFeed,
  parsearTrustedCommentCanonica,
  verificarMinisignEd,
  PRODUTO_OFICIAL,
  FORMATO_VERSAO_ATUAL,
} from './gerar-chaves-minisign-e-feed.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT_PATH = path.join(__dirname, 'gerar-chaves-minisign-e-feed.mjs');

function comDirTemp(fn) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'corppane-minisign-test-'));
  try {
    return fn(dir);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

describe('Minisign Ed + Feed assinado (c8_instalacao.rs)', () => {
  test('gera 2 chaves públicas Ed25519 (42 bytes Ed...) com key_id distintos e bloco servico.toml', () => {
    comDirTemp((dir) => {
      const saidaChaves = path.join(dir, 'chaves');
      const res = gerarParDuploMinisign({ saidaDir: saidaChaves });

      assert.notEqual(res.primaria.keyIdHex, res.rotacao.keyIdHex);
      assert.match(res.primaria.keyIdHex, /^[0-9a-f]{16}$/);
      assert.match(res.rotacao.keyIdHex, /^[0-9a-f]{16}$/);

      for (const par of [res.primaria, res.rotacao]) {
        const raw = Buffer.from(par.chavePublicaB64, 'base64');
        assert.equal(raw.length, 42);
        assert.equal(raw.subarray(0, 2).toString('ascii'), 'Ed');
        const dec = decodificarChavePublicaMinisign(par.chavePublicaB64);
        assert.equal(dec.keyIdHex, par.keyIdHex);
        assert.equal(dec.rawPubKey.length, 32);
      }

      assert.ok(fs.existsSync(path.join(saidaChaves, 'primaria.pub')));
      assert.ok(fs.existsSync(path.join(saidaChaves, 'primaria.key')));
      assert.ok(fs.existsSync(path.join(saidaChaves, 'rotacao.pub')));
      assert.ok(fs.existsSync(path.join(saidaChaves, 'rotacao.key')));

      assert.match(res.blocoToml, /\[cadernos\.c8_instalacao\]/);
      assert.ok(res.blocoToml.includes(`chave_primaria = "${res.primaria.chavePublicaB64}"`));
      assert.ok(res.blocoToml.includes(`chave_rotacao = "${res.rotacao.chavePublicaB64}"`));
    });
  });

  test('gera release-manifest.json + .minisig e verifica assinatura Ed25519 positiva e com rotação', () => {
    comDirTemp((dir) => {
      const dirChaves = path.join(dir, 'chaves');
      const dirFeed = path.join(dir, 'feed');
      const chaves = gerarParDuploMinisign({ saidaDir: dirChaves });
      const pinadas = [chaves.primaria.chavePublicaB64, chaves.rotacao.chavePublicaB64];
      const shaArtefato = 'a'.repeat(64);

      const feed = gerarFeed({
        chaveCaminho: path.join(dirChaves, 'primaria.key'),
        versao: '0.2.0',
        sha: shaArtefato,
        url: 'https://releases.exemplo.com.br/estavel/releases/0.2.0/orquestrador-0.2.0-linux-x86_64-base.tar.zst',
        canal: 'estavel',
        saidaDir: dirFeed,
      });

      const manifestoBytes = fs.readFileSync(feed.manifestoPath);
      const minisigTexto = fs.readFileSync(feed.minisigPath, 'utf8');
      const manifesto = JSON.parse(manifestoBytes.toString('utf8'));

      assert.equal(manifesto.formato_versao, FORMATO_VERSAO_ATUAL);
      assert.equal(manifesto.produto, PRODUTO_OFICIAL);
      assert.equal(manifesto.versao, '0.2.0');
      assert.equal(manifesto.versao_seq, 200);
      assert.equal(manifesto.canal, 'estavel');
      assert.equal(manifesto.artefatos.length, 1);
      assert.equal(
        manifesto.artefatos[0].url_rel,
        'estavel/releases/0.2.0/orquestrador-0.2.0-linux-x86_64-base.tar.zst',
      );
      assert.equal(manifesto.artefatos[0].sha256, shaArtefato);

      const verificada = verificarMinisignEd(manifestoBytes, minisigTexto, pinadas);
      assert.equal(verificada.keyIdHex, chaves.primaria.keyIdHex);

      const tc = parsearTrustedCommentCanonica(verificada.trustedComment);
      assert.equal(tc.produto, PRODUTO_OFICIAL);
      assert.equal(tc.versao, '0.2.0');
      assert.equal(tc.versao_seq, 200);
      assert.equal(tc.canal, 'estavel');
      assert.equal(tc.sha256, crypto.createHash('sha256').update(manifestoBytes).digest('hex'));

      // Também aceita assinatura pela chave de rotação.
      const dirFeedRot = path.join(dir, 'feed-rot');
      const feedRot = gerarFeed({
        chaveCaminho: path.join(dirChaves, 'rotacao.key'),
        versao: '0.3.0',
        sha: 'b'.repeat(64),
        url: 'releases/0.3.0/orquestrador-0.3.0-linux-x86_64-base.tar.zst',
        canal: 'previa',
        saidaDir: dirFeedRot,
      });
      const verRot = verificarMinisignEd(feedRot.manifestoBytes, feedRot.minisig, pinadas);
      assert.equal(verRot.keyIdHex, chaves.rotacao.keyIdHex);
    });
  });

  test('rejeita manifesto adulterado, trusted comment adulterado, algoritmo ED e chave não pinada', () => {
    comDirTemp((dir) => {
      const dirChaves = path.join(dir, 'chaves');
      const dirFeed = path.join(dir, 'feed');
      const chaves = gerarParDuploMinisign({ saidaDir: dirChaves });
      const pinadas = [chaves.primaria.chavePublicaB64, chaves.rotacao.chavePublicaB64];

      const feed = gerarFeed({
        chaveCaminho: path.join(dirChaves, 'primaria.key'),
        versao: '0.2.1',
        sha: 'c'.repeat(64),
        url: 'releases/0.2.1/orquestrador-0.2.1-linux-x86_64-base.tar.zst',
        canal: 'estavel',
        saidaDir: dirFeed,
      });

      // 1. Manifesto adulterado (1 byte modificado).
      const adulterado = Buffer.from(feed.manifestoBytes.toString('utf8').replace('0.2.1', '0.2.2'), 'utf8');
      assert.throws(() => verificarMinisignEd(adulterado, feed.minisig, pinadas), /não confere/);

      // 2. Trusted comment adulterado (assinatura global rejeita).
      const tcAdulterado = feed.minisig.replace('versao=0.2.1', 'versao=0.2.9');
      assert.throws(() => verificarMinisignEd(feed.manifestoBytes, tcAdulterado, pinadas), /comentário confiável não confere/);

      // 3. Prefixo ED (pré-hash) recusado.
      const linhas = feed.minisig.split('\n');
      const sigRaw = Buffer.from(linhas[1], 'base64');
      sigRaw[0] = 'E'.charCodeAt(0);
      sigRaw[1] = 'D'.charCodeAt(0);
      linhas[1] = sigRaw.toString('base64');
      assert.throws(() => verificarMinisignEd(feed.manifestoBytes, linhas.join('\n'), pinadas), /pré-hash \(ED\)/);

      // 4. Chave não pinada recusada.
      const outra = gerarParDuploMinisign();
      assert.throws(
        () => verificarMinisignEd(feed.manifestoBytes, feed.minisig, [outra.primaria.chavePublicaB64, outra.rotacao.chavePublicaB64]),
        /fora das chaves pinadas/,
      );
    });
  });

  test('compatibilidade 1:1 com o vetor fixo de crates/servico/src/c8_instalacao.rs', () => {
    const PUB = 'RWQQMlR2mLrc/gOhB7/zzhC+HXDdGOdLwJln5NYwm6UNXx3chmQSVTG4';
    const MSG = Buffer.from('orquestrador-nucleo vetor de teste B3b\n', 'utf8');
    const MINISIG = [
      'untrusted comment: signature from minisign secret key',
      'RWQQMlR2mLrc/n3BNCx7kIdqr37/TMStsVaKogiSU7qlkNH67dJkJgvWRQsH76BCQi6RGLRUZhGjODQZfOsf/hG4b+KtHyht+wI=',
      'trusted comment: timestamp:1796040000\tfile:release-manifest.json',
      'Wja9c6/uT+hVUi1DcLH3+VsNn6oHqMidsJ9iavZIjG1tBHryD8IDuKFnolkA2L9Ghj+MCyM00aL1hJELCU2jAg==',
      '',
    ].join('\n');

    const dec = decodificarChavePublicaMinisign(PUB);
    assert.equal(dec.keyIdHex, 'fedcba9876543210');

    const ver = verificarMinisignEd(MSG, MINISIG, [PUB]);
    assert.equal(ver.keyIdHex, 'fedcba9876543210');
    assert.equal(ver.trustedComment, 'timestamp:1796040000\tfile:release-manifest.json');
  });

  test('CLI gerar-chaves e gerar-feed funcionam ponta a ponta', () => {
    comDirTemp((dir) => {
      const dirChaves = path.join(dir, 'cli-chaves');
      const dirFeed = path.join(dir, 'cli-feed');

      const outChaves = execFileSync(process.execPath, [SCRIPT_PATH, 'gerar-chaves', '--saida', dirChaves], {
        encoding: 'utf8',
      });
      assert.match(outChaves, /\[cadernos\.c8_instalacao\]/);
      assert.match(outChaves, /guarde os arquivos \*\.key FORA do servidor/i);

      const pub1 = fs.readFileSync(path.join(dirChaves, 'primaria.pub'), 'utf8').trim().split('\n')[1];
      const pub2 = fs.readFileSync(path.join(dirChaves, 'rotacao.pub'), 'utf8').trim().split('\n')[1];

      const outFeed = execFileSync(
        process.execPath,
        [
          SCRIPT_PATH,
          'gerar-feed',
          '--chave', path.join(dirChaves, 'primaria.key'),
          '--versao', '0.4.0',
          '--sha', 'd'.repeat(64),
          '--url', 'releases/0.4.0/orquestrador-0.4.0-linux-x86_64-base.tar.zst',
          '--canal', 'estavel',
          '--saida', dirFeed,
        ],
        { encoding: 'utf8' },
      );
      assert.match(outFeed, /Feed assinado gerado com sucesso/);

      const manifestoBytes = fs.readFileSync(path.join(dirFeed, 'release-manifest.json'));
      const minisigTexto = fs.readFileSync(path.join(dirFeed, 'release-manifest.json.minisig'), 'utf8');
      const ver = verificarMinisignEd(manifestoBytes, minisigTexto, [pub1, pub2]);
      assert.equal(ver.keyIdHex, decodificarChavePublicaMinisign(pub1).keyIdHex);
    });
  });
});
