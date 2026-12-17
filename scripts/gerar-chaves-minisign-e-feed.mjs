#!/usr/bin/env node
/**
 * Gerador de chaves Minisign Ed25519 (formato legado `Ed`) e feed assinado (`release-manifest.json` + `.minisig`)
 * compatível 1:1 com `crates/servico/src/c8_instalacao.rs` e `crates/nucleo-redesenho/src/atualizacao_p11/manifesto.rs`.
 *
 * Usa apenas módulos nativos do Node.js (`node:crypto`, `node:fs`, `node:path`, `node:url`).
 *
 * Uso:
 *   node scripts/gerar-chaves-minisign-e-feed.mjs gerar-chaves --saida <dir>
 *   node scripts/gerar-chaves-minisign-e-feed.mjs gerar-feed --chave <caminho.key> --versao <semver> --sha <sha256> --url <url_artefato> [--canal estavel|previa] --saida <dir>
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const PRODUTO_OFICIAL = 'orquestrador-nucleo';
export const FORMATO_VERSAO_ATUAL = 1;
export const MAX_MANIFESTO_BYTES = 256 * 1024;
export const MAX_PACOTE_DOWNLOAD_BYTES = 64 * 1024 * 1024;
export const VERSAO_ESQUEMA_NUCLEO_PADRAO = 115;
export const VERSAO_ESQUEMA_EVENTOS_PADRAO = 14;

const ALVOS_FORMATOS = {
  'linux-x86_64-base': { formato: 'tar.zst', ext: 'tar.zst', tetoBinario: 30 * 1024 * 1024 },
  'linux-aarch64-base': { formato: 'tar.zst', ext: 'tar.zst', tetoBinario: 30 * 1024 * 1024 },
  'windows-x86_64-desktop': { formato: 'velopack-nupkg', ext: 'nupkg', tetoBinario: 35 * 1024 * 1024 },
};

const SEMVER_ESTRITO_RE = /^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-((?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*)(?:\.(?:0|[1-9]\d*|\d*[a-zA-Z-][0-9a-zA-Z-]*))*))?(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?$/;
const HEX64_MINUSCULO_RE = /^[0-9a-f]{64}$/;
const HEX16_RE = /^[0-9a-fA-F]{16}$/;

export function keyIdBytesParaHex(idBytes) {
  if (!Buffer.isBuffer(idBytes) || idBytes.length !== 8) {
    throw new Error('key_id deve ter exatamente 8 bytes.');
  }
  return idBytes.readBigUInt64LE(0).toString(16).padStart(16, '0');
}

export function keyIdHexParaBytes(hex) {
  if (!HEX16_RE.test(String(hex || ''))) {
    throw new Error('key_id hex deve ter exatamente 16 dígitos hexadecimais.');
  }
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64LE(BigInt(`0x${hex.toLowerCase()}`), 0);
  return buf;
}

export function codificarChavePublicaMinisign(idBytes, rawPubKey32) {
  if (!Buffer.isBuffer(idBytes) || idBytes.length !== 8) {
    throw new Error('key_id deve ter 8 bytes.');
  }
  if (!Buffer.isBuffer(rawPubKey32) || rawPubKey32.length !== 32) {
    throw new Error('Chave pública Ed25519 deve ter 32 bytes.');
  }
  return Buffer.concat([Buffer.from('Ed', 'ascii'), idBytes, rawPubKey32]).toString('base64');
}

export function decodificarChavePublicaMinisign(linhaB64) {
  const texto = String(linhaB64 || '').trim();
  const bytes = Buffer.from(texto, 'base64');
  if (bytes.length !== 42 || bytes.subarray(0, 2).toString('ascii') !== 'Ed') {
    throw new Error('Chave pública Minisign fora da forma (esperado 42 bytes: "Ed" + 8 bytes LE + 32 bytes Ed25519).');
  }
  const keyIdBytes = Buffer.from(bytes.subarray(2, 10));
  const rawPubKey = Buffer.from(bytes.subarray(10, 42));
  return {
    keyIdHex: keyIdBytesParaHex(keyIdBytes),
    keyIdBytes,
    rawPubKey,
    chavePublicaB64: texto,
  };
}

export function chavePublicaNodeDeRaw(rawPubKey32) {
  if (!Buffer.isBuffer(rawPubKey32) || rawPubKey32.length !== 32) {
    throw new Error('Chave pública Ed25519 crua inválida.');
  }
  return crypto.createPublicKey({
    key: {
      kty: 'OKP',
      crv: 'Ed25519',
      x: rawPubKey32.toString('base64url'),
    },
    format: 'jwk',
  });
}

export function gerarParChavesMinisign(nome = 'primaria') {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519');
  const jwkPub = publicKey.export({ format: 'jwk' });
  const rawPubKey = Buffer.from(jwkPub.x, 'base64url');
  if (rawPubKey.length !== 32) {
    throw new Error('Chave pública Ed25519 gerada com tamanho inesperado.');
  }
  const keyIdBytes = crypto.randomBytes(8);
  const keyIdHex = keyIdBytesParaHex(keyIdBytes);
  const chavePublicaB64 = codificarChavePublicaMinisign(keyIdBytes, rawPubKey);
  const chavePrivadaPkcs8B64 = privateKey.export({ format: 'der', type: 'pkcs8' }).toString('base64');

  const pubArquivoTexto = [
    `untrusted comment: minisign public key ${keyIdHex.toUpperCase()}`,
    chavePublicaB64,
    '',
  ].join('\n');

  const keyArquivoObj = {
    formato: 'corppane-minisign-ed25519-v1',
    algoritmo: 'Ed',
    nome,
    key_id: keyIdHex,
    chave_publica_b64: chavePublicaB64,
    chave_privada_pkcs8_b64: chavePrivadaPkcs8B64,
    criado_em: new Date().toISOString(),
    aviso: 'CONFIDENCIAL: guarde este arquivo .key FORA do servidor de produção (cofre offline ou CI).',
  };

  return {
    nome,
    keyIdHex,
    keyIdBytes,
    rawPubKey,
    chavePublicaB64,
    chavePrivadaPkcs8B64,
    pubArquivoTexto,
    keyArquivoObj,
  };
}

export function gerarParDuploMinisign({ saidaDir } = {}) {
  const primaria = gerarParChavesMinisign('primaria');
  let rotacao = gerarParChavesMinisign('rotacao');
  while (rotacao.keyIdHex === primaria.keyIdHex) {
    rotacao = gerarParChavesMinisign('rotacao');
  }

  let caminhos = null;
  if (saidaDir) {
    const dir = path.resolve(saidaDir);
    fs.mkdirSync(dir, { recursive: true });
    caminhos = {
      dir,
      primariaPub: path.join(dir, 'primaria.pub'),
      primariaKey: path.join(dir, 'primaria.key'),
      rotacaoPub: path.join(dir, 'rotacao.pub'),
      rotacaoKey: path.join(dir, 'rotacao.key'),
    };
    fs.writeFileSync(caminhos.primariaPub, primaria.pubArquivoTexto, 'utf8');
    fs.writeFileSync(caminhos.rotacaoPub, rotacao.pubArquivoTexto, 'utf8');
    fs.writeFileSync(caminhos.primariaKey, `${JSON.stringify(primaria.keyArquivoObj, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
    fs.writeFileSync(caminhos.rotacaoKey, `${JSON.stringify(rotacao.keyArquivoObj, null, 2)}\n`, { encoding: 'utf8', mode: 0o600 });
    for (const kp of [caminhos.primariaKey, caminhos.rotacaoKey]) {
      try {
        fs.chmodSync(kp, 0o600);
      } catch {
        // Ignorado em sistemas de arquivos sem suporte POSIX chmod.
      }
    }
  }

  const blocoToml = [
    '[cadernos.c8_instalacao]',
    'canal = "estavel"',
    'feed_url = "https://releases.exemplo.com.br/estavel/release-manifest.json"',
    `chave_primaria = "${primaria.chavePublicaB64}"`,
    `chave_rotacao = "${rotacao.chavePublicaB64}"`,
  ].join('\n');

  return { primaria, rotacao, caminhos, blocoToml };
}

export function calcularVersaoSeq(versao) {
  const m = SEMVER_ESTRITO_RE.exec(String(versao || ''));
  if (!m) {
    throw new Error(`Versão SemVer inválida: ${versao}`);
  }
  const maior = Number(m[1]);
  const menor = Number(m[2]);
  const correcao = Number(m[3]);
  if (menor >= 100 || correcao >= 100) {
    throw new Error('Versão menor e correção devem ser < 100 para o cálculo de versao_seq.');
  }
  const seq = maior * 10_000 + menor * 100 + correcao;
  if (!Number.isSafeInteger(seq) || seq < 1) {
    throw new Error('versao_seq resultante deve ser inteiro positivo >= 1.');
  }
  return seq;
}

export function validarUrlRel(urlRel) {
  const s = String(urlRel || '');
  if (
    !s ||
    s.length > 256 ||
    s.startsWith('/') ||
    s.includes(':') ||
    s.includes('\\') ||
    s.includes('@') ||
    s.includes('?') ||
    s.includes('#') ||
    /\s/.test(s)
  ) {
    throw new Error(`url_rel inválida: ${s}`);
  }
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    if (code <= 0x20 || code === 0x7f) {
      throw new Error('url_rel contém caractere de controle proibido.');
    }
  }
  for (const seg of s.split('/')) {
    if (!seg || seg === '.' || seg === '..') {
      throw new Error(`url_rel contém segmento proibido: ${s}`);
    }
  }
  return s;
}

export function normalizarUrlRel(urlEntrada) {
  const bruto = String(urlEntrada || '').trim();
  if (!bruto) {
    throw new Error('URL do artefato (--url) é obrigatória.');
  }
  if (/^https?:\/\//i.test(bruto)) {
    const parsed = new URL(bruto);
    if (parsed.protocol !== 'https:') {
      throw new Error('URL absoluta do artefato deve usar https://.');
    }
    const rel = parsed.pathname.replace(/^\/+/, '');
    return validarUrlRel(rel);
  }
  return validarUrlRel(bruto);
}

export function carregarChavePrivadaArquivo(caminho) {
  const bruto = fs.readFileSync(caminho, 'utf8');
  let obj;
  try {
    obj = JSON.parse(bruto);
  } catch (e) {
    throw new Error(`Arquivo de chave inválido (${caminho}): esperado JSON gerado por gerar-chaves (${e.message}).`);
  }
  if (!obj || obj.algoritmo !== 'Ed' || !obj.chave_privada_pkcs8_b64 || !obj.chave_publica_b64) {
    throw new Error(`Arquivo de chave incompleto (${caminho}).`);
  }
  const pubDecodificada = decodificarChavePublicaMinisign(obj.chave_publica_b64);
  const privateKey = crypto.createPrivateKey({
    key: Buffer.from(obj.chave_privada_pkcs8_b64, 'base64'),
    format: 'der',
    type: 'pkcs8',
  });
  return {
    keyIdHex: pubDecodificada.keyIdHex,
    keyIdBytes: pubDecodificada.keyIdBytes,
    chavePublicaB64: pubDecodificada.chavePublicaB64,
    privateKey,
  };
}

export function formatarTrustedComment(manifesto, manifestoBytes) {
  const sha = crypto.createHash('sha256').update(manifestoBytes).digest('hex');
  return `produto=${manifesto.produto} versao=${manifesto.versao} versao_seq=${manifesto.versao_seq} canal=${manifesto.canal} sha256=${sha}`;
}

export function assinarManifestoMinisign(manifesto, manifestoBytes, chavePrivadaCarregada) {
  const trustedComment = formatarTrustedComment(manifesto, manifestoBytes);
  const sigArquivo = crypto.sign(null, manifestoBytes, chavePrivadaCarregada.privateKey);
  if (sigArquivo.length !== 64) {
    throw new Error('Assinatura Ed25519 com tamanho inesperado.');
  }
  const linhaAssinatura = Buffer.concat([
    Buffer.from('Ed', 'ascii'),
    chavePrivadaCarregada.keyIdBytes,
    sigArquivo,
  ]).toString('base64');

  const coberto = Buffer.concat([sigArquivo, Buffer.from(trustedComment, 'utf8')]);
  const sigGlobal = crypto.sign(null, coberto, chavePrivadaCarregada.privateKey);
  if (sigGlobal.length !== 64) {
    throw new Error('Assinatura global Ed25519 com tamanho inesperado.');
  }

  const minisig = [
    'untrusted comment: signature from minisign secret key',
    linhaAssinatura,
    `trusted comment: ${trustedComment}`,
    sigGlobal.toString('base64'),
    '',
  ].join('\n');

  return { minisig, trustedComment };
}

export function parsearTrustedCommentCanonica(bruto) {
  if (/[\n\r\t]/.test(bruto) || [...bruto].some((c) => /\s/.test(c) && c !== ' ')) {
    throw new Error('trusted comment contém whitespace não-canônico.');
  }
  const tokens = bruto.split(' ');
  if (tokens.length !== 5 || tokens.some((t) => !t)) {
    throw new Error('trusted comment deve conter exatamente 5 pares k=v separados por espaço único.');
  }
  const mapa = new Map();
  for (const tok of tokens) {
    const idx = tok.indexOf('=');
    if (idx <= 0 || idx === tok.length - 1) {
      throw new Error(`Par malformado no trusted comment: ${tok}`);
    }
    const k = tok.slice(0, idx);
    const v = tok.slice(idx + 1);
    if (mapa.has(k)) {
      throw new Error(`Campo duplicado no trusted comment: ${k}`);
    }
    mapa.set(k, v);
  }
  for (const obrigatorio of ['produto', 'versao', 'versao_seq', 'canal', 'sha256']) {
    if (!mapa.has(obrigatorio)) {
      throw new Error(`Campo ausente no trusted comment: ${obrigatorio}`);
    }
  }
  const seqStr = mapa.get('versao_seq');
  if (!/^[1-9]\d*$/.test(seqStr)) {
    throw new Error('versao_seq no trusted comment deve ser inteiro positivo canônico.');
  }
  const canal = mapa.get('canal');
  if (canal !== 'estavel' && canal !== 'previa') {
    throw new Error(`canal inválido no trusted comment: ${canal}`);
  }
  const sha256 = mapa.get('sha256');
  if (!HEX64_MINUSCULO_RE.test(sha256)) {
    throw new Error('sha256 inválido no trusted comment.');
  }
  return {
    produto: mapa.get('produto'),
    versao: mapa.get('versao'),
    versao_seq: Number(seqStr),
    canal,
    sha256,
  };
}

export function verificarMinisignEd(manifestoBytes, assinaturaMinisig, chavesPublicasB64) {
  const linhas = String(assinaturaMinisig || '').split('\n').map((l) => l.replace(/\r$/, ''));
  if (linhas.length < 4) {
    throw new Error('.minisig com menos de 4 linhas.');
  }
  if (linhas.slice(4).some((l) => l.trim().length > 0)) {
    throw new Error('.minisig com linhas a mais.');
  }
  const [l0, l1, l2, l3] = linhas;
  if (!l0.startsWith('untrusted comment: ')) {
    throw new Error('Primeira linha do .minisig fora da forma.');
  }
  if (!l2.startsWith('trusted comment: ')) {
    throw new Error('Comentário confiável ausente no .minisig.');
  }
  const trustedComment = l2.slice('trusted comment: '.length);
  const sig = Buffer.from(l1.trim(), 'base64');
  if (sig.length !== 74) {
    throw new Error('Assinatura fora do tamanho (esperado 74 bytes).');
  }
  const alg = sig.subarray(0, 2).toString('ascii');
  if (alg === 'ED') {
    throw new Error('Assinatura pré-hash (ED) não aceita; use formato legado Ed.');
  }
  if (alg !== 'Ed') {
    throw new Error(`Algoritmo de assinatura desconhecido: ${alg}`);
  }
  const keyIdHex = keyIdBytesParaHex(Buffer.from(sig.subarray(2, 10)));
  const assinatura = Buffer.from(sig.subarray(10, 74));

  const pinadas = (Array.isArray(chavesPublicasB64) ? chavesPublicasB64 : [chavesPublicasB64])
    .map((c) => decodificarChavePublicaMinisign(c));
  const encontrada = pinadas.find((p) => p.keyIdHex === keyIdHex);
  if (!encontrada) {
    throw new Error(`Assinada por chave (${keyIdHex}) fora das chaves pinadas.`);
  }
  const pubKeyObj = chavePublicaNodeDeRaw(encontrada.rawPubKey);
  const okArquivo = crypto.verify(null, manifestoBytes, pubKeyObj, assinatura);
  if (!okArquivo) {
    throw new Error('Assinatura Ed25519 do manifesto não confere.');
  }
  const globalSig = Buffer.from(l3.trim(), 'base64');
  if (globalSig.length !== 64) {
    throw new Error('Assinatura global fora do tamanho (esperado 64 bytes).');
  }
  const coberto = Buffer.concat([assinatura, Buffer.from(trustedComment, 'utf8')]);
  const okGlobal = crypto.verify(null, coberto, pubKeyObj, globalSig);
  if (!okGlobal) {
    throw new Error('Assinatura do comentário confiável não confere.');
  }
  return {
    keyIdHex,
    trustedComment,
  };
}

export function construirManifesto({
  versao,
  sha256,
  url,
  canal = 'estavel',
  alvo = 'linux-x86_64-base',
  notas,
  minVersaoUpgrade = '0.1.0',
  tamanhoBytes = 20 * 1024 * 1024,
  binarioPrincipalBytes = 20 * 1024 * 1024,
  chavesRevogadas = [],
  publicadoEm,
  expiraEm,
  versaoSeq,
  migracaoNucleoMax = VERSAO_ESQUEMA_NUCLEO_PADRAO,
  migracaoEventosMax = VERSAO_ESQUEMA_EVENTOS_PADRAO,
}) {
  if (!SEMVER_ESTRITO_RE.test(String(versao || ''))) {
    throw new Error(`--versao deve ser SemVer estrito (ex: 0.2.0). Recebido: ${versao}`);
  }
  if (!SEMVER_ESTRITO_RE.test(String(minVersaoUpgrade || ''))) {
    throw new Error(`min_versao_upgrade deve ser SemVer estrito. Recebido: ${minVersaoUpgrade}`);
  }
  const sha = String(sha256 || '').trim().toLowerCase();
  if (!HEX64_MINUSCULO_RE.test(sha)) {
    throw new Error('--sha deve conter exatamente 64 caracteres hexadecimais.');
  }
  if (canal !== 'estavel' && canal !== 'previa') {
    throw new Error(`--canal deve ser "estavel" ou "previa". Recebido: ${canal}`);
  }
  const infoAlvo = ALVOS_FORMATOS[alvo];
  if (!infoAlvo) {
    throw new Error(`--alvo inválido (${alvo}). Aceitos: ${Object.keys(ALVOS_FORMATOS).join(', ')}`);
  }
  const urlRel = normalizarUrlRel(url);
  const arquivo = path.posix.basename(urlRel);
  if (!arquivo || arquivo.length > 160 || arquivo.includes('..') || arquivo.includes(':')) {
    throw new Error(`Nome do arquivo do artefato inválido: ${arquivo}`);
  }

  const seq = versaoSeq !== undefined ? Number(versaoSeq) : calcularVersaoSeq(versao);
  if (!Number.isSafeInteger(seq) || seq < 1) {
    throw new Error('versao_seq deve ser inteiro >= 1.');
  }
  const agora = publicadoEm !== undefined ? Number(publicadoEm) : Math.floor(Date.now() / 1000);
  const expira = expiraEm !== undefined ? Number(expiraEm) : agora + 30 * 86_400;
  if (expira <= agora || expira - agora > 7_776_000) {
    throw new Error('Janela de validade (expira_em - publicado_em) deve ser > 0 e <= 90 dias (7776000 s).');
  }
  const tam = Number(tamanhoBytes);
  const tamBin = Number(binarioPrincipalBytes);
  if (!Number.isSafeInteger(tam) || tam < 1 || tam > MAX_PACOTE_DOWNLOAD_BYTES) {
    throw new Error(`tamanho_bytes deve estar entre 1 e ${MAX_PACOTE_DOWNLOAD_BYTES}.`);
  }
  if (!Number.isSafeInteger(tamBin) || tamBin < 1 || tamBin > infoAlvo.tetoBinario) {
    throw new Error(`binario_principal_bytes deve estar entre 1 e ${infoAlvo.tetoBinario} para ${alvo}.`);
  }
  for (const rev of chavesRevogadas) {
    if (!HEX16_RE.test(String(rev))) {
      throw new Error(`key_id revogado inválido: ${rev}`);
    }
  }

  return {
    formato_versao: FORMATO_VERSAO_ATUAL,
    produto: PRODUTO_OFICIAL,
    versao,
    versao_seq: seq,
    canal,
    publicado_em: agora,
    expira_em: expira,
    min_versao_upgrade: minVersaoUpgrade,
    contrato_motor_min: 1,
    contrato_motor_max: 1,
    migracao_nucleo_max: Number(migracaoNucleoMax),
    migracao_eventos_max: Number(migracaoEventosMax),
    notas_resumo: notas !== undefined ? String(notas) : `Release ${versao} (${canal}).`,
    chaves_revogadas: chavesRevogadas.map((k) => k.toLowerCase()),
    artefatos: [
      {
        alvo,
        formato: infoAlvo.formato,
        arquivo,
        url_rel: urlRel,
        tamanho_bytes: tam,
        sha256: sha,
        binario_principal_bytes: tamBin,
        papeis_incluidos: ['servico', 'motor'],
      },
    ],
  };
}

export function gerarFeed({
  chaveCaminho,
  versao,
  sha,
  url,
  canal = 'estavel',
  saidaDir,
  alvo = 'linux-x86_64-base',
  notas,
  tamanhoBytes,
  binarioPrincipalBytes,
  publicadoEm,
  expiraEm,
  versaoSeq,
}) {
  if (!chaveCaminho) throw new Error('--chave <caminho.key> é obrigatório.');
  if (!saidaDir) throw new Error('--saida <dir> é obrigatório.');

  const chave = carregarChavePrivadaArquivo(path.resolve(chaveCaminho));
  const manifesto = construirManifesto({
    versao,
    sha256: sha,
    url,
    canal,
    alvo,
    notas,
    tamanhoBytes,
    binarioPrincipalBytes,
    publicadoEm,
    expiraEm,
    versaoSeq,
  });

  const manifestoTexto = `${JSON.stringify(manifesto, null, 2)}\n`;
  const manifestoBytes = Buffer.from(manifestoTexto, 'utf8');
  if (manifestoBytes.length > MAX_MANIFESTO_BYTES) {
    throw new Error(`release-manifest.json excede ${MAX_MANIFESTO_BYTES} bytes.`);
  }
  const { minisig, trustedComment } = assinarManifestoMinisign(manifesto, manifestoBytes, chave);

  const dir = path.resolve(saidaDir);
  fs.mkdirSync(dir, { recursive: true });
  const manifestoPath = path.join(dir, 'release-manifest.json');
  const minisigPath = path.join(dir, 'release-manifest.json.minisig');
  fs.writeFileSync(manifestoPath, manifestoBytes);
  fs.writeFileSync(minisigPath, minisig, 'utf8');

  return {
    manifestoPath,
    minisigPath,
    manifesto,
    manifestoBytes,
    minisig,
    trustedComment,
    keyIdHex: chave.keyIdHex,
  };
}

function parsearArgs(argv) {
  const [subcomando, ...resto] = argv;
  const opts = {};
  for (let i = 0; i < resto.length; i++) {
    const arg = resto[i];
    if (arg === '--help' || arg === '-h') {
      opts.help = true;
      continue;
    }
    if (!arg.startsWith('--')) {
      throw new Error(`Argumento inesperado: ${arg}`);
    }
    const chave = arg.slice(2);
    const val = resto[i + 1];
    if (val === undefined || val.startsWith('--')) {
      throw new Error(`Falta valor para --${chave}`);
    }
    opts[chave] = val;
    i++;
  }
  return { subcomando, opts };
}

function imprimirAjuda() {
  console.log([
    'Uso:',
    '  node scripts/gerar-chaves-minisign-e-feed.mjs gerar-chaves --saida <dir>',
    '  node scripts/gerar-chaves-minisign-e-feed.mjs gerar-feed --chave <caminho.key> --versao <semver> --sha <sha256> --url <url_artefato> [--canal estavel|previa] --saida <dir>',
  ].join('\n'));
}

function main() {
  const { subcomando, opts } = parsearArgs(process.argv.slice(2));
  if (!subcomando || subcomando === '--help' || subcomando === '-h' || opts.help) {
    imprimirAjuda();
    process.exit(0);
  }

  if (subcomando === 'gerar-chaves') {
    if (!opts.saida) {
      throw new Error('Informe --saida <dir>.');
    }
    const res = gerarParDuploMinisign({ saidaDir: opts.saida });
    console.log(`Chaves Minisign (formato legado Ed) geradas em: ${res.caminhos.dir}`);
    console.log(`  - Chave primária (${res.primaria.keyIdHex}): ${res.caminhos.primariaPub} | ${res.caminhos.primariaKey}`);
    console.log(`  - Chave rotação  (${res.rotacao.keyIdHex}): ${res.caminhos.rotacaoPub} | ${res.caminhos.rotacaoKey}`);
    console.log('');
    console.log('AVISO DE SEGURANCA: guarde os arquivos *.key FORA do servidor de produção (cofre offline ou CI).');
    console.log('No servidor, configure apenas as chaves públicas abaixo em servico.toml:');
    console.log('');
    console.log(res.blocoToml);
    return;
  }

  if (subcomando === 'gerar-feed') {
    const res = gerarFeed({
      chaveCaminho: opts.chave,
      versao: opts.versao,
      sha: opts.sha,
      url: opts.url,
      canal: opts.canal || 'estavel',
      saidaDir: opts.saida,
      alvo: opts.alvo || 'linux-x86_64-base',
      notas: opts.notas,
      tamanhoBytes: opts['tamanho-bytes'],
      binarioPrincipalBytes: opts['binario-bytes'],
      versaoSeq: opts['versao-seq'],
    });
    console.log(`Feed assinado gerado com sucesso (key_id=${res.keyIdHex}):`);
    console.log(`  - Manifesto:  ${res.manifestoPath}`);
    console.log(`  - Assinatura: ${res.minisigPath}`);
    console.log(`  - Versão:     ${res.manifesto.versao} (versao_seq=${res.manifesto.versao_seq}, canal=${res.manifesto.canal})`);
    console.log(`  - Trusted:    ${res.trustedComment}`);
    return;
  }

  throw new Error(`Subcomando desconhecido: ${subcomando}`);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  try {
    main();
  } catch (err) {
    console.error(`Erro: ${err instanceof Error ? err.message : String(err)}`);
    process.exit(1);
  }
}
