#!/usr/bin/env node
// Empacotador reproduzível da extensão CorpPane Chrome para a Chrome Web Store (MV3).
//
// Por que este script vive em `scripts/` (e não dentro de `extensao/`):
// `crates/servico/build.rs` embute todos os arquivos de `extensao/` no executável Rust
// e no `pacote.zip` servido localmente; manter a ferramenta em `scripts/` evita vazar
// código Node para o pacote da extensão e preserva a suíte `manifesto-e-higiene.test.mjs`.
//
// Uso:
//   node scripts/empacotar-extensao-cws.mjs [--origem <dir>] [--saida <arquivo.zip>] [--json]

import { createHash } from 'node:crypto';
import { lstatSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateRawSync, inflateRawSync } from 'node:zlib';

const MAX_ARQS = 256;
const MAX_ARQ_BYTES = 4 * 1024 * 1024;
const CAMPOS_PROIBIDOS_CWS = ['key', 'update_url'];
const ASSINATURA_PNG = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];

// Data/hora DOS fixa (1980-01-01 00:00:00) para ZIP 100% determinístico entre execuções.
const DOS_TIME_FIXO = 0x0000;
const DOS_DATE_FIXO = 0x0021;

const TABELA_CRC32 = (() => {
  const t = new Uint32Array(256);
  for (let i = 0; i < 256; i += 1) {
    let c = i;
    for (let k = 0; k < 8; k += 1) {
      c = (c & 1) !== 0 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    }
    t[i] = c >>> 0;
  }
  return t;
})();

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i += 1) {
    c = TABELA_CRC32[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function criarZipDeterministico(entradas) {
  const partesLocais = [];
  const partesCentrais = [];
  let offset = 0;

  for (const { nome, dados } of entradas) {
    const nomeBuf = Buffer.from(nome, 'utf8');
    const crc = crc32(dados);
    const comprimido = deflateRawSync(dados, { level: 9 });
    const usarDeflate = comprimido.length < dados.length;
    const metodo = usarDeflate ? 8 : 0;
    const corpo = usarDeflate ? comprimido : dados;
    const flags = 0x0800; // UTF-8 nos nomes

    // Local File Header (30 bytes + nome)
    const lfh = Buffer.alloc(30);
    lfh.writeUInt32LE(0x04034b50, 0);
    lfh.writeUInt16LE(20, 4);
    lfh.writeUInt16LE(flags, 6);
    lfh.writeUInt16LE(metodo, 8);
    lfh.writeUInt16LE(DOS_TIME_FIXO, 10);
    lfh.writeUInt16LE(DOS_DATE_FIXO, 12);
    lfh.writeUInt32LE(crc, 14);
    lfh.writeUInt32LE(corpo.length, 18);
    lfh.writeUInt32LE(dados.length, 22);
    lfh.writeUInt16LE(nomeBuf.length, 26);
    lfh.writeUInt16LE(0, 28);

    partesLocais.push(lfh, nomeBuf, corpo);

    // Central Directory Header (46 bytes + nome)
    const cdh = Buffer.alloc(46);
    cdh.writeUInt32LE(0x02014b50, 0);
    cdh.writeUInt16LE((3 << 8) | 20, 4); // Unix, ZIP 2.0
    cdh.writeUInt16LE(20, 6);
    cdh.writeUInt16LE(flags, 8);
    cdh.writeUInt16LE(metodo, 10);
    cdh.writeUInt16LE(DOS_TIME_FIXO, 12);
    cdh.writeUInt16LE(DOS_DATE_FIXO, 14);
    cdh.writeUInt32LE(crc, 16);
    cdh.writeUInt32LE(corpo.length, 20);
    cdh.writeUInt32LE(dados.length, 24);
    cdh.writeUInt16LE(nomeBuf.length, 28);
    cdh.writeUInt16LE(0, 30);
    cdh.writeUInt16LE(0, 32);
    cdh.writeUInt16LE(0, 34);
    cdh.writeUInt16LE(0, 36);
    cdh.writeUInt32LE((0o100644 << 16) >>> 0, 38);
    cdh.writeUInt32LE(offset, 42);

    partesCentrais.push(cdh, nomeBuf);
    offset += lfh.length + nomeBuf.length + corpo.length;
  }

  const tamanhoCentral = partesCentrais.reduce((acc, b) => acc + b.length, 0);
  const eocd = Buffer.alloc(22);
  eocd.writeUInt32LE(0x06054b50, 0);
  eocd.writeUInt16LE(0, 4);
  eocd.writeUInt16LE(0, 6);
  eocd.writeUInt16LE(entradas.length, 8);
  eocd.writeUInt16LE(entradas.length, 10);
  eocd.writeUInt32LE(tamanhoCentral, 12);
  eocd.writeUInt32LE(offset, 16);
  eocd.writeUInt16LE(0, 20);

  return Buffer.concat([...partesLocais, ...partesCentrais, eocd]);
}

export function lerEntradasZip(buf) {
  let eocdPos = -1;
  const limiteInferior = Math.max(0, buf.length - 65557);
  for (let i = buf.length - 22; i >= limiteInferior; i -= 1) {
    if (buf.readUInt32LE(i) === 0x06054b50) {
      eocdPos = i;
      break;
    }
  }
  if (eocdPos < 0) {
    throw new Error('ZIP inválido: assinatura EOCD ausente.');
  }

  const totalEntradas = buf.readUInt16LE(eocdPos + 10);
  const tamanhoCentral = buf.readUInt32LE(eocdPos + 12);
  const inicioCentral = buf.readUInt32LE(eocdPos + 16);
  if (inicioCentral + tamanhoCentral > eocdPos) {
    throw new Error('ZIP inválido: Central Directory fora dos limites.');
  }

  const mapa = new Map();
  let pos = inicioCentral;
  for (let i = 0; i < totalEntradas; i += 1) {
    if (buf.readUInt32LE(pos) !== 0x02014b50) {
      throw new Error(`ZIP inválido: assinatura Central Directory ausente na entrada ${i}.`);
    }
    const metodo = buf.readUInt16LE(pos + 10);
    const crcEsperado = buf.readUInt32LE(pos + 16);
    const tamComprimido = buf.readUInt32LE(pos + 20);
    const tamOriginal = buf.readUInt32LE(pos + 24);
    const tamNome = buf.readUInt16LE(pos + 28);
    const tamExtra = buf.readUInt16LE(pos + 30);
    const tamComent = buf.readUInt16LE(pos + 32);
    const offsetLocal = buf.readUInt32LE(pos + 42);
    const nome = buf.subarray(pos + 46, pos + 46 + tamNome).toString('utf8');
    pos += 46 + tamNome + tamExtra + tamComent;

    if (buf.readUInt32LE(offsetLocal) !== 0x04034b50) {
      throw new Error(`ZIP inválido: Local File Header inválido para ${nome}.`);
    }
    const tamNomeLocal = buf.readUInt16LE(offsetLocal + 26);
    const tamExtraLocal = buf.readUInt16LE(offsetLocal + 28);
    const inicioDados = offsetLocal + 30 + tamNomeLocal + tamExtraLocal;
    const fatia = buf.subarray(inicioDados, inicioDados + tamComprimido);

    let dados;
    if (metodo === 0) {
      dados = Buffer.from(fatia);
    } else if (metodo === 8) {
      dados = inflateRawSync(fatia);
    } else {
      throw new Error(`ZIP inválido: método de compressão não suportado (${metodo}) em ${nome}.`);
    }

    if (dados.length !== tamOriginal) {
      throw new Error(`ZIP corrompido: tamanho divergente em ${nome} (${dados.length} != ${tamOriginal}).`);
    }
    if (crc32(dados) !== crcEsperado) {
      throw new Error(`ZIP corrompido: CRC-32 inválido em ${nome}.`);
    }
    if (mapa.has(nome)) {
      throw new Error(`ZIP inválido: entrada duplicada ${nome}.`);
    }
    mapa.set(nome, dados);
  }
  return mapa;
}

function percorrerOrigem(raiz, dir, saida = []) {
  const nomes = readdirSync(dir).sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
  for (const nome of nomes) {
    const caminho = join(dir, nome);
    const st = lstatSync(caminho);
    if (st.isSymbolicLink()) {
      throw new Error(`Link simbólico proibido na pasta da extensão: ${relative(raiz, caminho)}`);
    }
    if (nome.startsWith('.') || nome.endsWith('~') || nome.endsWith('.tmp')) {
      throw new Error(`Arquivo oculto ou temporário proibido na pasta da extensão: ${relative(raiz, caminho)}`);
    }
    if (st.isDirectory()) {
      percorrerOrigem(raiz, caminho, saida);
    } else if (st.isFile()) {
      if (st.size > MAX_ARQ_BYTES) {
        throw new Error(`Arquivo excede ${MAX_ARQ_BYTES} bytes: ${relative(raiz, caminho)}`);
      }
      const rel = relative(raiz, caminho).replaceAll('\\', '/');
      saida.push({ rel, caminho });
    }
  }
  return saida;
}

function coletarReferenciasManifest(manifest) {
  const refs = new Set();
  const adicionar = (valor) => {
    if (typeof valor === 'string' && valor.trim()) {
      refs.add(valor.replace(/^\.?\//, ''));
    }
  };

  adicionar(manifest.background?.service_worker);
  adicionar(manifest.side_panel?.default_path);
  adicionar(manifest.action?.default_popup);
  adicionar(manifest.options_page);
  adicionar(manifest.options_ui?.page);

  for (const mapa of [manifest.icons, manifest.action?.default_icon]) {
    if (mapa && typeof mapa === 'object') {
      for (const caminho of Object.values(mapa)) {
        adicionar(caminho);
      }
    }
  }

  if (Array.isArray(manifest.content_scripts)) {
    for (const cs of manifest.content_scripts) {
      for (const js of cs.js ?? []) adicionar(js);
      for (const css of cs.css ?? []) adicionar(css);
    }
  }

  if (Array.isArray(manifest.web_accessible_resources)) {
    for (const war of manifest.web_accessible_resources) {
      for (const res of war.resources ?? []) {
        if (typeof res === 'string' && !res.includes('*')) adicionar(res);
      }
    }
  }

  return [...refs].sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
}

export function validarZipCws(caminhoZip) {
  const zipBuf = readFileSync(caminhoZip);
  const entradas = lerEntradasZip(zipBuf);

  if (entradas.size === 0 || entradas.size > MAX_ARQS) {
    throw new Error(`Quantidade de arquivos no ZIP fora da faixa (1..${MAX_ARQS}): ${entradas.size}`);
  }

  for (const nome of entradas.keys()) {
    if (nome.startsWith('/') || nome.includes('..') || nome.includes('\\')) {
      throw new Error(`Caminho inseguro no ZIP: ${nome}`);
    }
    if (nome.split('/').some((seg) => seg.startsWith('.'))) {
      throw new Error(`Entrada oculta proibida no ZIP: ${nome}`);
    }
  }

  const manifestoBuf = entradas.get('manifest.json');
  if (!manifestoBuf) {
    throw new Error('ZIP sem manifest.json na raiz.');
  }

  const manifestoTexto = manifestoBuf.toString('utf8');
  const manifest = JSON.parse(manifestoTexto);

  if (manifest.manifest_version !== 3) {
    throw new Error(`manifest_version esperado 3, obtido: ${manifest.manifest_version}`);
  }
  if (typeof manifest.version !== 'string' || !/^\d+(?:\.\d+){0,3}$/.test(manifest.version)) {
    throw new Error(`Versão inválida no manifest.json do ZIP: ${manifest.version}`);
  }
  for (const campo of CAMPOS_PROIBIDOS_CWS) {
    if (Object.prototype.hasOwnProperty.call(manifest, campo)) {
      throw new Error(`Campo proibido na Chrome Web Store presente no manifest.json do ZIP: "${campo}"`);
    }
  }

  const referencias = coletarReferenciasManifest(manifest);
  const ausentes = referencias.filter((ref) => !entradas.has(ref));
  if (ausentes.length > 0) {
    throw new Error(`Arquivos declarados no manifest.json ausentes no ZIP: ${ausentes.join(', ')}`);
  }

  for (const mapa of [manifest.icons, manifest.action?.default_icon]) {
    if (!mapa || typeof mapa !== 'object') continue;
    for (const rel of Object.values(mapa)) {
      const limpo = String(rel).replace(/^\.?\//, '');
      const png = entradas.get(limpo);
      if (!png || png.length < 8 || !ASSINATURA_PNG.every((b, idx) => png[idx] === b)) {
        throw new Error(`Ícone declarado não é PNG válido no ZIP: ${limpo}`);
      }
    }
  }

  const arquivos = [...entradas.entries()]
    .map(([nome, dados]) => ({ nome, bytes: dados.length }))
    .sort((a, b) => (a.nome < b.nome ? -1 : a.nome > b.nome ? 1 : 0));

  return {
    versao: manifest.version,
    nome: manifest.name,
    caminho: resolve(caminhoZip),
    tamanho_bytes: zipBuf.length,
    sha256: createHash('sha256').update(zipBuf).digest('hex'),
    sem_key: !Object.prototype.hasOwnProperty.call(manifest, 'key'),
    sem_update_url: !Object.prototype.hasOwnProperty.call(manifest, 'update_url'),
    permissoes: manifest.permissions ?? [],
    content_scripts: manifest.content_scripts ?? [],
    referencias_verificadas: referencias,
    total_arquivos: arquivos.length,
    arquivos,
  };
}

export function empacotarCws({ origem, saida }) {
  const dirOrigem = resolve(origem);
  const manifestoOrigemPath = join(dirOrigem, 'manifest.json');
  const manifestoBruto = readFileSync(manifestoOrigemPath, 'utf8');
  const manifestObj = JSON.parse(manifestoBruto);

  if (manifestObj.manifest_version !== 3) {
    throw new Error(`manifest_version esperado 3 em ${manifestoOrigemPath}`);
  }
  if (typeof manifestObj.version !== 'string' || !/^\d+(?:\.\d+){0,3}$/.test(manifestObj.version)) {
    throw new Error(`Versão inválida em ${manifestoOrigemPath}: ${manifestObj.version}`);
  }

  const camposRemovidos = [];
  const manifestCws = {};
  for (const [k, v] of Object.entries(manifestObj)) {
    if (CAMPOS_PROIBIDOS_CWS.includes(k)) {
      camposRemovidos.push(k);
      continue;
    }
    manifestCws[k] = v;
  }
  const manifestCwsBuf = Buffer.from(`${JSON.stringify(manifestCws, null, 2)}\n`, 'utf8');

  const encontrados = percorrerOrigem(dirOrigem, dirOrigem);
  encontrados.sort((a, b) => (a.rel < b.rel ? -1 : a.rel > b.rel ? 1 : 0));
  if (encontrados.length === 0 || encontrados.length > MAX_ARQS) {
    throw new Error(`Quantidade de arquivos fora do teto (1..${MAX_ARQS}): ${encontrados.length}`);
  }

  const entradas = encontrados.map(({ rel, caminho }) => ({
    nome: rel,
    dados: rel === 'manifest.json' ? manifestCwsBuf : readFileSync(caminho),
  }));

  const caminhoSaida = resolve(saida);
  mkdirSync(dirname(caminhoSaida), { recursive: true });
  const zipBuf = criarZipDeterministico(entradas);
  writeFileSync(caminhoSaida, zipBuf);

  const validacao = validarZipCws(caminhoSaida);
  return {
    ...validacao,
    origem: dirOrigem,
    campos_removidos: camposRemovidos,
  };
}

function parseArgs(argv, raizRepo) {
  let origem = join(raizRepo, 'extensao');
  let saida = '';
  let formatoJson = false;

  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === '--origem') {
      origem = argv[++i] ?? '';
    } else if (arg === '--saida') {
      saida = argv[++i] ?? '';
    } else if (arg === '--json') {
      formatoJson = true;
    } else if (arg === '-h' || arg === '--help') {
      process.stdout.write(
        'Uso: node scripts/empacotar-extensao-cws.mjs [--origem <dir>] [--saida <arquivo.zip>] [--json]\n',
      );
      process.exit(0);
    } else {
      throw new Error(`Argumento desconhecido: ${arg}`);
    }
  }

  if (!saida) {
    const m = JSON.parse(readFileSync(join(resolve(origem), 'manifest.json'), 'utf8'));
    saida = join(raizRepo, 'dist', `corppane-chrome-v${m.version}-cws.zip`);
  }
  return { origem, saida, formatoJson };
}

const ehPrincipal =
  process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (ehPrincipal) {
  const raizRepo = resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const { origem, saida, formatoJson } = parseArgs(process.argv.slice(2), raizRepo);
  const res = empacotarCws({ origem, saida });

  if (formatoJson) {
    process.stdout.write(`${JSON.stringify(res, null, 2)}\n`);
  } else {
    process.stdout.write(`Pacote CWS validado: ${res.nome} v${res.versao}\n`);
    process.stdout.write(`Arquivo: ${res.caminho}\n`);
    process.stdout.write(`Tamanho: ${res.tamanho_bytes} bytes\n`);
    process.stdout.write(`SHA-256: ${res.sha256}\n`);
    process.stdout.write(`Campos removidos do manifest: ${res.campos_removidos.join(', ') || '(nenhum)'}\n`);
    process.stdout.write(`Validação CWS: sem_key=${res.sem_key}, sem_update_url=${res.sem_update_url}\n`);
    process.stdout.write(`Referências do manifest conferidas (${res.referencias_verificadas.length}): ${res.referencias_verificadas.join(', ')}\n`);
    process.stdout.write(`Arquivos no ZIP (${res.total_arquivos}):\n`);
    for (const a of res.arquivos) {
      process.stdout.write(`  - ${a.nome} (${a.bytes} B)\n`);
    }
  }
}
