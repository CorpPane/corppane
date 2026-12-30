#!/usr/bin/env node
// Receita versionada de build e testes Rust do CorpPane no PC desktop (via `orq_desktop`).
//
// Por que existe:
// - Evita compilar/testar Rust na VPS (onde o hipervisor rouba 9–12% de CPU em média e até 41% nos picos).
// - Gera comandos 100% compatíveis com o `cmd.exe /d /s /c` do conector Windows: ZERO aspas duplas,
//   abaixo do limite de 8.191 chars por linha de comando, e sem risco de o `echo` comer dígitos antes de `>>`.
// - Monta o código em `/r` (Linux nativo dentro do contêiner, caminho curto para não estourar `SUN_LEN`),
//   usa volume de target isolado por worktree (`nck-tgt-<slug>:/t`, `CARGO_TARGET_DIR=/t`) e volume
//   compartilhado de registry (`corppane-cargo-registry` ou `--registry-vol`).
// - Suporta três transportes:
//   1. `ponte`: gera tarball completo na pasta de entradas da ponte (`--pasta-entradas`) para envio via
//      `orq_desktop` (`entradas` / `arquivos enviar`) + retorno de log/artefatos em `saidas`.
//   2. `git`: usa um commit/ref já presente em `origin` (`git fetch` + checkout read-only em `/r`).
//   3. `delta`: combina commit base em `origin/main` no PC com um `delta.tar.gz` das alterações locais
//      da VPS (verificado por SHA-256) — funciona sem push nem permissão direta na pasta da ponte.
//
// Uso:
//   node scripts/pc-build.mjs plano --modo test -- -p nucleo-regras --lib
//   node scripts/pc-build.mjs plano --modo check --json
//   node scripts/pc-build.mjs plano --modo clippy -- -p servico --all-targets
//   node scripts/pc-build.mjs plano --modo release -- --bin servico --bin motor
//   node scripts/pc-build.mjs empacotar --saida /tmp/nck-src.tar.gz
//   node scripts/pc-build.mjs limpar --slug meu-wt [--apagar-volume]
//
// Zero dependências externas (Node.js 22+, git, tar, gzip).

import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import {
  accessSync,
  constants as fsConstants,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { basename, dirname, isAbsolute, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ESTE_ARQUIVO = fileURLToPath(import.meta.url);
const RAIZ_SCRIPT = resolve(dirname(ESTE_ARQUIVO), "..");

export const IMAGEM_CI_PADRAO = "corppane-ci-local:1.99";
export const IMAGEM_UBUNTU24 = "corppane-builder:ubuntu24-rust199";
export const REGISTRY_VOL_PADRAO = "corppane-cargo-registry";
export const NO_PADRAO = "principal1";
export const CPUS_PADRAO = "8";
export const MEMORY_PADRAO = "9g";
export const JOBS_PADRAO = 8;
export const TIMEOUT_SEG_PADRAO = 300;
export const PC_WORK_PADRAO = "C:\\wt";
export const PC_REPO_PADRAO = "projetos\\orquestrador-nucleo";
export const TRAVA_PC_PADRAO = "C:\\wt\\_vez\\dono.txt";
export const MAX_CMD_CHARS = 7000;
export const LINHA_B64_CERTUTIL = 76;
export const LINHA_B64_DELTA = 1500;

export const MODOS_VALIDOS = Object.freeze([
  "test",
  "check",
  "clippy",
  "fmt",
  "build",
  "release",
  "cargo",
  "info",
]);

const TRANSPORTES_VALIDOS = Object.freeze(["auto", "ponte", "delta", "git"]);
const RE_SLUG = /^[a-z0-9][a-z0-9-]{0,23}$/;
const RE_VOL = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/;
const RE_IMAGEM = /^[a-zA-Z0-9][a-zA-Z0-9._:/@-]{0,160}$/;
const RE_CARGO_ARG_SEGURO = /^[A-Za-z0-9_./:=+,-]+$/;
const RE_CAMINHO_WIN_SEGURO = /^[A-Za-z0-9_.:\\-]+$/;
const RE_CPUS = /^(?:[1-9]\d*(?:\.\d+)?|0\.[1-9]\d*)$/;
const RE_MEMORY = /^[1-9]\d*[bkmgBKMG]$/;
const RE_ASSINATURA_TRAVA = /^[A-Za-z0-9:._-]+$/;
const RE_CMD_PERIGOSO = /["\r\n]/;

export function sanitizarSlug(cru) {
  const limpo = String(cru || "")
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 20)
    .replace(/-+$/g, "");
  return limpo || "worktree";
}

export function cargoHomeDaImagem(imagem, override = "") {
  if (override) {
    if (!/^\/[A-Za-z0-9_./-]+$/.test(override)) {
      throw new Error(`--cargo-home inválido: ${override}`);
    }
    return override.replace(/\/+$/, "");
  }
  if (/corppane-builder/i.test(imagem)) return "/opt/cargo";
  return "/usr/local/cargo";
}

export function validarArgCmd(valor, rotulo) {
  const texto = String(valor ?? "");
  if (!texto) throw new Error(`${rotulo} não pode ser vazio.`);
  if (!RE_CARGO_ARG_SEGURO.test(texto)) {
    throw new Error(
      `${rotulo} contém caractere não permitido em comando sem aspas do cmd.exe: ${JSON.stringify(texto)}`,
    );
  }
  return texto;
}

export function validarCaminhoWin(valor, rotulo) {
  const texto = String(valor ?? "").replace(/\//g, "\\").replace(/\\+$/, "");
  if (!texto || !RE_CAMINHO_WIN_SEGURO.test(texto) || texto.includes("..")) {
    throw new Error(`${rotulo} inválido para cmd.exe sem aspas: ${JSON.stringify(valor)}`);
  }
  return texto;
}

export function validarCpus(valor, rotulo = "--cpus") {
  const texto = String(valor ?? "").trim();
  const num = Number(texto);
  if (!RE_CPUS.test(texto) || !Number.isFinite(num) || num <= 0 || num > 64) {
    throw new Error(`${rotulo} inválido (use número entre 0.1 e 64): ${valor}`);
  }
  return texto;
}

export function validarMemory(valor, rotulo = "--memory") {
  const texto = String(valor ?? "").trim();
  if (!RE_MEMORY.test(texto)) {
    throw new Error(`${rotulo} inválido (use valor Docker como 9g ou 8192m): ${valor}`);
  }
  return texto;
}

export function validarTravaWin(valor, rotulo = "--trava") {
  const caminho = validarCaminhoWin(valor, rotulo);
  const idx = caminho.lastIndexOf("\\");
  if (idx <= 0 || idx === caminho.length - 1) {
    throw new Error(`${rotulo} deve informar pasta e arquivo (ex.: ${TRAVA_PC_PADRAO}): ${JSON.stringify(valor)}`);
  }
  return {
    arquivo: caminho,
    pasta: caminho.slice(0, idx),
  };
}

export function resolverLimitesBuild({ cpus: cpusArg, memory: memoryArg, jobs: jobsArg } = {}) {
  const cpus = validarCpus(cpusArg ?? CPUS_PADRAO, "--cpus");
  const cpusNum = Number(cpus);
  const memory = validarMemory(memoryArg ?? MEMORY_PADRAO, "--memory");
  const maxJobsParaCpus = Math.max(1, Math.min(32, Math.ceil(cpusNum)));

  let jobs;
  if (jobsArg === undefined || jobsArg === null || jobsArg === "") {
    jobs = Math.max(1, Math.min(32, Math.floor(cpusNum)));
  } else {
    const jobsTexto = String(jobsArg).trim();
    if (!/^[1-9]\d*$/.test(jobsTexto)) {
      throw new Error(`--jobs inválido (use 1..32): ${jobsArg}`);
    }
    jobs = Number.parseInt(jobsTexto, 10);
    if (!Number.isInteger(jobs) || jobs < 1 || jobs > 32) {
      throw new Error(`--jobs inválido (use 1..32): ${jobsArg}`);
    }
    if (jobs > maxJobsParaCpus) {
      throw new Error(`--jobs (${jobs}) não pode exceder --cpus (${cpus}); informe --cpus maior ou reduza --jobs.`);
    }
  }
  return { cpus, memory, jobs };
}

export function montarComandoComTrava({
  passosPrep = [],
  dockerCmd,
  travaArq = TRAVA_PC_PADRAO,
  assinaturaTrava,
  imagensConcorrentes = [IMAGEM_UBUNTU24, IMAGEM_CI_PADRAO],
  rotulo = "execucao docker com trava",
}) {
  const trava = validarTravaWin(travaArq, "--trava");
  const assinatura = String(assinaturaTrava ?? "").trim();
  if (!assinatura || !RE_ASSINATURA_TRAVA.test(assinatura)) {
    throw new Error(`assinaturaTrava inválida para cmd.exe sem aspas: ${JSON.stringify(assinaturaTrava)}`);
  }
  const imagens = [...new Set(imagensConcorrentes.filter(Boolean))];
  if (imagens.length === 0) {
    throw new Error("imagensConcorrentes não pode ser vazio.");
  }
  for (const img of imagens) {
    if (!RE_IMAGEM.test(img)) {
      throw new Error(`imagem concorrente inválida: ${img}`);
    }
  }

  const checarTrava = `(if exist ${trava.arquivo} (echo ERRO: build bloqueado - trava ocupada em ${trava.arquivo} & type ${trava.arquivo} & exit /b 1))`;
  const checarDocker = "docker info >nul";
  const filtrosPs = imagens.map((img) => `--filter ancestor=${img}`).join(" ");
  const checarContainers = `(docker ps ${filtrosPs} --format {{.ID}}:{{.Names}}:{{.Image}} | findstr . && (echo ERRO: build bloqueado - container Docker de build ja ativo & exit /b 1) || ver >nul)`;
  const adquirirTrava = `(if not exist ${trava.pasta} mkdir ${trava.pasta}) && ${checarTrava} && (>${trava.arquivo} echo:${assinatura})`;
  const liberarSeDono = `findstr /l /c:${assinatura} ${trava.arquivo} >nul && del /f /q ${trava.arquivo} 2>nul`;
  const executarComLiberacao = `(${dockerCmd} && ((${liberarSeDono}) & ver >nul) || ((${liberarSeDono}) & exit /b 1))`;

  const cmd = [
    checarTrava,
    checarDocker,
    checarContainers,
    ...passosPrep,
    adquirirTrava,
    executarComLiberacao,
  ].join(" && ");
  return garantirComandoCmdSeguro(cmd, rotulo);
}

export function garantirComandoCmdSeguro(cmd, rotulo = "comando") {
  if (RE_CMD_PERIGOSO.test(cmd)) {
    throw new Error(`${rotulo} contém aspas duplas ou quebra de linha (proibido no conector cmd.exe).`);
  }
  if (cmd.length > MAX_CMD_CHARS) {
    throw new Error(`${rotulo} excedeu o teto seguro de ${MAX_CMD_CHARS} chars (${cmd.length}).`);
  }
  return cmd;
}

function sha256Buffer(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function sha256Arquivo(caminho) {
  return sha256Buffer(readFileSync(caminho));
}

function git(repo, args, opcoes = {}) {
  return execFileSync("git", ["-C", repo, ...args], {
    encoding: "utf8",
    maxBuffer: 64 * 1024 * 1024,
    ...opcoes,
  });
}

function detectarRaizGit(repoArg) {
  const base = resolve(repoArg || process.cwd());
  try {
    return git(base, ["rev-parse", "--show-toplevel"]).trim();
  } catch {
    return RAIZ_SCRIPT;
  }
}

function pastaGravavel(dir) {
  if (!dir) return false;
  try {
    accessSync(dir, fsConstants.W_OK | fsConstants.X_OK);
    return statSync(dir).isDirectory();
  } catch {
    return false;
  }
}

function listarArquivosWorktree(repo) {
  const raw = git(repo, ["ls-files", "-z", "--cached", "--others", "--exclude-standard"]);
  return raw
    .split("\0")
    .filter(Boolean)
    .filter((rel) => {
      if (rel === ".git" || rel.startsWith(".git/")) return false;
      if (rel === "target" || rel.startsWith("target/")) return false;
      if (rel === "node_modules" || rel.startsWith("node_modules/")) return false;
      return existsSync(join(repo, rel));
    });
}

export function empacotarWorktree(repo, destinoTgz) {
  const arquivos = listarArquivosWorktree(repo);
  if (arquivos.length === 0) {
    throw new Error(`Nenhum arquivo versionado/ativo encontrado em ${repo}.`);
  }
  const tmpLista = mkdtempSync(join(tmpdir(), "pc-build-pkg-"));
  const arqLista = join(tmpLista, "files.nul");
  try {
    writeFileSync(arqLista, `${arquivos.join("\0")}\0`);
    execFileSync("tar", ["-C", repo, "--null", "-T", arqLista, "-czf", destinoTgz], {
      stdio: ["ignore", "pipe", "pipe"],
      maxBuffer: 32 * 1024 * 1024,
    });
  } finally {
    rmSync(tmpLista, { recursive: true, force: true });
  }
  const st = statSync(destinoTgz);
  return {
    caminho: destinoTgz,
    arquivos: arquivos.length,
    bytes: st.size,
    sha256: sha256Arquivo(destinoTgz),
  };
}

function coletarDeltaDesdeBase(repo, baseCommit) {
  const diffRaw = git(repo, ["diff", "--name-status", "-z", baseCommit]);
  const tokens = diffRaw.split("\0");
  const modificados = new Set();
  const deletados = new Set();

  for (let i = 0; i < tokens.length; ) {
    const status = tokens[i++];
    if (!status) break;
    const cod = status[0];
    if (cod === "R" || cod === "C") {
      const antigo = tokens[i++];
      const novo = tokens[i++];
      if (cod === "R" && antigo) deletados.add(antigo);
      if (novo) modificados.add(novo);
    } else if (cod === "D") {
      const cam = tokens[i++];
      if (cam) deletados.add(cam);
    } else {
      const cam = tokens[i++];
      if (cam) modificados.add(cam);
    }
  }

  const untrackedRaw = git(repo, ["ls-files", "-z", "--others", "--exclude-standard"]);
  for (const rel of untrackedRaw.split("\0").filter(Boolean)) {
    if (rel === "target" || rel.startsWith("target/")) continue;
    if (rel === "node_modules" || rel.startsWith("node_modules/")) continue;
    modificados.add(rel);
  }

  // Se um caminho foi recriado como untracked, não deve constar em deletados.
  for (const rel of modificados) {
    deletados.delete(rel);
  }

  const listaMod = [...modificados].filter((rel) => existsSync(join(repo, rel))).sort();
  const listaDel = [...deletados].sort();
  return { modificados: listaMod, deletados: listaDel };
}

function empacotarDelta(repo, modificados, deletados) {
  if (modificados.length === 0 && deletados.length === 0) {
    return { vazio: true, bytes: 0, sha256: "", base64: "" };
  }
  const tmpDir = mkdtempSync(join(tmpdir(), "pc-build-delta-"));
  const deltaTgz = join(tmpDir, "delta.tar.gz");
  const listaArq = join(tmpDir, "files.nul");
  const delArq = join(tmpDir, ".pc-build-deletados.txt");
  try {
    const tarArgs = ["-czf", deltaTgz];
    if (modificados.length > 0) {
      writeFileSync(listaArq, `${modificados.join("\0")}\0`);
      tarArgs.push("-C", repo, "--null", "-T", listaArq);
    }
    if (deletados.length > 0) {
      writeFileSync(delArq, `${deletados.join("\n")}\n`, "utf8");
      tarArgs.push("-C", tmpDir, ".pc-build-deletados.txt");
    }
    execFileSync("tar", tarArgs, { stdio: ["ignore", "pipe", "pipe"] });
    const buf = readFileSync(deltaTgz);
    return {
      vazio: false,
      bytes: buf.length,
      sha256: sha256Buffer(buf),
      base64: buf.toString("base64"),
    };
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
}

export function montarPassosEscritaB64(prefixoCaminhoWin, b64, tituloBase, opcoes = {}) {
  const { tamanhoLinha = LINHA_B64_CERTUTIL, pcInDir = "", pcOutDir = "" } = opcoes;
  const linhas = [];
  for (let i = 0; i < b64.length; i += tamanhoLinha) {
    linhas.push(b64.slice(i, i + tamanhoLinha));
  }

  // Cada passo grava seu próprio arquivo numerado (<prefixo>.001.b64, .002.b64, ...),
  // permitindo despachar todos os passos leves em paralelo sem corrida de escrita.
  const passos = [];
  let idxParte = 1;
  let partes = [];
  let tamanhoAtual = 0;

  const arquivoParte = (n) => `${prefixoCaminhoWin}.${String(n).padStart(3, "0")}.b64`;
  const initDirCmd = () => {
    const segs = [];
    // Parênteses obrigatórios no cmd.exe: sem eles, `if not exist A cmd1 & cmd2`
    // agrupa todo o resto da linha dentro do bloco do `if` e pula os `echo` quando a pasta já existe.
    if (pcInDir) segs.push(`(if not exist ${pcInDir} mkdir ${pcInDir})`);
    if (pcOutDir) segs.push(`(if not exist ${pcOutDir} mkdir ${pcOutDir})`);
    return segs.length > 0 ? `${segs.join(" & ")} & ` : "";
  };

  const fecharPasso = () => {
    if (partes.length === 0) return;
    const cmd = `${initDirCmd()}${partes.join(" & ")}`;
    garantirComandoCmdSeguro(cmd, tituloBase);
    passos.push({
      titulo: `${tituloBase} (${idxParte})`,
      categoria: "leve",
      paralelizavel: true,
      timeoutSeg: 60,
      esperarSeg: 30,
      comando: cmd,
    });
    idxParte += 1;
    partes = [];
    tamanhoAtual = 0;
  };

  const folgaInit = initDirCmd().length;
  for (const linha of linhas) {
    const arq = arquivoParte(idxParte);
    // Redirecionamento ANTES de `echo:` — evita que dígito final (0..9) vire fd (`2>>`)
    // e evita que linhas começando em `/`, `+`, `=`, `on` ou `off` sejam interpretadas pelo `echo`.
    const opRedir = partes.length === 0 ? ">" : ">>";
    const seg = `${opRedir}${arq} echo:${linha}`;
    const custo = (partes.length > 0 ? 3 : folgaInit) + seg.length;
    if (partes.length > 0 && tamanhoAtual + custo > MAX_CMD_CHARS - 250) {
      fecharPasso();
      const arqNovo = arquivoParte(idxParte);
      const segNovo = `>${arqNovo} echo:${linha}`;
      partes.push(segNovo);
      tamanhoAtual = folgaInit + segNovo.length;
    } else {
      partes.push(seg);
      tamanhoAtual += custo;
    }
  }
  fecharPasso();

  return passos;
}

export function montarCopyPartesB64(prefixoCaminhoWin, totalPartes, destinoWin) {
  const lista = [];
  for (let i = 1; i <= totalPartes; i += 1) {
    lista.push(`${prefixoCaminhoWin}.${String(i).padStart(3, "0")}.b64`);
  }
  return `copy /b ${lista.join("+")} ${destinoWin} >nul`;
}

function resolverMountGitWin(pcRepoWin) {
  if (/^[A-Za-z]:\\/.test(pcRepoWin)) {
    return `${pcRepoWin}\\.git`;
  }
  return `%CD%\\${pcRepoWin}\\.git`;
}

export function montarPlano(opts) {
  const repo = detectarRaizGit(opts.repo);
  const head = git(repo, ["rev-parse", "--short=8", "HEAD"]).trim();
  const branch = git(repo, ["rev-parse", "--abbrev-ref", "HEAD"]).trim();
  const slug = sanitizarSlug(opts.slug || basename(repo) || branch);
  if (!RE_SLUG.test(slug)) {
    throw new Error(`--slug inválido após sanitização: ${slug}`);
  }

  const modo = opts.modo || "test";
  if (!MODOS_VALIDOS.includes(modo)) {
    throw new Error(`--modo inválido: ${modo}. Use: ${MODOS_VALIDOS.join(", ")}`);
  }

  const imagem = opts.ubuntu24 ? IMAGEM_UBUNTU24 : opts.imagem || IMAGEM_CI_PADRAO;
  if (!RE_IMAGEM.test(imagem)) {
    throw new Error(`--imagem inválida: ${imagem}`);
  }
  if ((modo === "clippy" || modo === "fmt") && /corppane-builder/i.test(imagem)) {
    throw new Error(
      `A imagem ${imagem} não tem clippy/rustfmt instalados. Use ${IMAGEM_CI_PADRAO} para modo "${modo}".`,
    );
  }

  const registryVol = opts.registryVol || REGISTRY_VOL_PADRAO;
  if (!RE_VOL.test(registryVol)) {
    throw new Error(`--registry-vol inválido: ${registryVol}`);
  }
  const targetVol = `nck-tgt-${slug}`;
  const cargoHome = cargoHomeDaImagem(imagem, opts.cargoHome);
  const { cpus, memory, jobs } = resolverLimitesBuild({
    cpus: opts.cpus,
    memory: opts.memory,
    jobs: opts.jobs,
  });
  const timeoutSeg = Number.parseInt(String(opts.timeout ?? TIMEOUT_SEG_PADRAO), 10);
  if (!Number.isInteger(timeoutSeg) || timeoutSeg < 10 || timeoutSeg > 7200) {
    throw new Error(`--timeout inválido (use 10..7200): ${opts.timeout}`);
  }

  const pcWork = validarCaminhoWin(opts.pcWork || PC_WORK_PADRAO, "--pc-work");
  const pcRepo = validarCaminhoWin(opts.pcRepo || PC_REPO_PADRAO, "--pc-repo");
  const trava = validarTravaWin(opts.trava || TRAVA_PC_PADRAO, "--trava");
  const assinaturaTrava = `pc-build:${slug}:${head}`;
  const imagensConcorrentes = [...new Set([IMAGEM_UBUNTU24, IMAGEM_CI_PADRAO, imagem])];
  const pcInDir = `${pcWork}\\nck-${slug}`;
  const pcOutDir = `${pcWork}\\nck-out-${slug}`;
  const no = validarArgCmd(opts.no || NO_PADRAO, "--no");
  const extras = (opts.extras || []).map((a, i) => validarArgCmd(a, `arg[${i}]`));

  const scriptRunnerPath = existsSync(join(repo, "scripts", "pc-cargo.sh"))
    ? join(repo, "scripts", "pc-cargo.sh")
    : join(RAIZ_SCRIPT, "scripts", "pc-cargo.sh");
  if (!existsSync(scriptRunnerPath)) {
    throw new Error(`scripts/pc-cargo.sh não encontrado em ${scriptRunnerPath}.`);
  }
  const runnerB64 = readFileSync(scriptRunnerPath).toString("base64");
  const runnerSha = sha256Arquivo(scriptRunnerPath);

  let transporte = opts.transporte || "auto";
  if (!TRANSPORTES_VALIDOS.includes(transporte)) {
    throw new Error(`--transporte inválido: ${transporte}. Use: ${TRANSPORTES_VALIDOS.join(", ")}`);
  }

  let notaPonte = null;
  if (transporte === "auto") {
    if (opts.pastaEntradas && pastaGravavel(opts.pastaEntradas)) {
      transporte = "ponte";
    } else {
      if (opts.pastaEntradas) {
        notaPonte = `pastaEntradas (${opts.pastaEntradas}) sem permissão de escrita neste usuário; usando transporte git/delta.`;
      }
      transporte = opts.ref ? "git" : "delta";
    }
  } else if (transporte === "ponte") {
    if (!opts.pastaEntradas) {
      throw new Error("--transporte ponte exige --pasta-entradas <dir> (obtido via orq_desktop arquivos preparar).");
    }
    if (!pastaGravavel(opts.pastaEntradas)) {
      throw new Error(
        `--pasta-entradas sem permissão de escrita: ${opts.pastaEntradas}. Use --transporte delta ou git.`,
      );
    }
  }

  const passos = [];
  const dockerLimites = [
    `--cpus=${cpus}`,
    `--memory=${memory}`,
  ];
  const dockerEnv = [
    "-e CARGO_TARGET_DIR=/t",
    `-e PC_BUILD_SLUG=${slug}`,
    `-e PC_BUILD_JOBS=${jobs}`,
    `-e CARGO_BUILD_JOBS=${jobs}`,
    "-e PC_BUILD_EXTRAIR=1",
  ];
  const dockerMounts = [
    `-v ${pcInDir}:/in:ro`,
    `-v ${targetVol}:/t`,
    `-v ${registryVol}:${cargoHome}/registry`,
    `-v ${pcOutDir}:/o`,
  ];

  let resumoTransporte = {};

  if (transporte === "ponte") {
    const nomeTar = `nck-${slug}-${head}.tar.gz`;
    const destinoTar = join(opts.pastaEntradas, nomeTar);
    const pkg = empacotarWorktree(repo, destinoTar);
    dockerEnv.push(`-e PC_SRC_SHA256=${pkg.sha256}`);
    resumoTransporte = {
      tipo: "ponte",
      tarballVps: pkg.caminho,
      arquivos: pkg.arquivos,
      bytes: pkg.bytes,
      sha256: pkg.sha256,
    };

    const entradas = [
      { origem: nomeTar, destino: `nck-${slug}/src.tar.gz`, extrair: false },
    ];
    const saidas = [
      { origem: `${pcOutDir}\\build.log`, nome: `nck-${slug}-build.log` },
      { origem: `${pcOutDir}\\resumo.json`, nome: `nck-${slug}-resumo.json` },
    ];
    if (modo === "release") {
      saidas.push({ origem: `${pcOutDir}\\SHA256SUMS`, nome: `nck-${slug}-SHA256SUMS` });
    }

    const prepPassos = montarPassosEscritaB64(
      `${pcInDir}\\pc-cargo`,
      runnerB64,
      `Preparar runner pc-cargo.sh (${slug})`,
      {
        pcInDir,
        pcOutDir,
        tamanhoLinha: LINHA_B64_CERTUTIL,
      },
    );
    passos.push({
      titulo: `Limpar staging anterior (${slug})`,
      categoria: "leve",
      timeoutSeg: 60,
      esperarSeg: 30,
      comando: `(if not exist ${pcInDir} mkdir ${pcInDir}) & (if not exist ${pcOutDir} mkdir ${pcOutDir}) & del /q ${pcInDir}\\pc-cargo*.b64 ${pcInDir}\\delta*.b64 ${pcInDir}\\delta.tar.gz 2>nul & ver >nul`,
    });
    passos.push(...prepPassos);

    const dockerCmd = `docker run --rm ${dockerLimites.join(" ")} ${dockerMounts.join(" ")} ${dockerEnv.join(" ")} ${imagem} sh /in/pc-cargo.sh ${modo}${extras.length ? ` ${extras.join(" ")}` : ""}`;
    const cmdRun = montarComandoComTrava({
      passosPrep: [
        montarCopyPartesB64(`${pcInDir}\\pc-cargo`, prepPassos.length, `${pcInDir}\\pc-cargo.b64`),
        `certutil -decode -f ${pcInDir}\\pc-cargo.b64 ${pcInDir}\\pc-cargo.sh >nul`,
      ],
      dockerCmd,
      travaArq: trava.arquivo,
      assinaturaTrava,
      imagensConcorrentes,
      rotulo: "execucao docker (ponte)",
    });

    passos.push({
      titulo: `Build PC (${modo}) · ${slug}`,
      categoria: "pesado",
      cwd: pcWork,
      timeoutSeg,
      esperarSeg: 20,
      comando: cmdRun,
      entradas,
      saidas,
    });
  } else {
    const refAlvo = opts.ref || opts.base || "origin/main";
    const baseCommit = git(repo, ["merge-base", "HEAD", refAlvo]).trim();
    const baseCurto = baseCommit.slice(0, 8);
    const gitMountWin = resolverMountGitWin(pcRepo);
    dockerMounts.push(`-v ${gitMountWin}:/git:ro`);
    dockerEnv.push(`-e PC_BASE_COMMIT=${baseCommit}`);

    let delta = { vazio: true, bytes: 0, sha256: "", base64: "" };
    let deltaInfo = { modificados: [], deletados: [] };
    if (transporte === "delta") {
      deltaInfo = coletarDeltaDesdeBase(repo, baseCommit);
      delta = empacotarDelta(repo, deltaInfo.modificados, deltaInfo.deletados);
    }

    if (!delta.vazio) {
      dockerEnv.push(`-e PC_DELTA_SHA256=${delta.sha256}`);
    }

    resumoTransporte = {
      tipo: delta.vazio ? "git" : "delta",
      baseCommit,
      baseCurto,
      head,
      modificados: deltaInfo.modificados.length,
      deletados: deltaInfo.deletados.length,
      deltaBytes: delta.bytes,
      deltaSha256: delta.sha256 || null,
    };

    let runnerIgualNaBase = false;
    try {
      const blobBase = execFileSync("git", ["-C", repo, "show", `${baseCommit}:scripts/pc-cargo.sh`], {
        maxBuffer: 2 * 1024 * 1024,
        stdio: ["ignore", "pipe", "ignore"],
      });
      runnerIgualNaBase = sha256Buffer(blobBase) === runnerSha;
    } catch {
      runnerIgualNaBase = false;
    }

    const initDirs = `(if not exist ${pcInDir} mkdir ${pcInDir}) & (if not exist ${pcOutDir} mkdir ${pcOutDir}) & del /q ${pcInDir}\\pc-cargo*.b64 ${pcInDir}\\delta*.b64 ${pcInDir}\\delta.tar.gz ${pcInDir}\\src.tar.gz 2>nul & ver >nul`;

    const precisaStaging = !runnerIgualNaBase || !delta.vazio;
    if (precisaStaging) {
      passos.push({
        titulo: `Limpar staging anterior (${slug})`,
        categoria: "leve",
        timeoutSeg: 60,
        esperarSeg: 30,
        comando: initDirs,
      });
    }

    let totalPartesRunner = 0;
    if (!runnerIgualNaBase) {
      const prepRunner = montarPassosEscritaB64(
        `${pcInDir}\\pc-cargo`,
        runnerB64,
        `Preparar runner pc-cargo.sh (${slug})`,
        {
          pcInDir,
          pcOutDir,
          tamanhoLinha: LINHA_B64_CERTUTIL,
        },
      );
      totalPartesRunner = prepRunner.length;
      passos.push(...prepRunner);
    }

    if (!delta.vazio) {
      const prepDelta = montarPassosEscritaB64(
        `${pcInDir}\\delta`,
        delta.base64,
        `Enviar delta (${deltaInfo.modificados.length} mod, ${deltaInfo.deletados.length} del, ${delta.bytes} B)`,
        {
          pcInDir,
          pcOutDir,
          tamanhoLinha: LINHA_B64_DELTA,
        },
      );
      passos.push(...prepDelta);
    }

    const refFetch = opts.ref && opts.ref.startsWith("origin/") ? opts.ref.slice("origin/".length) : "main";
    validarArgCmd(refFetch, "refFetch");

    const prepararDirsSeUnico = !precisaStaging ? [`(${initDirs})`] : [];
    const prepararRunnerCmd = runnerIgualNaBase
      ? `git -C ${pcRepo} show ${baseCommit}:scripts/pc-cargo.sh > ${pcInDir}\\pc-cargo.sh`
      : `${montarCopyPartesB64(`${pcInDir}\\pc-cargo`, totalPartesRunner, `${pcInDir}\\pc-cargo.b64`)} && certutil -decode -f ${pcInDir}\\pc-cargo.b64 ${pcInDir}\\pc-cargo.sh >nul`;

    const dockerCmd = `docker run --rm ${dockerLimites.join(" ")} ${dockerMounts.join(" ")} ${dockerEnv.join(" ")} ${imagem} sh /in/pc-cargo.sh ${modo}${extras.length ? ` ${extras.join(" ")}` : ""}`;
    const cmdRun = montarComandoComTrava({
      passosPrep: [
        ...prepararDirsSeUnico,
        `(git -C ${pcRepo} cat-file -e ${baseCommit} 2>nul || git -C ${pcRepo} fetch origin ${refFetch})`,
        prepararRunnerCmd,
      ],
      dockerCmd,
      travaArq: trava.arquivo,
      assinaturaTrava,
      imagensConcorrentes,
      rotulo: "execucao docker (git/delta)",
    });

    passos.push({
      titulo: `Build PC (${modo}) · ${slug} @ ${head}`,
      categoria: "pesado",
      timeoutSeg,
      esperarSeg: 20,
      comando: cmdRun,
    });
  }

  if (opts.limparApos) {
    const cmdLimpar = `rmdir /s /q ${pcInDir} 2>nul & ver >nul`;
    garantirComandoCmdSeguro(cmdLimpar, "limpeza pos-build");
    passos.push({
      titulo: `Limpar staging temporário (${slug})`,
      categoria: "leve",
      timeoutSeg: 60,
      esperarSeg: 30,
      comando: cmdLimpar,
    });
  }

  return {
    ok: true,
    no,
    repo,
    branch,
    head,
    slug,
    modo,
    imagem,
    cargoHome,
    targetVol,
    registryVol,
    cpus,
    memory,
    jobs,
    trava: trava.arquivo,
    assinaturaTrava,
    timeoutSeg,
    pcInDir,
    pcOutDir,
    runnerSha,
    transporte: resumoTransporte,
    notaPonte,
    passos,
    comandoLimpar: montarComandoLimpar(slug, pcWork, false),
    comandoLimparComVolume: montarComandoLimpar(slug, pcWork, true),
  };
}

export function montarComandoLimpar(slugCru, pcWorkCru = PC_WORK_PADRAO, apagarVolume = false) {
  const slug = sanitizarSlug(slugCru);
  const pcWork = validarCaminhoWin(pcWorkCru, "--pc-work");
  const partes = [
    `rmdir /s /q ${pcWork}\\nck-${slug} 2>nul`,
    `rmdir /s /q ${pcWork}\\nck-out-${slug} 2>nul`,
  ];
  if (apagarVolume) {
    partes.push(`docker volume rm nck-tgt-${slug}`);
  } else {
    partes.push("ver >nul");
  }
  const cmd = partes.join(" & ");
  return garantirComandoCmdSeguro(cmd, "limpar");
}

export function parsearArgs(argv) {
  const sep = argv.indexOf("--");
  const proprios = sep >= 0 ? argv.slice(0, sep) : argv;
  const extras = sep >= 0 ? argv.slice(sep + 1) : [];

  const subcomando = proprios[0] && !proprios[0].startsWith("-") ? proprios[0] : "plano";
  const inicio = proprios[0] && !proprios[0].startsWith("-") ? 1 : 0;

  const opts = {
    subcomando,
    extras,
    json: false,
    ubuntu24: false,
    limparApos: false,
    apagarVolume: false,
  };

  for (let i = inicio; i < proprios.length; i++) {
    const raw = proprios[i];
    const eq = raw.indexOf("=");
    const k = eq > 0 && raw.startsWith("--") ? raw.slice(0, eq) : raw;
    const prox = () => {
      if (eq > 0 && raw.startsWith("--")) return raw.slice(eq + 1);
      if (i + 1 >= proprios.length) throw new Error(`Opção ${k} exige um valor.`);
      return proprios[++i];
    };
    switch (k) {
      case "--help":
      case "-h":
        opts.help = true;
        break;
      case "--json":
        opts.json = true;
        break;
      case "--ubuntu24":
        opts.ubuntu24 = true;
        break;
      case "--limpar-apos":
        opts.limparApos = true;
        break;
      case "--apagar-volume":
        opts.apagarVolume = true;
        break;
      case "--repo":
        opts.repo = prox();
        break;
      case "--slug":
        opts.slug = prox();
        break;
      case "--modo":
        opts.modo = prox();
        break;
      case "--imagem":
        opts.imagem = prox();
        break;
      case "--cargo-home":
        opts.cargoHome = prox();
        break;
      case "--registry-vol":
        opts.registryVol = prox();
        break;
      case "--cpus":
        opts.cpus = prox();
        break;
      case "--memory":
        opts.memory = prox();
        break;
      case "--jobs":
        opts.jobs = prox();
        break;
      case "--trava":
        opts.trava = prox();
        break;
      case "--timeout":
        opts.timeout = prox();
        break;
      case "--no":
        opts.no = prox();
        break;
      case "--pc-repo":
        opts.pcRepo = prox();
        break;
      case "--pc-work":
        opts.pcWork = prox();
        break;
      case "--transporte":
        opts.transporte = prox();
        break;
      case "--pasta-entradas":
        opts.pastaEntradas = prox();
        break;
      case "--ref":
        opts.ref = prox();
        break;
      case "--base":
        opts.base = prox();
        break;
      case "--saida":
        opts.saida = prox();
        break;
      default:
        throw new Error(`Opção desconhecida: ${raw}. Use --help.`);
    }
  }
  return opts;
}

function imprimirAjuda() {
  console.log(`pc-build.mjs — Receita de build/test Rust do CorpPane no PC (via orq_desktop)

Uso:
  node scripts/pc-build.mjs plano [opções] [-- <args cargo...>]
  node scripts/pc-build.mjs empacotar --saida <arquivo.tar.gz> [--repo <dir>] [--json]
  node scripts/pc-build.mjs limpar --slug <slug> [--apagar-volume] [--pc-work C:\\wt] [--json]
  node scripts/pc-build.mjs autoteste

Opções do subcomando plano:
  --modo <test|check|clippy|fmt|build|release|cargo|info>   Modo Cargo (padrão: test)
  --slug <nome>              Slug do worktree -> volume nck-tgt-<slug> (padrão: nome da pasta)
  --imagem <ref>             Imagem Docker (padrão: ${IMAGEM_CI_PADRAO})
  --ubuntu24                 Atalho para ${IMAGEM_UBUNTU24} (glibc 2.39, sem clippy/rustfmt)
  --registry-vol <vol>       Volume de registry compartilhado (padrão: ${REGISTRY_VOL_PADRAO})
  --cpus <N>                 Limite --cpus do container Docker (padrão: ${CPUS_PADRAO})
  --memory <M>               Limite --memory do container Docker (padrão: ${MEMORY_PADRAO})
  --jobs <N>                 PC_BUILD_JOBS / CARGO_BUILD_JOBS (padrão: coerente com --cpus, ${JOBS_PADRAO})
  --trava <caminho>          Arquivo de trava única no PC (padrão: ${TRAVA_PC_PADRAO})
  --timeout <seg>            timeoutSeg da tarefa pesada (padrão: ${TIMEOUT_SEG_PADRAO})
  --transporte <auto|ponte|delta|git>  Transporte do código (padrão: auto)
  --pasta-entradas <dir>     Pasta da ponte de arquivos na VPS (para transporte ponte)
  --ref <git-ref>            Ref em origin para transporte git (ex.: origin/main)
  --base <git-ref>           Commit base em origin para transporte delta (padrão: origin/main)
  --pc-repo <dir>            Caminho do clone no PC (padrão: ${PC_REPO_PADRAO})
  --pc-work <dir>            Pasta temporária no PC (padrão: ${PC_WORK_PADRAO})
  --no <slug>                Slug do nó desktop (padrão: ${NO_PADRAO})
  --repo <dir>               Caminho do worktree na VPS (padrão: git root atual)
  --limpar-apos              Adiciona passo de limpeza da pasta temporária no PC
  --json                     Emite plano estruturado em JSON para orq_desktop`);
}

function rodarAutoteste() {
  const assert = (cond, msg) => {
    if (!cond) throw new Error(`FALHA autoteste: ${msg}`);
  };
  assert(sanitizarSlug("Feat/PC_Build 2026!") === "feat-pc-build-2026", "sanitizarSlug");
  assert(cargoHomeDaImagem(IMAGEM_CI_PADRAO) === "/usr/local/cargo", "cargoHome ci-local");
  assert(cargoHomeDaImagem(IMAGEM_UBUNTU24) === "/opt/cargo", "cargoHome builder");

  // Garante que base64 terminado em dígito (ex.: '2') usa redirecionamento ANTES do echo
  // e grava em arquivo numerado (.001.b64) para permitir envio paralelo sem corrida.
  const passosB64 = montarPassosEscritaB64("C:\\wt\\nck-t\\d", "AAAA2", "teste");
  assert(passosB64.length === 1, "1 passo curto");
  assert(passosB64[0].comando === ">C:\\wt\\nck-t\\d.001.b64 echo:AAAA2", `redir antes do echo: ${passosB64[0].comando}`);
  assert(passosB64[0].paralelizavel === true, "passo paralelizavel");
  assert(!passosB64[0].comando.includes('"'), "zero aspas duplas");

  // Garante bloqueio de aspas duplas ou caracteres perigosos em args.
  let bloqueou = false;
  try {
    validarArgCmd('bad"arg', "teste");
  } catch {
    bloqueou = true;
  }
  assert(bloqueou, "bloquear aspas duplas em arg");

  const passosComDir = montarPassosEscritaB64("C:\\wt\\nck-t\\d", "AAAA2", "teste", {
    pcInDir: "C:\\wt\\nck-t",
    pcOutDir: "C:\\wt\\nck-out-t",
  });
  assert(
    passosComDir[0].comando.startsWith("(if not exist C:\\wt\\nck-t mkdir C:\\wt\\nck-t) & "),
    `if not exist deve estar entre parenteses: ${passosComDir[0].comando}`,
  );

  const cmdCopy = montarCopyPartesB64("C:\\wt\\nck-t\\pc-cargo", 2, "C:\\wt\\nck-t\\pc-cargo.b64");
  assert(
    cmdCopy === "copy /b C:\\wt\\nck-t\\pc-cargo.001.b64+C:\\wt\\nck-t\\pc-cargo.002.b64 C:\\wt\\nck-t\\pc-cargo.b64 >nul",
    `copy ordenado: ${cmdCopy}`,
  );

  const cmdLimpar = montarComandoLimpar("pc-build-rec", "C:\\wt", true);
  assert(cmdLimpar.includes("docker volume rm nck-tgt-pc-build-rec"), "limpar volume");
  assert(!cmdLimpar.includes('"'), "limpar sem aspas");

  const cmdLimparSemVol = montarComandoLimpar("pc-build-rec", "C:\\wt", false);
  assert(cmdLimparSemVol.endsWith("ver >nul"), "limpar sem volume termina com exit 0");
  assert(passosB64[0].esperarSeg === 30, "esperarSeg <= 30 em passo leve");

  const limPadrao = resolverLimitesBuild();
  assert(limPadrao.cpus === CPUS_PADRAO && limPadrao.memory === MEMORY_PADRAO && limPadrao.jobs === JOBS_PADRAO, "limites padrão");
  const lim4 = resolverLimitesBuild({ cpus: "4", memory: "6g" });
  assert(lim4.cpus === "4" && lim4.memory === "6g" && lim4.jobs === 4, "jobs coerente com --cpus");

  const cmdComTrava = montarComandoComTrava({
    passosPrep: ["echo prep"],
    dockerCmd: "docker run --rm --cpus=8 --memory=9g corppane-ci-local:1.99 sh /in/pc-cargo.sh check",
    travaArq: TRAVA_PC_PADRAO,
    assinaturaTrava: "pc-build:teste:12345678",
    imagensConcorrentes: [IMAGEM_UBUNTU24, IMAGEM_CI_PADRAO],
  });
  assert(!cmdComTrava.includes('"'), "comando com trava sem aspas duplas");
  assert(cmdComTrava.includes("if exist C:\\wt\\_vez\\dono.txt"), "verifica dono.txt");
  assert(cmdComTrava.includes(`--filter ancestor=${IMAGEM_UBUNTU24}`), "verifica corppane-builder ativo");
  assert(cmdComTrava.includes("--cpus=8 --memory=9g"), "inclui --cpus e --memory");
  assert(cmdComTrava.includes(">C:\\wt\\_vez\\dono.txt echo:pc-build:teste:12345678"), "adquire dono.txt");
  assert(cmdComTrava.includes("findstr /l /c:pc-build:teste:12345678 C:\\wt\\_vez\\dono.txt >nul && del /f /q C:\\wt\\_vez\\dono.txt 2>nul"), "libera dono.txt apenas se ainda dono");

  console.log("autoteste pc-build.mjs: PASSOU (12/12)");
}

function main() {
  const opts = parsearArgs(process.argv.slice(2));
  if (opts.help) {
    imprimirAjuda();
    return;
  }

  if (opts.subcomando === "autoteste") {
    rodarAutoteste();
    return;
  }

  if (opts.subcomando === "empacotar") {
    if (!opts.saida) {
      throw new Error("Subcomando empacotar exige --saida <arquivo.tar.gz>.");
    }
    const repo = detectarRaizGit(opts.repo);
    const destino = isAbsolute(opts.saida) ? opts.saida : resolve(process.cwd(), opts.saida);
    const res = empacotarWorktree(repo, destino);
    if (opts.json) {
      console.log(JSON.stringify({ ok: true, ...res }, null, 2));
    } else {
      console.log(`Empacotado: ${res.caminho}`);
      console.log(`  arquivos: ${res.arquivos} · tamanho: ${res.bytes} bytes · sha256: ${res.sha256}`);
    }
    return;
  }

  if (opts.subcomando === "limpar") {
    const repo = detectarRaizGit(opts.repo);
    const slug = sanitizarSlug(opts.slug || basename(repo));
    const comando = montarComandoLimpar(slug, opts.pcWork || PC_WORK_PADRAO, opts.apagarVolume);
    const res = {
      ok: true,
      no: opts.no || NO_PADRAO,
      slug,
      targetVol: `nck-tgt-${slug}`,
      apagarVolume: opts.apagarVolume,
      comando,
    };
    if (opts.json) {
      console.log(JSON.stringify(res, null, 2));
    } else {
      console.log(`Limpeza no PC (${res.no}, slug=${res.slug}):`);
      console.log(`  ${res.comando}`);
    }
    return;
  }

  if (opts.subcomando !== "plano") {
    throw new Error(`Subcomando desconhecido: ${opts.subcomando}. Use plano, empacotar, limpar ou autoteste.`);
  }

  const plano = montarPlano(opts);
  if (opts.json) {
    console.log(JSON.stringify(plano, null, 2));
    return;
  }

  console.log(`Plano de build no PC (${plano.no})`);
  console.log(`  repo:       ${plano.repo} (${plano.branch} @ ${plano.head})`);
  console.log(`  modo:       ${plano.modo}`);
  console.log(`  imagem:     ${plano.imagem} (CARGO_HOME=${plano.cargoHome})`);
  console.log(`  target:     ${plano.targetVol}:/t (CARGO_TARGET_DIR=/t)`);
  console.log(`  registry:   ${plano.registryVol}:${plano.cargoHome}/registry`);
  console.log(`  limites:    --cpus=${plano.cpus} --memory=${plano.memory} · jobs: ${plano.jobs} · timeout: ${plano.timeoutSeg}s`);
  console.log(`  trava PC:   ${plano.trava} (${plano.assinaturaTrava})`);
  console.log(`  transporte: ${JSON.stringify(plano.transporte)}`);
  if (plano.notaPonte) console.log(`  aviso:      ${plano.notaPonte}`);
  console.log(`  saídas PC:  ${plano.pcOutDir} (build.log, resumo.json${plano.modo === "release" ? ", bin/, SHA256SUMS" : ""})`);
  console.log("");
  plano.passos.forEach((p, idx) => {
    console.log(`Passo ${idx + 1}/${plano.passos.length} [${p.categoria}, timeout ${p.timeoutSeg}s] — ${p.titulo}`);
    console.log(`  comando (${p.comando.length} chars): ${p.comando}`);
    if (p.entradas) console.log(`  entradas: ${JSON.stringify(p.entradas)}`);
    if (p.saidas) console.log(`  saidas:   ${JSON.stringify(p.saidas)}`);
  });
}

const ehPrincipal =
  process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (ehPrincipal) {
  try {
    main();
  } catch (err) {
    console.error(`ERRO: ${err?.message || err}`);
    process.exit(1);
  }
}
