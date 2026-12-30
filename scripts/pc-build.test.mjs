import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { describe, it } from "node:test";
import { fileURLToPath } from "node:url";

import {
  CPUS_PADRAO,
  IMAGEM_CI_PADRAO,
  IMAGEM_UBUNTU24,
  JOBS_PADRAO,
  MAX_CMD_CHARS,
  MEMORY_PADRAO,
  TRAVA_PC_PADRAO,
  garantirComandoCmdSeguro,
  montarComandoComTrava,
  montarPlano,
  parsearArgs,
  resolverLimitesBuild,
  validarCpus,
  validarMemory,
} from "./pc-build.mjs";

const REPO_RAIZ = resolve(dirname(fileURLToPath(import.meta.url)), "..");

describe("pc-build.mjs — limites CPU/RAM, trava única e invariante cmd.exe", () => {
  it("aplica padrões --cpus=8, --memory=9g, jobs=8 e mantém PC_BUILD_JOBS coerente", () => {
    assert.deepEqual(resolverLimitesBuild(), {
      cpus: CPUS_PADRAO,
      memory: MEMORY_PADRAO,
      jobs: JOBS_PADRAO,
    });

    assert.deepEqual(resolverLimitesBuild({ cpus: "4" }), {
      cpus: "4",
      memory: MEMORY_PADRAO,
      jobs: 4,
    });

    assert.deepEqual(resolverLimitesBuild({ cpus: "6.5", memory: "12g" }), {
      cpus: "6.5",
      memory: "12g",
      jobs: 6,
    });

    assert.deepEqual(resolverLimitesBuild({ cpus: "8", jobs: "4" }), {
      cpus: "8",
      memory: MEMORY_PADRAO,
      jobs: 4,
    });

    assert.throws(() => resolverLimitesBuild({ cpus: "4", jobs: "8" }), /não pode exceder --cpus/);
    assert.throws(() => resolverLimitesBuild({ jobs: "12" }), /não pode exceder --cpus/);
    assert.throws(() => validarCpus("0"), /--cpus inválido/);
    assert.throws(() => validarCpus("8\"bad"), /--cpus inválido/);
    assert.throws(() => validarMemory("9gb"), /--memory inválido/);
    assert.throws(() => validarMemory("0g"), /--memory inválido/);
  });

  it("parsearArgs aceita --cpus, --memory, --jobs e --trava (espaço e =)", () => {
    const opts = parsearArgs([
      "plano",
      "--modo", "check",
      "--cpus", "6",
      "--memory=8g",
      "--jobs", "6",
      "--trava", "C:\\wt\\_vez\\dono.txt",
      "--ubuntu24",
      "--",
      "-p", "servico",
    ]);
    assert.equal(opts.subcomando, "plano");
    assert.equal(opts.modo, "check");
    assert.equal(opts.cpus, "6");
    assert.equal(opts.memory, "8g");
    assert.equal(opts.jobs, "6");
    assert.equal(opts.trava, "C:\\wt\\_vez\\dono.txt");
    assert.equal(opts.ubuntu24, true);
    assert.deepEqual(opts.extras, ["-p", "servico"]);
  });

  it("garantirComandoCmdSeguro rejeita aspas duplas, quebras de linha e excesso de tamanho", () => {
    assert.throws(() => garantirComandoCmdSeguro('docker run "foo"'), /aspas duplas/);
    assert.throws(() => garantirComandoCmdSeguro("echo a\necho b"), /aspas duplas ou quebra de linha/);
    assert.throws(() => garantirComandoCmdSeguro("a".repeat(MAX_CMD_CHARS + 1)), /excedeu o teto seguro/);
    assert.equal(garantirComandoCmdSeguro("docker info >nul"), "docker info >nul");
  });

  it("montarComandoComTrava inclui guarda de dono.txt, docker ps, aquisição e liberação condicional sem aspas duplas", () => {
    const cmd = montarComandoComTrava({
      passosPrep: ["echo prep"],
      dockerCmd: "docker run --rm --cpus=8 --memory=9g -e PC_BUILD_JOBS=8 corppane-builder:ubuntu24-rust199 sh /in/pc-cargo.sh release",
      travaArq: TRAVA_PC_PADRAO,
      assinaturaTrava: "pc-build:meu-wt:abcdef12",
      imagensConcorrentes: [IMAGEM_UBUNTU24, IMAGEM_CI_PADRAO, "minha-img:1"],
    });

    assert.equal(cmd.includes('"'), false, "zero aspas duplas");
    assert.equal(/[\r\n]/.test(cmd), false, "zero quebras de linha");
    assert.ok(cmd.length <= MAX_CMD_CHARS, `comando muito longo (${cmd.length})`);

    const idxChecaTrava = cmd.indexOf("if exist C:\\wt\\_vez\\dono.txt");
    const idxChecaDocker = cmd.indexOf("docker info >nul");
    const idxChecaPs = cmd.indexOf(
      `docker ps --filter ancestor=${IMAGEM_UBUNTU24} --filter ancestor=${IMAGEM_CI_PADRAO} --filter ancestor=minha-img:1`,
    );
    const idxAdquire = cmd.indexOf(">C:\\wt\\_vez\\dono.txt echo:pc-build:meu-wt:abcdef12");
    const idxDockerRun = cmd.indexOf("docker run --rm --cpus=8 --memory=9g");
    const idxLibera = cmd.indexOf("findstr /l /c:pc-build:meu-wt:abcdef12 C:\\wt\\_vez\\dono.txt >nul && del /f /q C:\\wt\\_vez\\dono.txt 2>nul");

    assert.ok(idxChecaTrava >= 0, "deve checar C:\\wt\\_vez\\dono.txt");
    assert.ok(idxChecaDocker > idxChecaTrava, "docker info após checagem da trava");
    assert.ok(idxChecaPs > idxChecaDocker, "docker ps após docker info");
    assert.ok(idxAdquire > idxChecaPs, "adquire trava após checar containers ativos");
    assert.ok(idxDockerRun > idxAdquire, "docker run após adquirir trava");
    assert.ok(idxLibera > idxDockerRun, "liberação de trava após docker run");
    // Liberação precisa cobrir sucesso (ver >nul) e falha (exit /b 1)
    assert.ok(cmd.includes("& ver >nul)"), "branch de sucesso restaura exit 0 após liberar trava");
    assert.ok(cmd.includes("& exit /b 1)"), "branch de falha propaga exit 1 após liberar trava");
  });

  it("montarPlano em transporte git/delta inclui --cpus, --memory, trava e zero aspas duplas em todos os passos", () => {
    const plano = montarPlano({
      repo: REPO_RAIZ,
      slug: "trava-teste",
      modo: "check",
      transporte: "git",
      ref: "origin/main",
      cpus: "6",
      memory: "7g",
      extras: ["-p", "servico"],
    });

    assert.equal(plano.cpus, "6");
    assert.equal(plano.memory, "7g");
    assert.equal(plano.jobs, 6);
    assert.equal(plano.trava, TRAVA_PC_PADRAO);

    for (const passo of plano.passos) {
      assert.doesNotThrow(() => garantirComandoCmdSeguro(passo.comando, passo.titulo));
    }

    const pesado = plano.passos.find((p) => p.categoria === "pesado");
    assert.ok(pesado, "deve conter passo pesado");
    assert.ok(pesado.comando.includes("docker run --rm --cpus=6 --memory=7g "));
    assert.ok(pesado.comando.includes("-e PC_BUILD_JOBS=6"));
    assert.ok(pesado.comando.includes("-e CARGO_BUILD_JOBS=6"));
    assert.ok(pesado.comando.includes(`if exist ${TRAVA_PC_PADRAO}`));
    assert.ok(pesado.comando.includes(`--filter ancestor=${IMAGEM_UBUNTU24}`));
    assert.ok(pesado.comando.includes(`--filter ancestor=${IMAGEM_CI_PADRAO}`));
    assert.ok(pesado.comando.includes(`>${TRAVA_PC_PADRAO} echo:${plano.assinaturaTrava}`));
  });

  it("montarPlano em transporte ponte com imagem customizada checa corppane-builder e imagem configurada sem aspas duplas", () => {
    const dirEntradas = mkdtempSync(join(tmpdir(), "pc-build-ponte-test-"));
    try {
      const plano = montarPlano({
        repo: REPO_RAIZ,
        slug: "ponte-teste",
        modo: "build",
        transporte: "ponte",
        pastaEntradas: dirEntradas,
        imagem: "custom-rust:1.99",
        cpus: "4",
        memory: "6g",
      });

      assert.equal(plano.cpus, "4");
      assert.equal(plano.memory, "6g");
      assert.equal(plano.jobs, 4);

      for (const passo of plano.passos) {
        assert.doesNotThrow(() => garantirComandoCmdSeguro(passo.comando, passo.titulo));
      }

      const pesado = plano.passos.find((p) => p.categoria === "pesado");
      assert.ok(pesado, "deve conter passo pesado");
      assert.ok(pesado.comando.includes("docker run --rm --cpus=4 --memory=6g "));
      assert.ok(pesado.comando.includes(`--filter ancestor=${IMAGEM_UBUNTU24}`));
      assert.ok(pesado.comando.includes("--filter ancestor=custom-rust:1.99"));
      assert.ok(pesado.comando.includes(`if exist ${TRAVA_PC_PADRAO}`));
    } finally {
      rmSync(dirEntradas, { recursive: true, force: true });
    }
  });
});
