import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import {
  CLIS_IA_CONHECIDAS,
  CONTAINER_MOTOR_PC_PADRAO,
  detectarAmbienteProcessador,
  limparCacheDeteccao,
  montarCapacidadesHeartbeat,
  montarProcessadorIa,
  validarParametrosNoProcessador,
} from "../deploy/no-windows/no-conector.mjs";

const DIR_TESTES = path.dirname(fileURLToPath(import.meta.url));
const RAIZ_REPO = path.resolve(DIR_TESTES, "..");

test("montarProcessadorIa normaliza estrutura e flag distribuicao_pronta", () => {
  const inativo = montarProcessadorIa();
  assert.equal(inativo.ativo, false);
  assert.equal(inativo.container_nome, CONTAINER_MOTOR_PC_PADRAO);
  assert.deepEqual(inativo.clis_disponiveis, []);
  assert.ok(inativo.cpus_logicos >= 1);
  assert.ok(inativo.ram_livre_mb >= 0);
  assert.equal(inativo.distribuicao_pronta, false);

  const ativo = montarProcessadorIa({
    containerAtivo: true,
    containerNome: "corppane-no-pc",
    clisDisponiveis: ["claude", "opencode", "claude"],
    cpusLogicos: 32,
    ramLivreMb: 48_000,
    dockerDisponivel: true,
  });
  assert.equal(ativo.ativo, true);
  assert.deepEqual(ativo.clis_disponiveis, ["claude", "opencode"]);
  assert.equal(ativo.cpus_logicos, 32);
  assert.equal(ativo.ram_livre_mb, 48_000);
  assert.equal(ativo.distribuicao_pronta, true);

  const semDocker = montarProcessadorIa({
    containerAtivo: true,
    dockerDisponivel: false,
  });
  assert.equal(semDocker.distribuicao_pronta, false);
});

test("detectarAmbienteProcessador detecta CLIs, Docker, WSL e container sem executar Docker real", async () => {
  limparCacheDeteccao();
  const chamadas = [];
  const fakeExec = (cmd, args, opts, cb) => {
    chamadas.push({ cmd, args });
    if ((cmd === "where" || cmd === "which") && (args[0] === "claude" || args[0] === "opencode")) {
      cb(null, `C:\\bin\\${args[0]}.exe\n`, "");
      return;
    }
    if (cmd === "where" || cmd === "which") {
      cb(new Error("not found"), "", "");
      return;
    }
    if (cmd === "docker" && args[0] === "info") {
      cb(null, "27.3.1\n", "");
      return;
    }
    if (cmd === "docker" && args[0] === "ps") {
      cb(null, "corppane-no-pc\noutro-container\n", "");
      return;
    }
    if (cmd === "wsl.exe" && args[0] === "--status") {
      cb(null, "Default Distribution: Ubuntu\n", "");
      return;
    }
    cb(new Error("unexpected"), "", "");
  };

  const det = await detectarAmbienteProcessador({
    execFileFn: fakeExec,
    platform: "win32",
    agoraMs: 1_765_900_000_000,
  });

  assert.deepEqual(det.clisDisponiveis, ["claude", "opencode"]);
  assert.equal(det.dockerAtivo, true);
  assert.equal(det.dockerContainers, 2);
  assert.equal(det.wslAtivo, true);
  assert.equal(det.containerAtivo, true);
  assert.equal(det.containerNome, "corppane-no-pc");
  assert.equal(chamadas.filter((c) => c.cmd === "where").length, CLIS_IA_CONHECIDAS.length);

  const caps = montarCapacidadesHeartbeat(["E:\\Nerd-ofertas-SO", "C:\\wt"], [], det);
  assert.equal(caps.docker, true);
  assert.equal(caps.dockerContainers, 2);
  assert.equal(caps.wsl, true);
  assert.ok(caps.clis.includes("claude"));
  assert.ok(caps.clis.includes("opencode"));
  assert.deepEqual(caps.modelos, ["claude", "opencode"]);
  assert.equal(caps.processador_ia.ativo, true);
  assert.equal(caps.processador_ia.container_nome, "corppane-no-pc");
  assert.deepEqual(caps.processador_ia.clis_disponiveis, ["claude", "opencode"]);
  assert.equal(caps.processador_ia.distribuicao_pronta, true);
});

test("detectarAmbienteProcessador trata Docker parado e ausência de CLIs sem falhar", async () => {
  const fakeExecFalha = (_cmd, _args, _opts, cb) => {
    cb(new Error("unavailable"), "", "");
  };
  const det = await detectarAmbienteProcessador({
    execFileFn: fakeExecFalha,
    platform: "win32",
  });
  assert.deepEqual(det.clisDisponiveis, []);
  assert.equal(det.dockerAtivo, false);
  assert.equal(det.dockerContainers, 0);
  assert.equal(det.wslAtivo, false);
  assert.equal(det.containerAtivo, false);

  const caps = montarCapacidadesHeartbeat(["C:\\wt"], [], det);
  assert.equal(caps.docker, false);
  assert.equal(caps.processador_ia.ativo, false);
  assert.equal(caps.processador_ia.distribuicao_pronta, false);
});

test("validarParametrosNoProcessador valida URL, convite, pastas, limites e rejeita entradas inseguras", () => {
  const okUrl = validarParametrosNoProcessador({
    urlServidor: "https://painel.exemplo.invalid:8443/",
    codigoPareamento: "ABCD-1234",
    nomeNo: "pc-principal-win",
    pastasPermitidas: "E:\\Nerd-ofertas-SO,C:\\wt",
    maxSessoesAcordadas: 24,
    memoriaNoMb: 32768,
  });
  assert.equal(okUrl.ok, true);
  assert.equal(okUrl.config.urlWss, "wss://painel.exemplo.invalid:8443");
  assert.deepEqual(okUrl.config.pastasContainer, ["/workspaces/Nerd-ofertas-SO", "/workspaces/wt"]);

  const okConvite = validarParametrosNoProcessador({
    codigoPareamento: "corppane-convite:1.abc.def",
    pastasPermitidas: ["D:\\proj\\app", "E:\\outro\\app"],
    maxSessoesAcordadas: 0,
    memoriaNoMb: 16384,
  });
  assert.equal(okConvite.ok, true);
  assert.equal(okConvite.config.ehConvite, true);
  assert.deepEqual(okConvite.config.pastasContainer, ["/workspaces/app", "/workspaces/app-2"]);

  assert.equal(
    validarParametrosNoProcessador({ nomeNo: "nome invalido com espaco" }).ok,
    false,
  );
  assert.equal(
    validarParametrosNoProcessador({ urlServidor: "http://painel.exemplo.invalid", codigoPareamento: "123" }).ok,
    false,
  );
  assert.equal(
    validarParametrosNoProcessador({ codigoPareamento: "123" }).ok,
    false,
  );
  assert.equal(
    validarParametrosNoProcessador({ pastasPermitidas: ["C:\\wt\\..\\Windows"] }).ok,
    false,
  );
  assert.equal(
    validarParametrosNoProcessador({ pastasPermitidas: ["\\\\servidor\\share"] }).ok,
    false,
  );
  assert.equal(
    validarParametrosNoProcessador({ maxSessoesAcordadas: -1 }).ok,
    false,
  );
  assert.equal(
    validarParametrosNoProcessador({ memoriaNoMb: 256 }).ok,
    false,
  );
});

test("arquivos do nó processador existem e cumprem invariantes de segurança e PS 5.1", () => {
  const dockerfilePath = path.join(RAIZ_REPO, "deploy", "no-windows", "Dockerfile.motor-pc");
  const ps1Path = path.join(RAIZ_REPO, "deploy", "no-windows", "iniciar-no-processador.ps1");

  const dockerfile = fs.readFileSync(dockerfilePath, "utf8");
  assert.match(dockerfile, /FROM debian:bookworm-slim AS construtor/);
  assert.match(dockerfile, /FROM debian:bookworm-slim AS runtime/);
  assert.match(dockerfile, /USER corppane/);
  assert.match(dockerfile, /HEALTHCHECK /);
  assert.match(dockerfile, /@anthropic-ai\/claude-code/);
  assert.match(dockerfile, /@agentclientprotocol\/claude-agent-acp/);

  const ps1 = fs.readFileSync(ps1Path, "utf8");
  assert.match(ps1, /--restart/);
  assert.match(ps1, /unless-stopped/);
  assert.match(ps1, /chmod 600/);
  assert.match(ps1, /UTF8Encoding/);
  assert.doesNotMatch(ps1, /\?\?/);
});
