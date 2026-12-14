#!/usr/bin/env node
// Suíte de testes do gate de disponibilidade da extensão Chrome (CADERNO-7 C7-24.2 / TC7-18 / TC7-30).
//
// Execução:
//   node --test scripts/chrome-online-gate.test.mjs

import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import { accessSync, constants as fsConstants, linkSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import http from "node:http";
import net from "node:net";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { describe, test } from "node:test";
import { fileURLToPath } from "node:url";
import { Worker } from "node:worker_threads";

import {
  CAMINHO_DISPONIBILIDADE,
  CODIGO_ERRO,
  CODIGO_OFFLINE_COMPAT,
  CODIGO_OFFLINE_PADRAO,
  CODIGO_ONLINE,
  executarGate,
  lerTokenArquivo,
  MAX_CORPO_BYTES,
  MAX_TOKEN_ARQUIVO_BYTES,
  parseArgs,
  sanitizarTextoSaida,
  validarUrlBase,
} from "./chrome-online-gate.mjs";
import { REGRAS_HIGIENE } from "./gate-p10.mjs";

const DIR_SCRIPTS = dirname(fileURLToPath(import.meta.url));
const SCRIPT_GATE = join(DIR_SCRIPTS, "chrome-online-gate.mjs");
const TOKEN_TESTE = "tok-gate-segredo-9f3c7a1e-nao-vazar+barra/igual=";

function envBaseLimpo(extras = {}) {
  const base = {};
  for (const chave of ["PATH", "HOME", "TMPDIR", "TMP", "TEMP", "LANG", "LC_ALL", "SYSTEMROOT"]) {
    if (process.env[chave] !== undefined) base[chave] = process.env[chave];
  }
  return { ...base, ...extras };
}

function rodarCli(args, envExtras = {}) {
  return new Promise((resolvePromise, rejectPromise) => {
    const filho = spawn(process.execPath, [SCRIPT_GATE, ...args], {
      env: envBaseLimpo(envExtras),
      stdio: ["ignore", "pipe", "pipe"],
    });
    const outChunks = [];
    const errChunks = [];
    filho.stdout.on("data", (c) => outChunks.push(c));
    filho.stderr.on("data", (c) => errChunks.push(c));
    filho.on("error", rejectPromise);
    filho.on("close", (code, signal) => {
      const stdout = Buffer.concat(outChunks).toString("utf8");
      const stderr = Buffer.concat(errChunks).toString("utf8");
      resolvePromise({ code, signal, stdout, stderr });
    });
  });
}

function assertSemVazamentoToken(res, token = TOKEN_TESTE) {
  assert.equal(res.stdout.includes(token), false, `Token vazou em stdout: ${res.stdout}`);
  assert.equal(res.stderr.includes(token), false, `Token vazou em stderr: ${res.stderr}`);
  const codificado = encodeURIComponent(token);
  if (codificado !== token) {
    assert.equal(res.stdout.includes(codificado), false, `Token URL-encoded vazou em stdout: ${res.stdout}`);
    assert.equal(res.stderr.includes(codificado), false, `Token URL-encoded vazou em stderr: ${res.stderr}`);
  }
}

async function comTempDir(prefixo, fn) {
  const dir = mkdtempSync(join(tmpdir(), prefixo));
  try {
    return await fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

async function comServidorHttp(handler, fn) {
  const server = http.createServer(handler);
  await new Promise((res, rej) => {
    server.once("error", rej);
    server.listen(0, "127.0.0.1", () => res());
  });
  const addr = server.address();
  const porta = typeof addr === "object" && addr ? addr.port : 0;
  const baseUrl = `http://127.0.0.1:${porta}`;
  try {
    return await fn({ server, porta, baseUrl });
  } finally {
    if (typeof server.closeAllConnections === "function") {
      server.closeAllConnections();
    }
    await new Promise((res) => server.close(() => res()));
  }
}

async function comServidorUds(handler, fn) {
  return comTempDir("cg-uds-", async (dir) => {
    const socketPath = join(dir, "n.sock");
    const server = http.createServer(handler);
    await new Promise((res, rej) => {
      server.once("error", rej);
      server.listen(socketPath, () => res());
    });
    try {
      return await fn({ server, socketPath, dir });
    } finally {
      if (typeof server.closeAllConnections === "function") {
        server.closeAllConnections();
      }
      await new Promise((res) => server.close(() => res()));
    }
  });
}

function sessaoExemplo(overrides = {}) {
  return {
    id: 7,
    slug: "chrome-ana",
    nome: "Chrome da Ana",
    versao: "0.3.2",
    estado: "ativo",
    abas_total: 4,
    visto_ha_s: 12,
    ...overrides,
  };
}

describe("chrome-online-gate: cenários online HTTP loopback e UDS (TC7-30)", () => {
  test("online HTTP loopback: exit 0 com e sem --json, query string e Authorization conferidos, campos extras sanitizados", async () => {
    const recebidas = [];
    await comServidorHttp((req, res) => {
      recebidas.push({
        method: req.method,
        url: req.url,
        authorization: req.headers.authorization,
        host: req.headers.host,
      });
      res.writeHead(200, { "Content-Type": "application/json", "Cache-Control": "no-store" });
      res.end(
        JSON.stringify({
          ok: true,
          disponivel: true,
          motivo: "ok",
          sessao: {
            ...sessaoExemplo(),
            token_hash: "nao-deve-passar",
            aba_ativa_url: "https://interno.invalid/segredo",
          },
        }),
      );
    }, async ({ baseUrl }) => {
      const cliTexto = await rodarCli(
        ["--url", baseUrl, "--slug", "chrome-ana", "--janela-s", "120", "--versao-min", "0.3.0"],
        { ORQ_GATE_TOKEN: TOKEN_TESTE },
      );
      assert.equal(cliTexto.code, CODIGO_ONLINE, cliTexto.stderr || cliTexto.stdout);
      assert.equal(cliTexto.stderr, "");
      assert.match(cliTexto.stdout, /online:\s+chrome-ana\s+v0\.3\.2/);
      assertSemVazamentoToken(cliTexto);

      const cliJson = await rodarCli(
        ["--url", `${baseUrl}/`, "--slug=chrome-ana", "--janela-s=120", "--versao-min=0.3.0", "--json"],
        { ORQ_GATE_TOKEN: TOKEN_TESTE },
      );
      assert.equal(cliJson.code, CODIGO_ONLINE, cliJson.stderr || cliJson.stdout);
      assert.equal(cliJson.stderr, "");
      assertSemVazamentoToken(cliJson);
      const parsed = JSON.parse(cliJson.stdout);
      assert.equal(parsed.ok, true);
      assert.equal(parsed.disponivel, true);
      assert.equal(parsed.codigo_saida, 0);
      assert.equal(parsed.motivo, "ok");
      assert.equal(parsed.transporte, "http");
      assert.equal(parsed.http_status, 200);
      assert.deepEqual(parsed.sessao, sessaoExemplo());
      assert.equal("token_hash" in parsed.sessao, false);
      assert.equal("aba_ativa_url" in parsed.sessao, false);

      const cliSilencioso = await rodarCli(
        ["--url", baseUrl, "--silencioso", "--json"],
        { ORQ_GATE_TOKEN: TOKEN_TESTE },
      );
      assert.equal(cliSilencioso.code, CODIGO_ONLINE);
      assert.equal(cliSilencioso.stdout, "");
      assert.equal(cliSilencioso.stderr, "");

      assert.equal(recebidas.length, 3);
      for (let i = 0; i < 2; i++) {
        assert.equal(recebidas[i].method, "GET");
        assert.equal(recebidas[i].authorization, `Bearer ${TOKEN_TESTE}`);
        const u = new URL(recebidas[i].url, "http://127.0.0.1");
        assert.equal(u.pathname, CAMINHO_DISPONIBILIDADE);
        assert.equal(u.searchParams.get("slug"), "chrome-ana");
        assert.equal(u.searchParams.get("janela_s"), "120");
        assert.equal(u.searchParams.get("versao_min"), "0.3.0");
      }
    });
  });

  test("online HTTP loopback com --token-env customizado, --token-arquivo regular e ORQ_NUCLEO_URL (somente origem)", async () => {
    const recebidas = [];
    await comTempDir("cg-tok-", async (dir) => {
      const arqToken = join(dir, "gate.token");
      writeFileSync(arqToken, `${TOKEN_TESTE}\n`, { mode: 0o600 });

      await comServidorHttp((req, res) => {
        recebidas.push({ url: req.url, authorization: req.headers.authorization });
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, disponivel: true, motivo: "ok", sessao: sessaoExemplo() }));
      }, async ({ baseUrl }) => {
        const resEnv = await rodarCli(["--token-env", "MEU_TOKEN_GATE", "--json"], {
          ORQ_NUCLEO_URL: `${baseUrl}/`,
          MEU_TOKEN_GATE: TOKEN_TESTE,
        });
        assert.equal(resEnv.code, 0, resEnv.stderr || resEnv.stdout);
        assertSemVazamentoToken(resEnv);

        const resArq = await rodarCli(["--url", baseUrl, "--token-arquivo", arqToken, "--json"]);
        assert.equal(resArq.code, 0, resArq.stderr || resArq.stdout);
        assertSemVazamentoToken(resArq);

        assert.equal(recebidas.length, 2);
        assert.equal(recebidas[0].url, `${CAMINHO_DISPONIBILIDADE}?janela_s=90`);
        assert.equal(recebidas[0].authorization, `Bearer ${TOKEN_TESTE}`);
        assert.equal(recebidas[1].url, `${CAMINHO_DISPONIBILIDADE}?janela_s=90`);
        assert.equal(recebidas[1].authorization, `Bearer ${TOKEN_TESTE}`);
      });
    });
  });

  test("online HTTP loopback IPv6 ([::1]) e localhost funcionam com exit 0", async () => {
    await comServidorHttp((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, disponivel: true, motivo: "ok", sessao: sessaoExemplo() }));
    }, async ({ porta }) => {
      const viaLocalhost = await rodarCli(["--url", `http://localhost:${porta}`, "--json"], {
        ORQ_GATE_TOKEN: TOKEN_TESTE,
      });
      assert.equal(viaLocalhost.code, 0, viaLocalhost.stderr || viaLocalhost.stdout);
      assertSemVazamentoToken(viaLocalhost);
    });

    const serverV6 = http.createServer((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, disponivel: true, motivo: "ok", sessao: sessaoExemplo() }));
    });
    let escutouV6 = false;
    try {
      await new Promise((res, rej) => {
        serverV6.once("error", rej);
        serverV6.listen(0, "::1", () => {
          escutouV6 = true;
          res();
        });
      });
    } catch {
      escutouV6 = false;
    }
    if (escutouV6) {
      try {
        const addr = serverV6.address();
        const porta = typeof addr === "object" && addr ? addr.port : 0;
        const viaV6 = await rodarCli(["--url", `http://[::1]:${porta}`, "--json"], {
          ORQ_GATE_TOKEN: TOKEN_TESTE,
        });
        assert.equal(viaV6.code, 0, viaV6.stderr || viaV6.stdout);
        assertSemVazamentoToken(viaV6);
      } finally {
        if (typeof serverV6.closeAllConnections === "function") serverV6.closeAllConnections();
        await new Promise((res) => serverV6.close(() => res()));
      }
    }
  });

  test("online UDS: sem token (sem Authorization, Host: localhost) e com token explícito", async () => {
    const recebidas = [];
    await comServidorUds((req, res) => {
      recebidas.push({
        method: req.method,
        url: req.url,
        host: req.headers.host,
        authorization: req.headers.authorization,
      });
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, disponivel: true, motivo: "ok", sessao: sessaoExemplo() }));
    }, async ({ socketPath }) => {
      const semToken = await rodarCli(["--socket", socketPath, "--slug", "chrome-ana", "--json"]);
      assert.equal(semToken.code, 0, semToken.stderr || semToken.stdout);
      const j1 = JSON.parse(semToken.stdout);
      assert.equal(j1.transporte, "uds");
      assert.equal(j1.disponivel, true);

      const comToken = await rodarCli(["--versao-min", "0.3.0", "--json"], {
        ORQ_NUCLEO_SOCKET: socketPath,
        ORQ_GATE_TOKEN: TOKEN_TESTE,
      });
      assert.equal(comToken.code, 0, comToken.stderr || comToken.stdout);
      assertSemVazamentoToken(comToken);

      assert.equal(recebidas.length, 2);
      assert.equal(recebidas[0].host, "localhost");
      assert.equal(recebidas[0].authorization, undefined);
      assert.equal(recebidas[0].url, `${CAMINHO_DISPONIBILIDADE}?slug=chrome-ana&janela_s=90`);
      assert.equal(recebidas[1].host, "localhost");
      assert.equal(recebidas[1].authorization, `Bearer ${TOKEN_TESTE}`);
      assert.equal(recebidas[1].url, `${CAMINHO_DISPONIBILIDADE}?janela_s=90&versao_min=0.3.0`);
    });
  });
});

describe("chrome-online-gate: cenários offline (exit 10 padrão e exit 1 com --codigo-offline 1) (TC7-30)", () => {
  const cenariosOffline = [
    {
      nome: "pausada",
      payload: {
        ok: true,
        disponivel: false,
        motivo: "extensão pausada",
        sessao: sessaoExemplo({ estado: "pausado" }),
      },
    },
    {
      nome: "último contato há 91s",
      payload: {
        ok: true,
        disponivel: false,
        motivo: "último contato há 91s",
        sessao: sessaoExemplo({ visto_ha_s: 91 }),
      },
    },
    {
      nome: "versão insuficiente",
      payload: {
        ok: true,
        disponivel: false,
        motivo: "versão insuficiente",
        sessao: sessaoExemplo({ versao: "0.2.0" }),
      },
    },
    {
      nome: "nenhuma sessão pareada",
      payload: {
        ok: true,
        disponivel: false,
        motivo: "nenhuma sessão pareada",
      },
    },
  ];

  for (const cenario of cenariosOffline) {
    test(`offline (${cenario.nome}): exit 10 padrão e exit 1 com --codigo-offline 1 (HTTP e UDS)`, async () => {
      const responder = (_req, res) => {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify(cenario.payload));
      };

      await comServidorHttp(responder, async ({ baseUrl }) => {
        const padrao = await rodarCli(["--url", baseUrl], { ORQ_GATE_TOKEN: TOKEN_TESTE });
        assert.equal(padrao.code, CODIGO_OFFLINE_PADRAO);
        assert.equal(padrao.stderr, "");
        assert.ok(padrao.stdout.includes(cenario.payload.motivo));
        assertSemVazamentoToken(padrao);

        const padraoJson = await rodarCli(["--url", baseUrl, "--json"], { ORQ_GATE_TOKEN: TOKEN_TESTE });
        assert.equal(padraoJson.code, CODIGO_OFFLINE_PADRAO);
        assertSemVazamentoToken(padraoJson);
        const jp = JSON.parse(padraoJson.stdout);
        assert.equal(jp.ok, true);
        assert.equal(jp.disponivel, false);
        assert.equal(jp.codigo_saida, 10);
        assert.equal(jp.motivo, cenario.payload.motivo);

        const compat = await rodarCli(
          ["--url", baseUrl, "--codigo-offline", "1", "--json"],
          { ORQ_GATE_TOKEN: TOKEN_TESTE },
        );
        assert.equal(compat.code, CODIGO_OFFLINE_COMPAT);
        assertSemVazamentoToken(compat);
        const jc = JSON.parse(compat.stdout);
        assert.equal(jc.codigo_saida, 1);
        assert.equal(jc.disponivel, false);
      });

      await comServidorUds(responder, async ({ socketPath }) => {
        const udsPadrao = await rodarCli(["--socket", socketPath, "--json"]);
        assert.equal(udsPadrao.code, CODIGO_OFFLINE_PADRAO);
        assert.equal(JSON.parse(udsPadrao.stdout).codigo_saida, 10);

        const udsCompat = await rodarCli(["--socket", socketPath, "--codigo-offline=1"]);
        assert.equal(udsCompat.code, CODIGO_OFFLINE_COMPAT);
      });
    });
  }
});

describe("chrome-online-gate: erros técnicos HTTP, redirect, timeout, tamanho e contrato (exit 2) (TC7-18/TC7-30)", () => {
  for (const status of [401, 403, 404, 500]) {
    test(`HTTP ${status} retorna exit 2 sem vazar token`, async () => {
      await comServidorHttp((_req, res) => {
        res.writeHead(status, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: false, erro: { codigo: "recusado", mensagem: `falha ${status}` } }));
      }, async ({ baseUrl }) => {
        const cliTexto = await rodarCli(["--url", baseUrl], { ORQ_GATE_TOKEN: TOKEN_TESTE });
        assert.equal(cliTexto.code, CODIGO_ERRO);
        assert.equal(cliTexto.stdout, "");
        assert.match(cliTexto.stderr, new RegExp(`HTTP ${status}`));
        assertSemVazamentoToken(cliTexto);

        const cliJson = await rodarCli(["--url", baseUrl, "--json"], { ORQ_GATE_TOKEN: TOKEN_TESTE });
        assert.equal(cliJson.code, CODIGO_ERRO);
        assertSemVazamentoToken(cliJson);
        const j = JSON.parse(cliJson.stdout);
        assert.equal(j.ok, false);
        assert.equal(j.codigo_saida, 2);
        assert.equal(j.http_status, status);
      });
    });
  }

  test("302 redirect não é seguido (0 hits no destino e 0 vazamento de Authorization) -> exit 2", async () => {
    let hitsDestino = 0;
    await comServidorHttp((_req, res) => {
      hitsDestino++;
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ ok: true, disponivel: true, motivo: "ok" }));
    }, async ({ baseUrl: destinoUrl }) => {
      await comServidorHttp((_req, res) => {
        res.writeHead(302, { Location: `${destinoUrl}${CAMINHO_DISPONIBILIDADE}` });
        res.end();
      }, async ({ baseUrl: origemUrl }) => {
        const res = await rodarCli(["--url", origemUrl, "--json"], { ORQ_GATE_TOKEN: TOKEN_TESTE });
        assert.equal(res.code, CODIGO_ERRO);
        assert.equal(hitsDestino, 0, "Redirect 302 nunca pode ser seguido");
        assertSemVazamentoToken(res);
        const j = JSON.parse(res.stdout);
        assert.equal(j.ok, false);
        assert.equal(j.erro.codigo, "redirect_recusado");
        assert.equal(j.http_status, 302);
      });
    });
  });

  test("timeout estourado encerra com exit 2 sem vazar token e respeita clamp 500..=30000", async () => {
    assert.equal(parseArgs(["--timeout-ms", "50"]).timeoutMs, 500);
    assert.equal(parseArgs(["--timeout-ms", "999999"]).timeoutMs, 30_000);
    assert.equal(parseArgs([]).timeoutMs, 5_000);

    await comServidorHttp((_req, res) => {
      const t = setTimeout(() => {
        if (!res.destroyed) {
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ ok: true, disponivel: true, motivo: "ok" }));
        }
      }, 3_000);
      t.unref();
    }, async ({ baseUrl }) => {
      const inicio = Date.now();
      const res = await rodarCli(["--url", baseUrl, "--timeout-ms", "500", "--json"], {
        ORQ_GATE_TOKEN: TOKEN_TESTE,
      });
      const duracaoMs = Date.now() - inicio;
      assert.equal(res.code, CODIGO_ERRO);
      assert.ok(duracaoMs < 2_500, `Timeout demorou demais: ${duracaoMs} ms`);
      assertSemVazamentoToken(res);
      assert.equal(JSON.parse(res.stdout).erro.codigo, "timeout");
    });
  });

  test("prazo total sob gotejamento lento (1 byte a cada 100 ms) encerra em ~timeout-ms com exit 2", async () => {
    const intervalos = new Set();
    await comServidorHttp((_req, res) => {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.write("{");
      const iv = setInterval(() => {
        if (res.destroyed || res.writableEnded) {
          clearInterval(iv);
          intervalos.delete(iv);
          return;
        }
        res.write(" ");
      }, 100);
      iv.unref();
      intervalos.add(iv);
      res.on("close", () => {
        clearInterval(iv);
        intervalos.delete(iv);
      });
    }, async ({ baseUrl }) => {
      try {
        const inicio = Date.now();
        const res = await rodarCli(["--url", baseUrl, "--timeout-ms", "500", "--json"], {
          ORQ_GATE_TOKEN: TOKEN_TESTE,
        });
        const duracaoMs = Date.now() - inicio;
        assert.equal(res.code, CODIGO_ERRO);
        assert.ok(duracaoMs < 2_000, `Deadline total sob gotejamento demorou demais: ${duracaoMs} ms`);
        assertSemVazamentoToken(res);
        assert.equal(JSON.parse(res.stdout).erro.codigo, "timeout");
      } finally {
        for (const iv of intervalos) clearInterval(iv);
      }
    });
  });

  test("HTTP 101 Switching Protocols em HTTP e em UDS retorna exit 2 (nunca 13) com --json válido", async () => {
    const responder101 = (socket) => {
      socket.once("data", () => {
        socket.write(
          "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n",
        );
      });
    };

    // (1) HTTP loopback
    const srvHttp = net.createServer(responder101);
    await new Promise((res, rej) => {
      srvHttp.once("error", rej);
      srvHttp.listen(0, "127.0.0.1", () => res());
    });
    const addr = srvHttp.address();
    const porta = typeof addr === "object" && addr ? addr.port : 0;
    try {
      const rJson = await rodarCli(["--url", `http://127.0.0.1:${porta}`, "--json"], {
        ORQ_GATE_TOKEN: TOKEN_TESTE,
      });
      assert.equal(rJson.code, CODIGO_ERRO, `Esperado exit 2 em HTTP 101, obteve ${rJson.code}`);
      assertSemVazamentoToken(rJson);
      const j = JSON.parse(rJson.stdout);
      assert.equal(j.ok, false);
      assert.equal(j.codigo_saida, 2);
      assert.equal(j.http_status, 101);

      const rTexto = await rodarCli(["--url", `http://127.0.0.1:${porta}`], {
        ORQ_GATE_TOKEN: TOKEN_TESTE,
      });
      assert.equal(rTexto.code, CODIGO_ERRO);
      assert.equal(rTexto.stdout, "");
      assert.match(rTexto.stderr, /101/);
      assertSemVazamentoToken(rTexto);
    } finally {
      await new Promise((res) => srvHttp.close(() => res()));
    }

    // (2) UDS
    await comTempDir("cg-101-", async (dir) => {
      const socketPath = join(dir, "u.sock");
      const srvUds = net.createServer(responder101);
      await new Promise((res, rej) => {
        srvUds.once("error", rej);
        srvUds.listen(socketPath, () => res());
      });
      try {
        const rUds = await rodarCli(["--socket", socketPath, "--json"]);
        assert.equal(rUds.code, CODIGO_ERRO, `Esperado exit 2 em UDS 101, obteve ${rUds.code}`);
        const j = JSON.parse(rUds.stdout);
        assert.equal(j.ok, false);
        assert.equal(j.codigo_saida, 2);
        assert.equal(j.transporte, "uds");
        assert.equal(j.http_status, 101);
      } finally {
        await new Promise((res) => srvUds.close(() => res()));
      }
    });
  });

  test("limite de corpo <= 64 KiB: aceita exatamente 64 KiB e recusa > 64 KiB (Content-Length, chunked e UTF-8 multi-byte) -> exit 2", async () => {
    const base = JSON.stringify({ ok: true, disponivel: true, motivo: "" });
    const faltaExato = MAX_CORPO_BYTES - Buffer.byteLength(base, "utf8");
    const corpoExato64k = JSON.stringify({ ok: true, disponivel: true, motivo: "a".repeat(faltaExato) });
    assert.equal(Buffer.byteLength(corpoExato64k, "utf8"), MAX_CORPO_BYTES);

    const corpoExcedente = JSON.stringify({ ok: true, disponivel: true, motivo: "b".repeat(faltaExato + 1) });
    assert.equal(Buffer.byteLength(corpoExcedente, "utf8"), MAX_CORPO_BYTES + 1);

    // Multi-byte UTF-8: string.length < 65536, mas Buffer.byteLength > 65536
    const motivoMultiByte = "é🚀".repeat(12_000); // 36.000 code units, 72.000 bytes UTF-8
    const corpoMultiByte = JSON.stringify({ ok: true, disponivel: true, motivo: motivoMultiByte });
    assert.ok(corpoMultiByte.length < MAX_CORPO_BYTES, "string.length deve ficar abaixo de 64 KiB");
    assert.ok(Buffer.byteLength(corpoMultiByte, "utf8") > MAX_CORPO_BYTES, "bytes UTF-8 devem exceder 64 KiB");

    await comServidorHttp((req, res) => {
      const u = new URL(req.url, "http://127.0.0.1");
      const slug = u.searchParams.get("slug");
      if (slug === "exato") {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(corpoExato64k, "utf8")),
        });
        res.end(corpoExato64k);
      } else if (slug === "cl-grande") {
        res.writeHead(200, {
          "Content-Type": "application/json",
          "Content-Length": String(Buffer.byteLength(corpoExcedente, "utf8")),
        });
        res.end(corpoExcedente);
      } else if (slug === "utf8-multibyte") {
        res.writeHead(200, { "Content-Type": "application/json" });
        const metade = Math.floor(corpoMultiByte.length / 2);
        res.write(corpoMultiByte.slice(0, metade));
        res.end(corpoMultiByte.slice(metade));
      } else {
        res.writeHead(200, { "Content-Type": "application/json" });
        const metade = Math.floor(corpoExcedente.length / 2);
        res.write(corpoExcedente.slice(0, metade));
        res.end(corpoExcedente.slice(metade));
      }
    }, async ({ baseUrl }) => {
      const ok64k = await rodarCli(["--url", baseUrl, "--slug", "exato"], { ORQ_GATE_TOKEN: TOKEN_TESTE });
      assert.equal(ok64k.code, 0, ok64k.stderr);
      assertSemVazamentoToken(ok64k);

      const clGrande = await rodarCli(["--url", baseUrl, "--slug", "cl-grande", "--json"], {
        ORQ_GATE_TOKEN: TOKEN_TESTE,
      });
      assert.equal(clGrande.code, CODIGO_ERRO);
      assert.equal(JSON.parse(clGrande.stdout).erro.codigo, "corpo_muito_grande");
      assertSemVazamentoToken(clGrande);

      const chunkGrande = await rodarCli(["--url", baseUrl, "--slug", "chunk-grande", "--json"], {
        ORQ_GATE_TOKEN: TOKEN_TESTE,
      });
      assert.equal(chunkGrande.code, CODIGO_ERRO);
      assert.equal(JSON.parse(chunkGrande.stdout).erro.codigo, "corpo_muito_grande");
      assertSemVazamentoToken(chunkGrande);

      const utf8Grande = await rodarCli(["--url", baseUrl, "--slug", "utf8-multibyte", "--json"], {
        ORQ_GATE_TOKEN: TOKEN_TESTE,
      });
      assert.equal(utf8Grande.code, CODIGO_ERRO);
      assert.equal(JSON.parse(utf8Grande.stdout).erro.codigo, "corpo_muito_grande");
      assertSemVazamentoToken(utf8Grande);
    });
  });

  test("JSON inválido, ok: false e contrato malformado com HTTP 200 retornam exit 2 sem vazar token", async () => {
    const casos = [
      { slug: "json-quebrado", corpo: "<html>nao-json</html>", erroEsperado: "json_invalido" },
      { slug: "ok-false", corpo: JSON.stringify({ ok: false, disponivel: false, motivo: "erro" }), erroEsperado: "resposta_nao_ok" },
      { slug: "disp-string", corpo: JSON.stringify({ ok: true, disponivel: "sim", motivo: "ok" }), erroEsperado: "contrato_invalido" },
      { slug: "motivo-vazio", corpo: JSON.stringify({ ok: true, disponivel: true, motivo: "   " }), erroEsperado: "contrato_invalido" },
      { slug: "sessao-array", corpo: JSON.stringify({ ok: true, disponivel: true, motivo: "ok", sessao: [] }), erroEsperado: "contrato_invalido" },
    ];

    await comServidorHttp((req, res) => {
      const slug = new URL(req.url, "http://127.0.0.1").searchParams.get("slug");
      const alvo = casos.find((c) => c.slug === slug);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(alvo ? alvo.corpo : "{}");
    }, async ({ baseUrl }) => {
      for (const c of casos) {
        const res = await rodarCli(["--url", baseUrl, "--slug", c.slug, "--json"], {
          ORQ_GATE_TOKEN: TOKEN_TESTE,
        });
        assert.equal(res.code, CODIGO_ERRO, `Caso ${c.slug} deveria falhar com exit 2`);
        assertSemVazamentoToken(res);
        assert.equal(JSON.parse(res.stdout).erro.codigo, c.erroEsperado);
      }
    });
  });

  test("UDS inexistente, symlink ou arquivo comum falham com exit 2", async () => {
    await comTempDir("cg-uds-err-", async (dir) => {
      const inexistente = join(dir, "nao-existe.sock");
      const r1 = await rodarCli(["--socket", inexistente, "--json"]);
      assert.equal(r1.code, CODIGO_ERRO);
      assert.equal(JSON.parse(r1.stdout).erro.codigo, "socket_indisponivel");

      const regular = join(dir, "comum.txt");
      writeFileSync(regular, "x\n");
      const r2 = await rodarCli(["--socket", regular, "--json"]);
      assert.equal(r2.code, CODIGO_ERRO);
      assert.equal(JSON.parse(r2.stdout).erro.codigo, "socket_invalido");

      const link = join(dir, "link.sock");
      symlinkSync(regular, link);
      const r3 = await rodarCli(["--socket", link, "--json"]);
      assert.equal(r3.code, CODIGO_ERRO);
      assert.equal(JSON.parse(r3.stdout).erro.codigo, "socket_symlink_recusado");
    });
  });
});

describe("chrome-online-gate: validações de segurança URL, token, CLI e anti-vazamento (TC7-18)", () => {
  test("http:// remoto, caminho/prefixo em --url e subterfúgios de loopback são recusados com exit 2; apenas origem loopback/https aceita", async () => {
    for (const valida of [
      "http://127.0.0.1:8080",
      "http://127.0.0.1:8080/",
      "http://[::1]:8080",
      "http://localhost:8080",
      "https://nucleo.exemplo.invalid",
      "https://nucleo.exemplo.invalid/",
      "https://nucleo.exemplo.invalid:8443",
    ]) {
      assert.ok(validarUrlBase(valida), `URL deveria ser aceita: ${valida}`);
    }

    const recusadas = [
      "http://nucleo.exemplo.invalid",
      "http://192.168.1.10:8080",
      "http://10.0.0.1:8080",
      "http://127.0.0.2:8080",
      "http://127.1:8080",
      "http://2130706433:8080",
      "http://0.0.0.0:8080",
      "http://localhost.evil.invalid:8080",
      "https://nucleo.exemplo.invalid/api/v1/conexoes/navegadores/extensao/disponibilidade",
      "https://nucleo.exemplo.invalid:8443/prefixo",
      "http://127.0.0.1:8080/sub/",
      "http://127.0.0.1:8080//",
      "https://nucleo.exemplo.invalid/..",
      "https://user:pass@nucleo.exemplo.invalid",
      "https://nucleo.exemplo.invalid?token=segredo",
      "https://nucleo.exemplo.invalid?",
      "https://nucleo.exemplo.invalid#frag",
      "https://nucleo.exemplo.invalid#",
      "http://127.0.0.1:8080//evil.invalid",
      "file:///etc/passwd",
    ];
    for (const ruim of recusadas) {
      const res = await rodarCli(["--url", ruim, "--json"], { ORQ_GATE_TOKEN: TOKEN_TESTE });
      assert.equal(res.code, CODIGO_ERRO, `URL deveria ser recusada: ${ruim}`);
      assertSemVazamentoToken(res);
    }

    const comCaminho = await rodarCli(
      ["--url", "https://nucleo.exemplo.invalid/api/v1/conexoes/navegadores/extensao/disponibilidade", "--json"],
      { ORQ_GATE_TOKEN: TOKEN_TESTE },
    );
    assert.equal(comCaminho.code, CODIGO_ERRO);
    assert.equal(JSON.parse(comCaminho.stdout).erro.codigo, "url_caminho_invalido");
  });

  test("falta de token em HTTPS/HTTP e segredos colados em flags/-t/--token/--token-env -> exit 2 com 0 vazamento", async () => {
    const semTokHttps = await rodarCli(["--url", "https://nucleo.exemplo.invalid", "--json"]);
    assert.equal(semTokHttps.code, CODIGO_ERRO);
    assert.equal(JSON.parse(semTokHttps.stdout).erro.codigo, "token_ausente");

    const semTokHttp = await rodarCli(["--url", "http://127.0.0.1:9999", "--json"]);
    assert.equal(semTokHttp.code, CODIGO_ERRO);
    assert.equal(JSON.parse(semTokHttp.stdout).erro.codigo, "token_ausente");

    const segredoIdent = "SEGREDO_COLADO_NAO_ECOAR_9988";
    const cenariosColados = [
      { args: ["--url", "https://nucleo.exemplo.invalid", "--token", TOKEN_TESTE], seg: TOKEN_TESTE },
      { args: ["--url", "https://nucleo.exemplo.invalid", `--token=${TOKEN_TESTE}`, "--json"], seg: TOKEN_TESTE },
      { args: ["--url", "https://nucleo.exemplo.invalid", "-t", TOKEN_TESTE], seg: TOKEN_TESTE },
      { args: ["--url", "https://nucleo.exemplo.invalid", `-t${segredoIdent}`, "--json"], seg: segredoIdent },
      { args: ["--url", "https://nucleo.exemplo.invalid", `--token${segredoIdent}`, "--json"], seg: segredoIdent },
      { args: ["--url", "https://nucleo.exemplo.invalid", `--token-extra=${segredoIdent}`, "--json"], seg: segredoIdent },
      { args: ["--url", "https://nucleo.exemplo.invalid", "--token-env", segredoIdent, "--json"], seg: segredoIdent },
      { args: ["--url", "https://nucleo.exemplo.invalid", `--token-env=${segredoIdent}`], seg: segredoIdent },
      { args: ["--url", "https://nucleo.exemplo.invalid", `--desconhecida=${segredoIdent}`, "--json"], seg: segredoIdent },
      { args: ["--url", "https://nucleo.exemplo.invalid", `--flag${segredoIdent}`, "--json"], seg: segredoIdent },
    ];
    for (const c of cenariosColados) {
      const res = await rodarCli(c.args);
      assert.equal(res.code, CODIGO_ERRO, `Esperado exit 2 para ${c.args.join(" ")}`);
      assertSemVazamentoToken(res, c.seg);
      if (c.args.includes("--json")) {
        const j = JSON.parse(res.stdout);
        assert.equal(j.ok, false);
        assert.equal(j.codigo_saida, 2);
      }
    }

    // Flag desconhecida simples pode ecoar apenas o nome seguro; nome fora da regex vira genérico
    const flagSimples = await rodarCli(["--foo-bar", "--json"]);
    assert.equal(flagSimples.code, CODIGO_ERRO);
    assert.equal(JSON.parse(flagSimples.stdout).erro.mensagem, "Flag desconhecida: --foo-bar");

    const flagEstranha = await rodarCli(["--fooBar123", "--json"]);
    assert.equal(flagEstranha.code, CODIGO_ERRO);
    assert.equal(JSON.parse(flagEstranha.stdout).erro.mensagem, "Flag desconhecida inválida.");
  });

  test("--token-arquivo recusa symlink, diretório, arquivo > 8 KiB, /proc/self/maps, FIFO (mkfifo) e quebra de linha -> exit 2", async () => {
    await comTempDir("cg-sym-", async (dir) => {
      const real = join(dir, "real.token");
      writeFileSync(real, `${TOKEN_TESTE}\n`, { mode: 0o600 });
      const sym = join(dir, "link.token");
      symlinkSync(real, sym);

      const resSym = await rodarCli(["--url", "https://nucleo.exemplo.invalid", "--token-arquivo", sym, "--json"]);
      assert.equal(resSym.code, CODIGO_ERRO);
      assert.equal(JSON.parse(resSym.stdout).erro.codigo, "token_arquivo_symlink");
      assertSemVazamentoToken(resSym);

      const resDir = await rodarCli(["--url", "https://nucleo.exemplo.invalid", "--token-arquivo", dir, "--json"]);
      assert.equal(resDir.code, CODIGO_ERRO);
      assert.equal(JSON.parse(resDir.stdout).erro.codigo, "token_arquivo_invalido");

      const grande = join(dir, "grande.token");
      writeFileSync(grande, "x".repeat(MAX_TOKEN_ARQUIVO_BYTES + 1), { mode: 0o600 });
      const resGrande = await rodarCli(["--url", "https://nucleo.exemplo.invalid", "--token-arquivo", grande, "--json"]);
      assert.equal(resGrande.code, CODIGO_ERRO);
      assert.equal(JSON.parse(resGrande.stdout).erro.codigo, "token_arquivo_grande");

      // procfs (st.size === 0 mas conteúdo real > 8 KiB) -> exige estritamente token_arquivo_grande
      let procMapsLegivel = false;
      try {
        accessSync("/proc/self/maps", fsConstants.R_OK);
        procMapsLegivel = true;
      } catch {
        procMapsLegivel = false;
      }
      if (procMapsLegivel) {
        const bytesReais = readFileSync("/proc/self/maps").length;
        const resProc = await rodarCli([
          "--url",
          "https://nucleo.exemplo.invalid",
          "--token-arquivo",
          "/proc/self/maps",
          "--json",
        ]);
        assert.equal(resProc.code, CODIGO_ERRO);
        const codProc = JSON.parse(resProc.stdout).erro.codigo;
        if (bytesReais > MAX_TOKEN_ARQUIVO_BYTES) {
          assert.equal(
            codProc,
            "token_arquivo_grande",
            `Esperado token_arquivo_grande para /proc/self/maps (${bytesReais} bytes), obteve: ${codProc}`,
          );
        } else {
          assert.equal(codProc, "token_invalido");
        }
      }

      // FIFO (mkfifo) — deve recusar rápido sem bloquear
      if (process.platform !== "win32") {
        const fifoPath = join(dir, "tok.fifo");
        const mk = spawnSync("mkfifo", [fifoPath], { encoding: "utf8" });
        assert.equal(mk.status, 0, `mkfifo falhou: ${mk.stderr}`);
        const inicioFifo = Date.now();
        const resFifo = await rodarCli([
          "--url",
          "https://nucleo.exemplo.invalid",
          "--token-arquivo",
          fifoPath,
          "--json",
        ]);
        const duracaoFifo = Date.now() - inicioFifo;
        assert.equal(resFifo.code, CODIGO_ERRO);
        assert.equal(JSON.parse(resFifo.stdout).erro.codigo, "token_arquivo_invalido");
        assert.ok(duracaoFifo < 1_000, `FIFO demorou demais: ${duracaoFifo} ms`);

        // Corrida atômica regular <-> FIFO (rename) exercitando O_NONBLOCK + fstat.isFile() sem travamento
        const regOrig = join(dir, "race-reg.token");
        writeFileSync(regOrig, `${TOKEN_TESTE}\n`, { mode: 0o600 });
        const alvoRace = join(dir, "race-alvo.token");
        linkSync(regOrig, alvoRace);

        const sab = new SharedArrayBuffer(4);
        const flagParar = new Int32Array(sab);
        const workerCodigo = `
          const { linkSync, renameSync, unlinkSync } = require("node:fs");
          const { parentPort, workerData } = require("node:worker_threads");
          const { dir, regOrig, fifoPath, alvoRace, sab } = workerData;
          const flag = new Int32Array(sab);
          const tmp = dir + "/race-swap.tmp";
          let vezFifo = true;
          parentPort.postMessage("pronto");
          while (Atomics.load(flag, 0) === 0) {
            try { unlinkSync(tmp); } catch {}
            linkSync(vezFifo ? fifoPath : regOrig, tmp);
            renameSync(tmp, alvoRace);
            vezFifo = !vezFifo;
          }
        `;
        const worker = new Worker(workerCodigo, {
          eval: true,
          workerData: { dir, regOrig, fifoPath, alvoRace, sab },
        });

        let iteracoes = 0;
        let acertouFstatFifo = 0;
        let acertouLstatFifo = 0;
        let acertouRegular = 0;
        const prazoFim = Date.now() + 800;
        try {
          await new Promise((res, rej) => {
            worker.once("message", res);
            worker.once("error", rej);
          });
          while (Date.now() < prazoFim && (iteracoes < 200 || acertouFstatFifo === 0)) {
            iteracoes++;
            const t0 = Date.now();
            try {
              const lido = lerTokenArquivo(alvoRace);
              assert.equal(lido, TOKEN_TESTE);
              acertouRegular++;
            } catch (err) {
              assert.equal(err.codigo, "token_arquivo_invalido", `Erro inesperado na corrida FIFO: ${err.codigo} (${err.message})`);
              if (err.message.includes("não é um arquivo regular")) {
                acertouFstatFifo++;
              } else {
                acertouLstatFifo++;
              }
            }
            const dt = Date.now() - t0;
            assert.ok(dt < 1_000, `Chamada durante corrida FIFO bloqueou por ${dt} ms`);
          }
        } finally {
          Atomics.store(flagParar, 0, 1);
          await worker.terminate();
        }
        assert.ok(iteracoes >= 200, `Poucas iterações na corrida FIFO: ${iteracoes}`);
        assert.ok(
          acertouFstatFifo > 0,
          `Corrida regular<->FIFO não atingiu janela O_NONBLOCK+fstat.isFile() (iter=${iteracoes}, reg=${acertouRegular}, lstat=${acertouLstatFifo})`,
        );
      }

      const multilinha = join(dir, "multi.token");
      writeFileSync(multilinha, `${TOKEN_TESTE}\nsegunda-linha\n`, { mode: 0o600 });
      const resMulti = await rodarCli([
        "--url",
        "https://nucleo.exemplo.invalid",
        "--token-arquivo",
        multilinha,
        "--json",
      ]);
      assert.equal(resMulti.code, CODIGO_ERRO);
      assert.equal(JSON.parse(resMulti.stdout).erro.codigo, "token_invalido");
      assertSemVazamentoToken(resMulti);
    });
  });

  test("valida --janela-s (10..=600), --codigo-offline (10|1), transporte ausente/conflitante e --ajuda isolado vs combinado", async () => {
    for (const janelaRuim of ["9", "601", "0", "-5", "90.5", "abc", ""]) {
      const r = await rodarCli(["--url", "https://nucleo.exemplo.invalid", "--janela-s", janelaRuim], {
        ORQ_GATE_TOKEN: TOKEN_TESTE,
      });
      assert.equal(r.code, CODIGO_ERRO, `--janela-s=${janelaRuim} deveria retornar exit 2`);
      assertSemVazamentoToken(r);
    }

    for (const codRuim of ["99", "0", "2", "-1", "abc"]) {
      const r = await rodarCli(["--url", "https://nucleo.exemplo.invalid", "--codigo-offline", codRuim], {
        ORQ_GATE_TOKEN: TOKEN_TESTE,
      });
      assert.equal(r.code, CODIGO_ERRO, `--codigo-offline=${codRuim} deveria retornar exit 2`);
      assertSemVazamentoToken(r);
    }

    const ausente = await rodarCli(["--json"]);
    assert.equal(ausente.code, CODIGO_ERRO);
    assert.equal(JSON.parse(ausente.stdout).erro.codigo, "transporte_ausente");

    const conflitoCli = await rodarCli(["--url", "http://127.0.0.1:8080", "--socket", "/tmp/x.sock", "--json"], {
      ORQ_GATE_TOKEN: TOKEN_TESTE,
    });
    assert.equal(conflitoCli.code, CODIGO_ERRO);
    assert.equal(JSON.parse(conflitoCli.stdout).erro.codigo, "transporte_conflitante");

    const conflitoEnv = await rodarCli(["--json"], {
      ORQ_NUCLEO_URL: "http://127.0.0.1:8080",
      ORQ_NUCLEO_SOCKET: "/tmp/x.sock",
      ORQ_GATE_TOKEN: TOKEN_TESTE,
    });
    assert.equal(conflitoEnv.code, CODIGO_ERRO);
    assert.equal(JSON.parse(conflitoEnv.stdout).erro.codigo, "transporte_conflitante");

    const conflitoTok = await rodarCli([
      "--url",
      "http://127.0.0.1:8080",
      "--token-env",
      "A",
      "--token-arquivo",
      "/tmp/a",
      "--json",
    ]);
    assert.equal(conflitoTok.code, CODIGO_ERRO);
    assert.equal(JSON.parse(conflitoTok.stdout).erro.codigo, "token_conflitante");

    for (const flagAjuda of ["--ajuda", "--help", "-h"]) {
      const ajuda = await rodarCli([flagAjuda]);
      assert.equal(ajuda.code, 0);
      assert.match(ajuda.stdout, /Uso:\s+chrome-online-gate\.mjs/);
    }

    for (const combinado of [
      ["--ajuda", "--socket", "/tmp/x.sock"],
      ["--socket", "/tmp/x.sock", "--ajuda", "--json"],
      ["--ajuda", "--url", "https://nucleo.exemplo.invalid"],
      ["--help", "--slug", "chrome-ana"],
      ["-h", "--json"],
    ]) {
      const r = await rodarCli(combinado);
      assert.equal(r.code, CODIGO_ERRO, `${combinado.join(" ")} deveria retornar exit 2`);
      if (combinado.includes("--json")) {
        assert.equal(JSON.parse(r.stdout).erro.codigo, "cli_invalida");
      }
    }
  });

  test("modo texto sanitiza controles C0/C1, quebras de linha e sequências ANSI em versao/motivo/slug/nome/estado", async () => {
    assert.equal(sanitizarTextoSaida("0.3.0\nFAKE\x1b[31m\x9b32m\x00"), "0.3.0 FAKE32m");

    await comServidorHttp((req, res) => {
      const slug = new URL(req.url, "http://127.0.0.1").searchParams.get("slug");
      res.writeHead(200, { "Content-Type": "application/json" });
      if (slug === "online-ansi") {
        res.end(
          JSON.stringify({
            ok: true,
            disponivel: true,
            motivo: "ok\nlinha-forjada\x1b[31m\x1b]0;titulo\x07",
            sessao: sessaoExemplo({
              slug: "chrome\tana\x1b[1m",
              versao: "0.3.0\nforjada\x1b[31m",
              nome: "Nome\x1b[32m\nX",
              estado: "ativo\x9b31m",
            }),
          }),
        );
      } else {
        res.end(
          JSON.stringify({
            ok: true,
            disponivel: false,
            motivo: "pausada\r\n\x1b[31mforjada",
            sessao: sessaoExemplo({ slug: "chrome\nana\x1b[0m" }),
          }),
        );
      }
    }, async ({ baseUrl }) => {
      const rOn = await rodarCli(["--url", baseUrl, "--slug", "online-ansi"], { ORQ_GATE_TOKEN: TOKEN_TESTE });
      assert.equal(rOn.code, 0);
      assert.equal(rOn.stderr, "");
      const linhaOn = rOn.stdout.replace(/\n$/, "");
      assert.equal(linhaOn.includes("\n"), false, `Saída deve ser linha única: ${JSON.stringify(rOn.stdout)}`);
      assert.equal(linhaOn.includes("\x1b"), false, `Não pode conter ESC cru: ${JSON.stringify(rOn.stdout)}`);
      assert.equal(/[\x00-\x1f\x7f-\x9f]/.test(linhaOn), false, `Contém controle C0/C1: ${JSON.stringify(linhaOn)}`);

      const rOff = await rodarCli(["--url", baseUrl, "--slug", "offline-ansi"], { ORQ_GATE_TOKEN: TOKEN_TESTE });
      assert.equal(rOff.code, CODIGO_OFFLINE_PADRAO);
      assert.equal(rOff.stderr, "");
      const linhaOff = rOff.stdout.replace(/\n$/, "");
      assert.equal(linhaOff.includes("\n"), false);
      assert.equal(linhaOff.includes("\x1b"), false);
      assert.equal(/[\x00-\x1f\x7f-\x9f]/.test(linhaOff), false);
    });
  });

  test("anti-vazamento em profundidade: token literal ou intercalado por ESC[0m/C0/C1 em motivo e versao é redigido em texto e --json", async () => {
    const q1 = Math.floor(TOKEN_TESTE.length / 4);
    const q2 = Math.floor(TOKEN_TESTE.length / 2);
    const q3 = Math.floor((TOKEN_TESTE.length * 3) / 4);
    const p1 = TOKEN_TESTE.slice(0, q1);
    const p2 = TOKEN_TESTE.slice(q1, q2);
    const p3 = TOKEN_TESTE.slice(q2, q3);
    const p4 = TOKEN_TESTE.slice(q3);

    const tokenIntercaladoMotivo = `${p1}\x1b[0m${p2}\x00${p3}\x9b${p4}`;
    const tokenIntercaladoVersao = `0.3.0-${p1}\x1b[31m${p2}\x1b]0;x\x07${p3}\x00${p4}`;

    await comServidorHttp((req, res) => {
      const slug = new URL(req.url, "http://127.0.0.1").searchParams.get("slug");
      res.writeHead(200, { "Content-Type": "application/json" });
      if (slug === "online-eco") {
        res.end(
          JSON.stringify({
            ok: true,
            disponivel: true,
            motivo: `ok ${TOKEN_TESTE}`,
            sessao: sessaoExemplo({ nome: `Chrome ${TOKEN_TESTE}` }),
          }),
        );
      } else if (slug === "online-intercalado") {
        res.end(
          JSON.stringify({
            ok: true,
            disponivel: true,
            motivo: `eco ${tokenIntercaladoMotivo}`,
            sessao: sessaoExemplo({ versao: tokenIntercaladoVersao }),
          }),
        );
      } else if (slug === "offline-intercalado") {
        res.end(
          JSON.stringify({
            ok: true,
            disponivel: false,
            motivo: `pausada ${tokenIntercaladoMotivo}`,
            sessao: sessaoExemplo({ versao: tokenIntercaladoVersao }),
          }),
        );
      } else {
        res.end(
          JSON.stringify({
            ok: true,
            disponivel: false,
            motivo: `pausada ${TOKEN_TESTE}`,
          }),
        );
      }
    }, async ({ baseUrl }) => {
      for (const [slug, esperado] of [
        ["online-eco", 0],
        ["offline-eco", 10],
        ["online-intercalado", 0],
        ["offline-intercalado", 10],
      ]) {
        const cliTexto = await rodarCli(["--url", baseUrl, "--slug", slug], {
          ORQ_GATE_TOKEN: TOKEN_TESTE,
        });
        assert.equal(cliTexto.code, esperado);
        assertSemVazamentoToken(cliTexto);
        assert.ok(cliTexto.stdout.includes("[REDACTED]"), `Modo texto deveria redigir em ${slug}: ${cliTexto.stdout}`);
        const linha = cliTexto.stdout.replace(/\n$/, "");
        assert.equal(/[\x00-\x1f\x7f-\x9f]/.test(linha), false, `Controle cru em ${slug}: ${JSON.stringify(linha)}`);

        const cliJson = await rodarCli(["--url", baseUrl, "--slug", slug, "--json"], {
          ORQ_GATE_TOKEN: TOKEN_TESTE,
        });
        assert.equal(cliJson.code, esperado);
        assertSemVazamentoToken(cliJson);
        assert.ok(cliJson.stdout.includes("[REDACTED]"), `Modo --json deveria redigir em ${slug}: ${cliJson.stdout}`);

        const api = await executarGate(["--url", baseUrl, "--slug", slug], envBaseLimpo({ ORQ_GATE_TOKEN: TOKEN_TESTE }));
        assert.equal(api.codigo_saida, esperado);
        assert.equal(JSON.stringify(api).includes(TOKEN_TESTE), false);
      }
    });
  });
});

describe("chrome-online-gate: varredura estática TC7-18 (zero SQLite e zero violações das 16 regras de higiene)", () => {
  test("scripts/chrome-online-gate.mjs tem 0 ocorrências de sqlite/.db/SELECT /PRAGMA e 0 violações de REGRAS_HIGIENE", () => {
    const codigo = readFileSync(SCRIPT_GATE, "utf8");
    const linhas = codigo.split("\n");

    assert.ok(codigo.startsWith("#!/usr/bin/env node\n"), "Script deve começar com shebang node");
    const st = statSync(SCRIPT_GATE);
    assert.ok((st.mode & 0o111) !== 0, "Script deve ter permissão de execução");

    const proibidosBanco = [
      { id: "sqlite", re: /sqlite/i },
      { id: "extensao_db", re: /\.db\b/i },
      { id: "select_sql", re: /\bSELECT\s+/i },
      { id: "pragma_sql", re: /\bPRAGMA\b/i },
      { id: "better_sqlite3", re: /better-sqlite3/i },
      { id: "node_sqlite", re: /node:sqlite/i },
    ];

    for (const regra of proibidosBanco) {
      const m = regra.re.exec(codigo);
      assert.equal(m, null, `Ocorrência proibida (${regra.id}) encontrada em chrome-online-gate.mjs: ${m?.[0]}`);
    }

    assert.equal(REGRAS_HIGIENE.length, 16, "Esperadas exatamente 16 regras em REGRAS_HIGIENE");
    for (const regra of REGRAS_HIGIENE) {
      for (let i = 0; i < linhas.length; i++) {
        regra.re.lastIndex = 0;
        const m = regra.re.exec(linhas[i]);
        assert.equal(
          m,
          null,
          `Violação de higiene [${regra.grupo}/${regra.id}] na linha ${i + 1}: ${m?.[0]}`,
        );
      }
    }
  });
});
