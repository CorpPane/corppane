import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import vm from "node:vm";
import { gzipSync } from "node:zlib";

import {
  criarPonteNativa,
  instalarPonteNativa,
  registrarPoliticaTrustedTypes,
} from "../desktop/ponte/nativo-desktop.mjs";

const ESTE_DIR = dirname(fileURLToPath(import.meta.url));
const RAIZ_REPO = resolve(ESTE_DIR, "..");
const ISOLATION_JS_PATH = join(RAIZ_REPO, "desktop", "isolation-dist", "isolation.js");
const PONTE_JS_PATH = join(RAIZ_REPO, "desktop", "ponte", "nativo-desktop.mjs");
const PERM_TOML_PATH = join(RAIZ_REPO, "desktop", "permissions", "orquestrador-ponte-fechada.toml");

function lerComandosPermissaoToml() {
  const txt = readFileSync(PERM_TOML_PATH, "utf8");
  const m = /commands\.allow\s*=\s*\[([\s\S]*?)\]/m.exec(txt);
  assert.ok(m, "commands.allow nao encontrado em orquestrador-ponte-fechada.toml");
  return [...m[1].matchAll(/"([^"]+)"/g)].map((x) => x[1]);
}

function carregarHookIsolamentoEmVm() {
  const src = readFileSync(ISOLATION_JS_PATH, "utf8");
  const ctx = vm.createContext({ URL });
  vm.runInContext(src, ctx, { filename: "isolation.js" });
  return {
    ctx,
    hook: ctx.__TAURI_ISOLATION_HOOK__,
  };
}

const CONTRATO_BASE_ESPERADO = {
  api: ["chamar", "abrirFluxo", "fecharFluxo", "sincronizarDelta"],
  auth: ["estadoSessao", "parearComCodigo", "entrarPrimeiraVez", "verificarDoisPassos", "confirmarNivel3", "sair"],
  push: ["registrar", "revogar", "definirBadge"],
  navegacao: ["abrirExterno", "abrirAppIsolado", "registrarManipuladorVoltar"],
  arquivos: ["baixarRota", "urlMidiaLocal", "uploadResumivel"],
  share: ["enviar", "consumirPendente", "limparPendentes"],
  aparencia: ["sincronizarTema"],
  privacidade: ["definirTelaSegura", "copiarSensivel"],
  audio: ["estadoPermissao", "pedirPermissao", "iniciarGravacao", "pararGravacao"],
  haptics: ["tocar"],
  desktop: [
    "atualizarBandeja",
    "bandeja",
    "responderFechamento",
    "abrirNoExplorer",
    "abrirAppFilha",
    "dndOpaco",
    "atalhos",
    "fechamentoM4",
  ],
};

const CAPACIDADES_CM42_ESPERADAS = [
  "http_nativo",
  "sse_nativo",
  "midia_nativa",
  "push",
  "haptics",
  "share_entrada",
  "share_saida",
  "download_nativo",
  "abrir_externo",
  "status_bar",
  "microfone_nativo",
  "botao_voltar",
  "biometria_nivel3",
  "tela_segura",
  "clipboard_sensivel",
  "ciclo_vida",
  "cache_cifrado",
];

const VETORES_URL_SEC_W2_INVALIDOS = [
  "http://exemplo.com/seguro",
  "javascript:alert(1)",
  "data:text/html,<svg>",
  "file:///C:/Windows/win.ini",
  "blob:https://exemplo.com/123",
  "tauri://localhost/index.html",
  "ipc://localhost/cmd",
  "https://usuario:segredo@exemplo.com/",
  "https://usuario@exemplo.com/",
  "https://exemplo.com:443/path",
  "https://exemplo.com:/path",
  "https://exemplo.com:8443/path",
  "https://127.0.0.1/api",
  "https://sub.localhost/api",
  "https://xn--pypal-4ve.com/",
  "https://exemplo.com\\@atacante.com/",
  "https://-invalido.com/",
  "https://invalido-.com/",
  "https://exemplo.com/a\nb",
];

const ID_OPACO_VALIDO_22 = "arq_0123456789abcdefgh";

test("orcamento: desktop/ponte/nativo-desktop.mjs <= 3.072 B em Node zlib -9 e GNU gzip -9 (D2C-08)", () => {
  const buf = readFileSync(PONTE_JS_PATH);
  const nodeGz = gzipSync(buf, { level: 9 }).length;
  const gnuGz = execFileSync("gzip", ["-9", "-c", PONTE_JS_PATH]).length;
  assert.ok(nodeGz <= 3072, `Node zlib -9 (${nodeGz} B) excedeu 3072 B`);
  assert.ok(gnuGz <= 3072, `GNU gzip -9 (${gnuGz} B) excedeu 3072 B`);
});

test("isolation.js em node:vm: hook congelado, allowlist fechada dos 34 comandos (TOML) e eventos estritos", () => {
  const { ctx, hook } = carregarHookIsolamentoEmVm();
  assert.equal(typeof hook, "function");
  assert.equal(Object.isFrozen(hook), true);

  const desc = Object.getOwnPropertyDescriptor(ctx, "__TAURI_ISOLATION_HOOK__");
  assert.equal(desc.writable, false);
  assert.equal(desc.configurable, false);

  const perms = lerComandosPermissaoToml();
  assert.equal(perms.length, 34);

  const payloadsPorCmd = {
    nucleo_api_chamar: { rota: "/api/v1/conversas", metodo: "GET", visto_ate_evento_id: "g1:42" },
    nucleo_api_abrir_fluxo: { rota: "/api/v1/eventos/fluxo", ultimo_evento_id: "g1:0" },
    nucleo_auth_parear_com_codigo: {
      host: "https://portal.exemplo.com",
      segredo_ou_codigo: "ABCD123456",
      fp_servidor: "sha256:0123456789abcdef",
      nome_aparelho: "Estacao-Win11",
    },
    nucleo_auth_entrar_primeira_vez: {
      host: "https://portal.exemplo.com",
      pessoa: "admin",
      senha: "senha-forte-primeira-entrada",
    },
    nucleo_auth_confirmar_nivel3: { desafio_id: "des-123" },
    nucleo_navegacao_abrir_externo: { url: "https://portal.exemplo.com/ajuda" },
    nucleo_navegacao_abrir_app_isolado: { slug: "meu-app", nome: "Meu App" },
    nucleo_arquivos_baixar_rota: { rota: "/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2Flogo.png", mime: "image/png" },
    nucleo_share_enviar: { titulo: "Nota", texto: "Resumo", url: "https://portal.exemplo.com/item" },
    nucleo_desktop_responder_fechamento: { acao: "minimizar" },
    nucleo_desktop_abrir_no_explorer: { caminho_local: "C:\\Projetos\\workspace" },
    nucleo_desktop_abrir_app_filha: { slug: "painel-notas", nome: "Notas" },
    nucleo_desktop_dnd_opaco: { arquivo_local_id: ID_OPACO_VALIDO_22 },
    nucleo_desktop_atalhos: { atalhos: ["Ctrl+Shift+Space", "Alt+N"] },
    nucleo_desktop_fechamento_m4: { modo: "verificar" },
  };

  for (const cmd of perms) {
    const msg = { cmd, callback: 1, error: 2, payload: payloadsPorCmd[cmd] ?? {} };
    const res = hook(msg);
    assert.equal(res.cmd, cmd);
  }

  // Eventos permitidos somente com target { kind: "Webview", label: "principal" } e handler/eventId inteiros >= 0 (D2C-06)
  assert.equal(
    hook({
      cmd: "plugin:event|listen",
      callback: 1,
      error: 2,
      payload: { event: "desktop:atalho", target: { kind: "Webview", label: "principal" }, handler: 7 },
    }).cmd,
    "plugin:event|listen",
  );
  assert.equal(
    hook({
      cmd: "plugin:event|unlisten",
      callback: 1,
      error: 2,
      payload: { event: "desktop:atalho", eventId: 0 },
    }).cmd,
    "plugin:event|unlisten",
  );

  // D2C-06: string "principal" (AnyLabel) e handler/eventId invalidos devem ser rejeitados
  assert.throws(
    () =>
      hook({
        cmd: "plugin:event|listen",
        payload: { event: "desktop:atalho", target: "principal", handler: 7 },
      }),
    /isolamento:alvo_evento_proibido/,
  );
  assert.throws(
    () =>
      hook({
        cmd: "plugin:event|listen",
        payload: { event: "desktop:atalho", target: { kind: "Webview", label: "principal" }, handler: "7" },
      }),
    /isolamento:payload_invalido/,
  );
  assert.throws(
    () =>
      hook({
        cmd: "plugin:event|unlisten",
        payload: { event: "desktop:atalho", eventId: -1 },
      }),
    /isolamento:payload_invalido/,
  );

  // Comandos fora da allowlist falham fechado
  for (const cmdProibido of [
    "plugin:fs|read_file",
    "plugin:shell|execute",
    "plugin:http|fetch",
    "plugin:event|emit",
    "plugin:opener|open_url",
    "nucleo_inexistente",
    "",
  ]) {
    assert.throws(() => hook({ cmd: cmdProibido, payload: {} }), /isolamento:comando_proibido/);
  }
});

test("isolation.js em node:vm: fecha os 4 bypasses D2C-04, contexto D2C-02, rotas D2C-03 e vetores D2C-06", () => {
  const { hook } = carregarHookIsolamentoEmVm();

  // --- D2C-04 (1): options.headers formato tupla HeadersInit e objeto ---
  assert.throws(
    () =>
      hook({
        cmd: "nucleo_api_chamar",
        payload: { rota: "/api/v1/estado" },
        options: { headers: [["Authorization", "Bearer vazado"], ["Cookie", "sid=1"], ["Sec-Fetch-Site", "none"]] },
      }),
    /isolamento:cabecalho_proibido/,
  );
  assert.throws(
    () =>
      hook({
        cmd: "nucleo_api_chamar",
        payload: { rota: "/api/v1/estado" },
        options: { headers: { Authorization: "Bearer vazado" } },
      }),
    /isolamento:cabecalho_proibido/,
  );
  // Cabecalhos da allowlist em ambos os formatos passam
  assert.equal(
    hook({
      cmd: "nucleo_api_chamar",
      payload: { rota: "/api/v1/estado", cabecalhos: { "Content-Type": "application/json", Range: "bytes=0-10" } },
      options: { headers: [["Accept", "application/json"], ["Idempotency-Key", "req-1"]] },
    }).cmd,
    "nucleo_api_chamar",
  );

  // --- D2C-04 (2): propriedades extras de topo no envelope IPC ---
  assert.throws(
    () =>
      hook({
        cmd: "nucleo_api_chamar",
        payload: { rota: "/api/v1/estado" },
        headers: { Authorization: "Bearer vazado" },
      }),
    /isolamento:envelope_invalido/,
  );
  assert.throws(
    () =>
      hook({
        cmd: "nucleo_auth_estado_sessao",
        payload: {},
        extra: JSON.parse('{"__proto__":{"poluido":true}}'),
      }),
    /isolamento:envelope_invalido/,
  );
  assert.throws(
    () => hook({ cmd: "nucleo_auth_estado_sessao", callback: -1, payload: {} }),
    /isolamento:envelope_invalido/,
  );

  // --- D2C-04 (3): normalizacao de chaves de segredo (avisos_ler_token, auth_token, bearer_token, x_authorization, access__token) ---
  const chavesSegredo = [
    "access_token",
    "accessToken",
    "access__token",
    "avisos_ler_token",
    "auth_token",
    "bearer_token",
    "x_authorization",
    "refresh_token",
    "dpop",
    "dpop_proof",
    "authorization",
    "cookie",
    "set-cookie",
    "chave_privada",
    "private_key",
    "senha",
    "password",
    "secret",
    "api_key",
    "x-api-key",
    "orq_at",
    "orq_rt",
    "__Host-motor_web",
    "__Secure-motor_midia",
    "jwt",
    "bilhete",
  ];
  for (const chave of chavesSegredo) {
    assert.throws(
      () => hook({ cmd: "nucleo_desktop_atualizar_bandeja", payload: { [chave]: "valor" } }),
      /isolamento:segredo_proibido/,
      `Deveria bloquear chave top-level: ${chave}`,
    );
    assert.throws(
      () => hook({ cmd: "nucleo_desktop_atualizar_bandeja", payload: { aninhado: [{ [chave]: "valor" }] } }),
      /isolamento:segredo_proibido/,
      `Deveria bloquear chave aninhada: ${chave}`,
    );
  }
  assert.throws(
    () => hook({ cmd: "nucleo_api_chamar", payload: { rota: "/api/v1/itens?avisos_ler_token=vazado" } }),
    /isolamento:segredo_proibido/,
  );

  // --- D2C-04 (4): payload.cabecalhos bloqueia cabecalhos sensiveis/forjados ---
  for (const hdrRuim of [
    { "Sec-Fetch-Site": "none" },
    { "X-Nivel3-Desafio-Id": "forjado" },
    { "X-Nucleo-Tema": "escuro" },
    { Origin: "https://evil.example" },
    { Referer: "https://evil.example/" },
    { Host: "evil.example" },
    { "Transfer-Encoding": "chunked" },
    [["Authorization", "Bearer vazado"]],
    [["DPoP", "prova"]],
  ]) {
    assert.throws(
      () => hook({ cmd: "nucleo_api_chamar", payload: { rota: "/api/v1/estado", cabecalhos: hdrRuim } }),
      /isolamento:cabecalho_proibido/,
    );
  }

  // --- D2C-02: entrada escopada para entrarPrimeiraVez, parearComCodigo e corpo de api.chamar ---
  assert.equal(
    hook({
      cmd: "nucleo_auth_entrar_primeira_vez",
      payload: { host: "https://portal.exemplo.com", pessoa: "admin", senha: "minha-senha-secreta" },
    }).cmd,
    "nucleo_auth_entrar_primeira_vez",
  );
  assert.throws(
    () =>
      hook({
        cmd: "nucleo_auth_entrar_primeira_vez",
        payload: { host: "https://portal.exemplo.com", pessoa: "admin", senha: "x", access_token: "vazado" },
      }),
    /isolamento:segredo_proibido/,
  );
  assert.equal(
    hook({
      cmd: "nucleo_api_chamar",
      payload: {
        metodo: "POST",
        rota: "/api/v1/chaves",
        corpo: { nome: "OPENAI_KEY", secret_value: "123", key: "abc", senha: "xyz" },
      },
    }).cmd,
    "nucleo_api_chamar",
  );
  // Prototype pollution dentro de corpo ainda e bloqueada!
  assert.throws(
    () =>
      hook({
        cmd: "nucleo_api_chamar",
        payload: { metodo: "POST", rota: "/api/v1/chaves", corpo: JSON.parse('{"__proto__":{"p":1}}') },
      }),
    /isolamento:prototipo_proibido/,
  );

  // --- D2C-03: rotas com %2F/@ na query permitidas; traversal/../%2e%2e/%252e/%00/absoluto na query bloqueados ---
  assert.equal(
    hook({
      cmd: "nucleo_api_chamar",
      payload: { rota: "/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2Flogo.png" },
    }).cmd,
    "nucleo_api_chamar",
  );
  assert.equal(
    hook({
      cmd: "nucleo_api_chamar",
      payload: { rota: "/api/v1/areas/trabalho/arquivos/conteudo?caminho=foto@2x.png" },
    }).cmd,
    "nucleo_api_chamar",
  );
  for (const rotaRuim of [
    "/api/v1/areas/trabalho/arquivos/conteudo?caminho=../segredo.txt",
    "/api/v1/areas/trabalho/arquivos/conteudo?caminho=%2e%2e/segredo.txt",
    "/api/v1/areas/trabalho/arquivos/conteudo?caminho=%252e%252e/segredo.txt",
    "/api/v1/areas/trabalho/arquivos/conteudo?caminho=ok.png%00.txt",
    "/api/v1/areas/trabalho/arquivos/conteudo?caminho=/etc/passwd",
    "/api/v1/areas/trabalho/arquivos/conteudo?caminho=a%5cb",
    "/api/v1/a@b/x",
    "/api/v1/a%2fb/x",
    "/api/v1/x?a=1?b=2",
  ]) {
    assert.throws(
      () => hook({ cmd: "nucleo_api_chamar", payload: { rota: rotaRuim } }),
      /isolamento:rota_invalida/,
      `Rota deveria ser bloqueada: ${rotaRuim}`,
    );
  }

  // --- D2C-06 & D2C-08: ABNT2 (Alt+Numpad/dead keys), ID opaco >= 22, UNC/aspas/curingas Explorer, DoS 2 MiB, cursor g1:01 ---
  for (const atalhoRuim of ["Ctrl+Alt+K", "Alt+Ctrl+Q", "AltGr+W", "Alt+Numpad1", "Ctrl+´", "dead_acute", "Shift+^", "Ctrl+¨"]) {
    assert.throws(
      () => hook({ cmd: "nucleo_desktop_atalhos", payload: { atalhos: [atalhoRuim] } }),
      /isolamento:atalho_abnt2_proibido/,
      `Atalho ABNT2 deveria falhar: ${atalhoRuim}`,
    );
  }
  assert.throws(
    () => hook({ cmd: "nucleo_desktop_dnd_opaco", payload: { arquivo_local_id: "12345678" } }),
    /isolamento:id_opaco_invalido/,
  );
  for (const caminhoRuim of [
    "\\\\evil.example\\share\\x.exe",
    "//evil.example/share/x.exe",
    '"C:\\temp\\a.txt" /e,calc.exe',
    "C:\\temp\\*.exe",
    "C:\\temp\\a?.txt",
    "C:\\a\\..\\b",
    "C:\\a & calc",
  ]) {
    assert.throws(
      () => hook({ cmd: "nucleo_desktop_abrir_no_explorer", payload: { caminho_local: caminhoRuim } }),
      /isolamento:caminho_invalido/,
      `Caminho Explorer deveria falhar: ${caminhoRuim}`,
    );
  }
  assert.throws(
    () => hook({ cmd: "nucleo_api_chamar", payload: { metodo: "POST", rota: "/api/v1/x", corpo: { texto: "a".repeat(2 * 1024 * 1024) } } }),
    /isolamento:payload_excessivo/,
  );
  assert.throws(
    () => hook({ cmd: "nucleo_api_chamar", payload: { rota: "/api/v1/x", visto_ate_evento_id: "g1:01" } }),
    /isolamento:cursor_invalido/,
  );

  // Getter TOCTOU, binario cru, ciclo, Nivel 3 e M4
  const comGetter = {};
  Object.defineProperty(comGetter, "rota", { enumerable: true, get: () => "/api/v1/ok" });
  assert.throws(() => hook({ cmd: "nucleo_api_chamar", payload: comGetter }), /isolamento:getter_proibido/);
  assert.throws(() => hook({ cmd: "nucleo_desktop_atualizar_bandeja", payload: new Uint8Array([1, 2]) }), /isolamento:binario_nao_permitido/);
  const ciclo = {};
  ciclo.self = ciclo;
  assert.throws(() => hook({ cmd: "nucleo_desktop_atualizar_bandeja", payload: ciclo }), /isolamento:ciclo_proibido/);
  assert.throws(() => hook({ cmd: "nucleo_auth_confirmar_nivel3", payload: { desafio_id: "d1", texto: "spoof" } }), /isolamento:nivel3_apenas_desafio_id/);
  assert.throws(() => hook({ cmd: "nucleo_desktop_fechamento_m4", payload: { modo: "limpar", confirmado: false } }), /isolamento:m4_confirmacao_obrigatoria/);
});

test("nativo-desktop.mjs: paridade 1:1, defaults CM-42.2, esquema orq-midia, preservacao de entrada D2C-02 e zero vazamento na saida", async () => {
  const criadas = [];
  const attrs = {};
  const fakeGlobal = {
    document: { documentElement: { setAttribute: (k, v) => { attrs[k] = v; } } },
    trustedTypes: {
      createPolicy: (nome, regras) => {
        criadas.push({ nome, regras });
        return regras;
      },
    },
  };

  const chamadas = [];
  let emitirEvento = null;
  const transporte = {
    invocar: async (metodo, args) => {
      chamadas.push({ metodo, args });
      return {
        ok: true,
        dados: {
          id: "ok-1",
          access_token: "VAZOU",
          avisos_ler_token: "VAZOU",
          nested: { refresh_token: "VAZOU", dpop: "VAZOU", chave_privada: "VAZOU" },
        },
        authorization: "Bearer segredo",
        cookie: "__Host-motor_web=123",
        senha: "123",
      };
    },
    assinarEventos: (cb) => { emitirEvento = cb; },
  };

  const ponte = instalarPonteNativa({ globalObj: fakeGlobal, transporte });
  assert.equal(ponte.versao_ponte, 1);
  assert.equal(ponte.plataforma, "desktop");
  assert.equal(attrs["data-plataforma"], "desktop");

  // Imutabilidade da ponte e propriedade global
  assert.equal(Object.isFrozen(ponte), true);
  assert.equal(Object.isFrozen(ponte.capacidades), true);
  const desc = Object.getOwnPropertyDescriptor(fakeGlobal, "orquestradorNativo");
  assert.equal(desc.writable, false);
  assert.equal(desc.configurable, false);
  assert.equal(instalarPonteNativa({ globalObj: fakeGlobal, transporte }), ponte);

  // D2C-08: defaults de capacidades Desktop coerentes com CM-42.2
  assert.deepEqual(Object.keys(ponte.capacidades), CAPACIDADES_CM42_ESPERADAS);
  for (const capOff of ["haptics", "status_bar", "botao_voltar", "share_entrada", "share_saida", "microfone_nativo"]) {
    assert.equal(ponte.capacidades[capOff], false, `Capacidade mobile-only deveria ser false no Desktop: ${capOff}`);
  }
  for (const capOn of ["http_nativo", "sse_nativo", "midia_nativa", "push", "download_nativo", "abrir_externo", "biometria_nivel3", "tela_segura", "clipboard_sensivel", "ciclo_vida", "cache_cifrado"]) {
    assert.equal(ponte.capacidades[capOn], true, `Capacidade Desktop deveria ser true: ${capOn}`);
  }

  // Trusted Types "nucleo"
  assert.equal(criadas.length >= 1 && criadas[0].nome === "nucleo", true);
  const politica = registrarPoliticaTrustedTypes(fakeGlobal);
  assert.equal(politica.createScriptURL("/sw.js"), "/sw.js");
  assert.equal(politica.createScriptURL("/ativos/app.mjs"), "/ativos/app.mjs");
  assert.throws(() => politica.createScriptURL("https://cdn.exemplo.com/x.js"));
  assert.throws(() => politica.createScriptURL("/ativos/../mal.js"));
  assert.throws(() => politica.createScriptURL("//evil.com/x.js"));

  // Paridade 1:1 de namespaces e metodos
  for (const [ns, metodos] of Object.entries(CONTRATO_BASE_ESPERADO)) {
    assert.ok(ponte[ns], `Namespace ausente: ${ns}`);
    assert.equal(Object.isFrozen(ponte[ns]), true, `Namespace nao congelado: ${ns}`);
    for (const m of metodos) {
      assert.equal(typeof ponte[ns][m], "function", `Metodo ausente: ${ns}.${m}`);
    }
  }

  // D2C-02: entrada preserva senha em entrarPrimeiraVez e campos de formulario em api.chamar; saida higieniza tokens!
  await ponte.auth.entrarPrimeiraVez({ host: "https://portal.exemplo.com", pessoa: "admin", senha: "minha-senha-secreta" });
  assert.deepEqual(chamadas[0], {
    metodo: "auth.entrarPrimeiraVez",
    args: { host: "https://portal.exemplo.com/", pessoa: "admin", senha: "minha-senha-secreta" },
  });

  const resp = await ponte.api.chamar({
    metodo: "POST",
    rota: "/api/v1/chaves",
    corpo: { nome: "OPENAI_KEY", secret_value: "123", key: "abc", senha: "xyz" },
    visto_ate_evento_id: "g1:99",
  });
  assert.deepEqual(resp, { ok: true, dados: { id: "ok-1", nested: {} } });
  assert.deepEqual(chamadas[1].args.corpo, { nome: "OPENAI_KEY", secret_value: "123", key: "abc", senha: "xyz" });

  // GET/HEAD nunca enviam corpo
  await ponte.api.chamar({ metodo: "GET", rota: "/api/v1/conversas", corpo: { ignorar: true } });
  assert.equal("corpo" in chamadas[2].args, false);

  // Confirmacao Nivel 3 envia EXCLUSIVAMENTE desafio_id
  await ponte.auth.confirmarNivel3({ desafio_id: "des-42", titulo: "falso", resumo: "spoof" });
  assert.deepEqual(chamadas[3], { metodo: "auth.confirmarNivel3", args: { desafio_id: "des-42" } });

  // Sanitizacao de eventos recebidos (incluindo avisos_ler_token)
  const recebidos = [];
  const off = ponte.ouvir("desktop:arquivos_soltos", (d) => recebidos.push(d));
  emitirEvento("desktop:arquivos_soltos", { arquivo_local_id: ID_OPACO_VALIDO_22, access_token: "vazou", avisos_ler_token: "vazou" });
  assert.deepEqual(recebidos, [{ arquivo_local_id: ID_OPACO_VALIDO_22 }]);
  off();
  emitirEvento("desktop:arquivos_soltos", { arquivo_local_id: ID_OPACO_VALIDO_22 });
  assert.equal(recebidos.length, 1);

  // D2C-01 + D2C-03: urlMidiaLocal com esquema dedicado http://orq-midia.localhost, query %2F/@ permitida e traversal/null bloqueados
  assert.equal(
    ponte.arquivos.urlMidiaLocal("/api/v1/midias/abcdefghijklmnopqrstuv"),
    "http://orq-midia.localhost/api/v1/midias/abcdefghijklmnopqrstuv",
  );
  assert.equal(
    ponte.arquivos.urlMidiaLocal("/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2Flogo.png"),
    "http://orq-midia.localhost/api/v1/areas/trabalho/arquivos/conteudo?caminho=midia%2Flogo.png",
  );
  assert.equal(
    ponte.arquivos.urlMidiaLocal("/api/v1/areas/trabalho/arquivos/conteudo?caminho=foto@2x.png"),
    "http://orq-midia.localhost/api/v1/areas/trabalho/arquivos/conteudo?caminho=foto@2x.png",
  );
  assert.throws(() => ponte.arquivos.urlMidiaLocal("/api/v1/midias/curto"));
  assert.throws(() => ponte.arquivos.urlMidiaLocal("/api/v1/areas/trabalho/arquivos/conteudo?caminho=../segredo.txt"));
  assert.throws(() => ponte.arquivos.urlMidiaLocal("/api/v1/areas/trabalho/arquivos/conteudo?caminho=%2e%2e/segredo.txt"));
  assert.throws(() => ponte.arquivos.urlMidiaLocal("/api/v1/areas/trabalho/arquivos/conteudo?caminho=ok.png%00.txt"));
  assert.throws(() => ponte.arquivos.urlMidiaLocal("/api/v1/areas/trabalho/arquivos/conteudo?avisos_ler_token=1"));
});

test("nativo-desktop.mjs: integracao ponta-a-ponta com __TAURI_INTERNALS__ + isolation.js em node:vm + cleanup ouvir() D2C-08", async () => {
  const { hook } = carregarHookIsolamentoEmVm();
  const invocados = [];
  const callbacks = new Map();
  const unregistered = [];
  let nextCbId = 1;
  let nextEventId = 100;
  let falharProximoListen = false;

  const fakeGlobal = {
    __TAURI_INTERNALS__: {
      transformCallback: (fn) => {
        const id = nextCbId++;
        callbacks.set(id, fn);
        return id;
      },
      unregisterCallback: (id) => {
        unregistered.push(id);
        callbacks.delete(id);
      },
      invoke: async (cmd, payload) => {
        const aprovado = hook({ cmd, callback: 1, error: 2, payload });
        invocados.push({ cmd: aprovado.cmd, payload: JSON.parse(JSON.stringify(aprovado.payload)) });
        if (cmd === "plugin:event|listen") {
          if (falharProximoListen) {
            falharProximoListen = false;
            throw new Error("falha_simulada_listen");
          }
          return nextEventId++;
        }
        return { ok: true, cmd: aprovado.cmd, access_token: "deve_sumir" };
      },
    },
  };

  const ponte = criarPonteNativa({ globalObj: fakeGlobal });

  // D2C-02 ponta-a-ponta: entrarPrimeiraVez com senha + POST /api/v1/chaves atravessam __TAURI_INTERNALS__ e isolation.js!
  await ponte.auth.entrarPrimeiraVez({ host: "https://portal.exemplo.com", pessoa: "admin", senha: "minha-senha-secreta" });
  await ponte.api.chamar({
    metodo: "POST",
    rota: "/api/v1/chaves",
    corpo: { nome: "OPENAI_KEY", secret_value: "123", key: "abc", senha: "xyz" },
  });
  // Extensoes Desktop + privacidade + sincronizarDelta
  const r1 = await ponte.desktop.bandeja({ nao_lidos: 3, topologia: "no" });
  assert.deepEqual(r1, { ok: true, cmd: "nucleo_desktop_atualizar_bandeja" });
  await ponte.desktop.atualizarBandeja({ nao_lidos: 0, topologia: "sozinho" });
  await ponte.desktop.responderFechamento("minimizar");
  await ponte.desktop.abrirNoExplorer("C:\\Users\\ana\\Projetos");
  await ponte.desktop.abrirAppFilha({ slug: "meu-app", nome: "Meu App" });
  await ponte.desktop.dndOpaco(ID_OPACO_VALIDO_22);
  await ponte.desktop.atalhos({ atalhos: ["Ctrl+Shift+Space", "Ctrl+Shift+D", "Alt+N"] });
  await ponte.desktop.fechamentoM4({ modo: "verificar" });
  await ponte.desktop.fechamentoM4({ modo: "limpar", confirmado: true });
  await ponte.privacidade.definirTelaSegura(true);
  await ponte.privacidade.definirTelaSegura(); // sem argumento -> false
  await ponte.privacidade.copiarSensivel("codigo-sas-1234", 999);
  await ponte.api.sincronizarDelta({ desde_seq: "g1:0", limite: 50 });

  assert.equal(invocados[0].cmd, "nucleo_auth_entrar_primeira_vez");
  assert.equal(invocados[0].payload.senha, "minha-senha-secreta");
  assert.equal(invocados[1].cmd, "nucleo_api_chamar");
  assert.deepEqual(invocados[1].payload.corpo, { nome: "OPENAI_KEY", secret_value: "123", key: "abc", senha: "xyz" });
  assert.equal(invocados[11].payload.ativa, true);
  assert.equal(invocados[12].payload.ativa, false);
  assert.equal(invocados[13].payload.ttl_s, 120);
  assert.equal(invocados[14].payload.rota, "/api/v1/sincronizar/delta?desde_seq=g1%3A0&limite=50");

  // D2C-08: ouvir() limpa el[e] e chama unregisterCallback quando listen rejeita, permitindo retentativa!
  falharProximoListen = true;
  const offFalho = ponte.ouvir("push:abrir", () => {});
  await new Promise((r) => setTimeout(r, 10));
  assert.equal(unregistered.length, 1, "unregisterCallback deve ser chamado quando listen rejeita");
  offFalho();

  // Retentativa apos falha funciona e unlisten chama unregisterCallback
  const recebidos = [];
  const offOk = ponte.ouvir("push:abrir", (d) => recebidos.push(d));
  const listensPush = invocados.filter((x) => x.cmd === "plugin:event|listen" && x.payload.event === "push:abrir");
  assert.equal(listensPush.length, 2, "Segunda inscricao apos erro deve invocar listen novamente");
  const cbAtual = listensPush[1].payload.handler;
  callbacks.get(cbAtual)({ payload: { rota: "/conversas/1", refresh_token: "vazou" } });
  assert.deepEqual(recebidos, [{ rota: "/conversas/1" }]);
  offOk();
  await new Promise((r) => setTimeout(r, 10));
  assert.ok(unregistered.includes(cbAtual), "unlisten deve chamar unregisterCallback");
  assert.ok(invocados.some((x) => x.cmd === "plugin:event|unlisten" && x.payload.event === "push:abrir"));

  // Validacoes negativas na ponte (Sec-W2, ABNT2, DnD, Explorer, M4, cursor g1:01)
  for (const urlRuim of VETORES_URL_SEC_W2_INVALIDOS) {
    await assert.rejects(() => ponte.navegacao.abrirExterno(urlRuim), `URL invalida deveria falhar: ${urlRuim}`);
  }
  for (const atalhoRuim of ["Ctrl+Alt+K", "Alt+Ctrl+Q", "AltGr+W", "CommandOrControl+Alt+1", "Alt+Numpad1", "Ctrl+´", "dead_acute"]) {
    await assert.rejects(() => ponte.desktop.atalhos({ tecla: atalhoRuim }), `Atalho ABNT2 deveria falhar: ${atalhoRuim}`);
  }
  await assert.rejects(() => ponte.desktop.atalhos({ atalhos: ["Ctrl+K"], tecla: "Ctrl+Alt+Q" }));
  await assert.rejects(() => ponte.desktop.dndOpaco("12345678"));
  await assert.rejects(() => ponte.desktop.dndOpaco("C:\\Users\\ana\\segredo.txt"));
  await assert.rejects(() => ponte.desktop.abrirNoExplorer("\\\\evil.example\\share\\x.exe"));
  await assert.rejects(() => ponte.desktop.abrirNoExplorer('"C:\\temp\\a.txt" /e,calc.exe'));
  await assert.rejects(() => ponte.desktop.abrirNoExplorer("C:\\a\\..\\b"));
  await assert.rejects(() => ponte.desktop.abrirNoExplorer("C:\\a | whoami"));
  await assert.rejects(() => ponte.desktop.responderFechamento("forcar"));
  await assert.rejects(() => ponte.desktop.fechamentoM4({ modo: "limpar" }));
  await assert.rejects(() => ponte.api.chamar({ rota: "/api/v1/x", visto_ate_evento_id: "g1:01" }));
  await assert.rejects(() => ponte.api.chamar({ rota: "/api/v1/x", visto_ate_evento_id: "42" }));
  await assert.rejects(() => ponte.api.chamar({ rota: "/api/v1/../etc/passwd" }));

  // Sem transporte IPC -> falha fechado
  const ponteSemIpc = criarPonteNativa({ globalObj: {} });
  await assert.rejects(() => ponteSemIpc.api.chamar({ rota: "/api/v1/ok" }));
  await assert.rejects(() => ponteSemIpc.privacidade.copiarSensivel("segredo", 30));
});
