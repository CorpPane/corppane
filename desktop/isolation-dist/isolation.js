"use strict";
// Hook de isolamento IPC do Tauri 2 (CADERNO-TELA-N5 D-20 / CADERNO-9 CM-39.3).
// Executa no iframe de isolamento antes da cifragem AES-GCM para o core Rust.
// Fail-closed: envelope fechado, allowlist de comandos/eventos/cabecalhos,
// protecao contra vazamento de tokens, prototype pollution, getters TOCTOU e DoS.
(function instalarIsolamentoOrquestrador(escopo) {
  function criarMapaCongelado(lista) {
    const mapa = Object.create(null);
    for (let i = 0; i < lista.length; i++) {
      mapa[lista[i]] = true;
    }
    return Object.freeze(mapa);
  }

  function tem(mapa, chave) {
    return Object.prototype.hasOwnProperty.call(mapa, chave);
  }

  const LISTA_COMANDOS_PERMITIDOS = Object.freeze([
    "nucleo_api_chamar",
    "nucleo_api_abrir_fluxo",
    "nucleo_api_fechar_fluxo",
    "nucleo_auth_estado_sessao",
    "nucleo_auth_parear_com_codigo",
    "nucleo_auth_entrar_primeira_vez",
    "nucleo_auth_verificar_dois_passos",
    "nucleo_auth_confirmar_nivel3",
    "nucleo_auth_sair",
    "nucleo_push_registrar",
    "nucleo_push_revogar",
    "nucleo_push_definir_badge",
    "nucleo_navegacao_abrir_externo",
    "nucleo_navegacao_abrir_app_isolado",
    "nucleo_arquivos_baixar_rota",
    "nucleo_arquivos_upload_resumivel",
    "nucleo_share_enviar",
    "nucleo_share_consumir_pendente",
    "nucleo_share_limpar_pendentes",
    "nucleo_aparencia_sincronizar_tema",
    "nucleo_privacidade_definir_tela_segura",
    "nucleo_privacidade_copiar_sensivel",
    "nucleo_audio_estado_permissao",
    "nucleo_audio_pedir_permissao",
    "nucleo_audio_iniciar_gravacao",
    "nucleo_audio_parar_gravacao",
    "nucleo_haptics_tocar",
    "nucleo_desktop_atualizar_bandeja",
    "nucleo_desktop_responder_fechamento",
    "nucleo_desktop_abrir_no_explorer",
    "nucleo_desktop_abrir_app_filha",
    "nucleo_desktop_dnd_opaco",
    "nucleo_desktop_atalhos",
    "nucleo_desktop_fechamento_m4",
  ]);
  const COMANDOS_PERMITIDOS = criarMapaCongelado(LISTA_COMANDOS_PERMITIDOS);

  const LISTA_COMANDOS_EVENTO_PERMITIDOS = Object.freeze([
    "plugin:event|listen",
    "plugin:event|unlisten",
  ]);
  const COMANDOS_EVENTO_PERMITIDOS = criarMapaCongelado(LISTA_COMANDOS_EVENTO_PERMITIDOS);

  const LISTA_EVENTOS_PERMITIDOS = Object.freeze([
    "push:abrir",
    "share:recebido",
    "app:retomou",
    "app:segundo_plano",
    "app:rede_mudou",
    "app:sessao_revogada",
    "app:fechar_solicitado",
    "desktop:atalho",
    "desktop:arquivos_soltos",
  ]);
  const EVENTOS_PERMITIDOS = criarMapaCongelado(LISTA_EVENTOS_PERMITIDOS);

  const CHAVES_ENVELOPE_PERMITIDAS = criarMapaCongelado([
    "cmd",
    "callback",
    "error",
    "payload",
    "options",
  ]);

  const CHAVES_OPTIONS_PERMITIDAS = criarMapaCongelado(["headers"]);

  const CABECALHOS_PERMITIDOS = criarMapaCongelado([
    "content-type",
    "accept",
    "if-none-match",
    "if-modified-since",
    "if-match",
    "idempotency-key",
    "range",
  ]);

  const CHAVES_PROTOTIPO = criarMapaCongelado(["__proto__", "constructor", "prototype"]);

  const CHAVES_API_CHAMAR_PERMITIDAS = criarMapaCongelado([
    "metodo",
    "rota",
    "corpo",
    "idempotency_key",
    "visto_ate_evento_id",
    "origem_entrada",
    "cabecalhos",
  ]);

  const CHAVES_ENTRAR_PRIMEIRA_VEZ = criarMapaCongelado(["host", "pessoa", "senha"]);

  const CHAVES_PAREAR_CODIGO = criarMapaCongelado([
    "host",
    "codigo",
    "segredo_ou_codigo",
    "fp_servidor",
    "nome_aparelho",
  ]);

  const RE_CHAVE_SEGREDO_NORM =
    /(token|chaveprivada|privatekey|apikey|dpop|authorization|bearer|cookie|secret|senha|password|ticket|bilhete|jwt|codigopareamento|orq[ar]t|session|motor(?:sessao|web|midia))|^(?:auth|key)$/;

  const RE_ROTA_VALIDA = /^\/api\/(v1|orq)\/[\x21-\x7e]+$/;
  const RE_TRAVERSAL = /(^|\/)(\.{1,2}|%2e(\.|%2e)?|\.%2e)(\/|$)/i;
  const RE_CURSOR_G1 = /^g1:(?:0|[1-9]\d*)$/;
  const RE_SLUG = /^[a-z0-9][a-z0-9-]{0,63}$/;
  const RE_ID_OPACO = /^[\w-]{22,128}$/;
  const RE_EXPLORER_PROIBIDO = /[|&;`$<>?"*]|[\x00-\x1f\x7f]/;
  const RE_UNC = /^(?:\\\\|\/\/)/;
  const RE_DEAD_KEY = /[´`^~¨]/;

  const MAX_PROFUNDIDADE = 16;
  const MAX_CHAVES = 512;
  const MAX_CHARS = 262144;

  function falhar(codigo) {
    throw new Error("isolamento:" + codigo);
  }

  function normalizarChave(k) {
    return String(k).trim().toLowerCase().replace(/[-_\s]+/g, "");
  }

  function ehChaveSegredo(k) {
    return RE_CHAVE_SEGREDO_NORM.test(normalizarChave(k));
  }

  function ehBinario(v) {
    if (!v || typeof v !== "object") return false;
    if (ArrayBuffer.isView(v)) return true;
    const tag = Object.prototype.toString.call(v);
    return tag === "[object ArrayBuffer]" || tag === "[object SharedArrayBuffer]";
  }

  function ehObjetoPlano(v) {
    if (!v || typeof v !== "object" || Array.isArray(v) || ehBinario(v)) return false;
    if (Object.prototype.toString.call(v) !== "[object Object]") return false;
    const proto = Object.getPrototypeOf(v);
    return proto === null || Object.getPrototypeOf(proto) === null;
  }

  function lerPropriedadeSegura(obj, k) {
    const desc = Object.getOwnPropertyDescriptor(obj, k);
    if (!desc || !("value" in desc)) falhar("getter_proibido");
    return desc.value;
  }

  function contabilizarChars(estado, texto) {
    estado.chars += texto.length;
    if (estado.chars > MAX_CHARS) falhar("payload_excessivo");
  }

  function ehAtalhoAbnt2Proibido(atalho) {
    if (typeof atalho !== "string" || !atalho.trim()) return true;
    if (RE_DEAD_KEY.test(atalho)) return true;
    const partes = atalho
      .toLowerCase()
      .split("+")
      .map((p) => p.trim())
      .filter(Boolean);
    if (partes.length === 0) return true;
    let temCtrl = false;
    let temAlt = false;
    let temNumpad = false;
    for (let i = 0; i < partes.length; i++) {
      const p = partes[i];
      if (p === "altgr" || p.startsWith("dead")) return true;
      if (p === "ctrl" || p === "control" || p === "commandorcontrol") temCtrl = true;
      if (p === "alt" || p === "option") temAlt = true;
      if (p.startsWith("numpad")) temNumpad = true;
    }
    if (temCtrl && temAlt) return true;
    if (temAlt && temNumpad) return true;
    return false;
  }

  function verificarUrlExterna(s) {
    if (typeof s !== "string") falhar("url_invalida");
    const m = /^https:\/\/([a-z0-9-]+(?:\.[a-z0-9-]+)+)(?:[/?#][\x21-\x5b\x5d-\x7e]*)?$/.exec(s);
    if (!m || /(^|\.)(xn--|-)|-(\.|$)|\.localhost$|\.\d+$/.test(m[1])) {
      falhar("url_invalida");
    }
    let u;
    try {
      u = new URL(s);
    } catch {
      falhar("url_invalida");
    }
    if (!u || u.hostname !== m[1]) falhar("url_invalida");
  }

  function verificarRotaApi(r) {
    if (
      typeof r !== "string" ||
      !RE_ROTA_VALIDA.test(r) ||
      r.includes("#") ||
      r.includes("\\") ||
      /%00/i.test(r)
    ) {
      falhar("rota_invalida");
    }
    const idxQ = r.indexOf("?");
    if (idxQ !== r.lastIndexOf("?")) falhar("rota_invalida");
    const caminho = idxQ === -1 ? r : r.slice(0, idxQ);
    const query = idxQ === -1 ? "" : r.slice(idxQ + 1);

    if (/[\\@]|\/\/|%5c|%2f|%25/i.test(caminho) || RE_TRAVERSAL.test(caminho)) {
      falhar("rota_invalida");
    }

    if (query) {
      if (/%00|%5c|%25(?:2e|2f|5c|00)/i.test(query)) {
        falhar("rota_invalida");
      }
      const pares = query.split("&");
      for (let i = 0; i < pares.length; i++) {
        const seg = pares[i];
        if (!seg) continue;
        const eq = seg.indexOf("=");
        const kRaw = eq === -1 ? seg : seg.slice(0, eq);
        const vRaw = eq === -1 ? "" : seg.slice(eq + 1);
        let kDec;
        let vDec;
        try {
          kDec = decodeURIComponent(kRaw.replace(/\+/g, " "));
          vDec = decodeURIComponent(vRaw.replace(/\+/g, " "));
        } catch {
          falhar("rota_invalida");
        }
        if (ehChaveSegredo(kDec)) falhar("segredo_proibido");
        if (/[\\\x00]/.test(vDec)) falhar("rota_invalida");
        if (/(^|\/)\.\.(\/|$)/.test(vDec)) falhar("rota_invalida");
        if (kDec.trim().toLowerCase() === "caminho") {
          if (vDec.startsWith("/") || /(^|\/)\.{1,2}(\/|$)/.test(vDec)) {
            falhar("rota_invalida");
          }
        }
      }
    }
  }

  function validarCabecalhos(hdrs, estado) {
    if (!hdrs || typeof hdrs !== "object") falhar("cabecalho_proibido");
    if (Array.isArray(hdrs)) {
      if (hdrs.length > 32) falhar("payload_excessivo");
      for (let i = 0; i < hdrs.length; i++) {
        const item = lerPropriedadeSegura(hdrs, String(i));
        if (!Array.isArray(item) || item.length !== 2) falhar("cabecalho_proibido");
        const nome = lerPropriedadeSegura(item, "0");
        const valor = lerPropriedadeSegura(item, "1");
        if (typeof nome !== "string" || typeof valor !== "string") falhar("cabecalho_proibido");
        contabilizarChars(estado, nome);
        contabilizarChars(estado, valor);
        if (/[\r\n\x00]/.test(nome) || /[\r\n\x00]/.test(valor)) falhar("cabecalho_proibido");
        const norm = nome.trim().toLowerCase();
        if (!tem(CABECALHOS_PERMITIDOS, norm)) falhar("cabecalho_proibido");
      }
      return;
    }

    if (!ehObjetoPlano(hdrs)) falhar("cabecalho_proibido");
    if (Object.getOwnPropertySymbols(hdrs).length > 0) falhar("simbolo_proibido");
    const chaves = Object.getOwnPropertyNames(hdrs);
    if (chaves.length > 32) falhar("payload_excessivo");
    for (let i = 0; i < chaves.length; i++) {
      const k = chaves[i];
      if (tem(CHAVES_PROTOTIPO, k)) falhar("prototipo_proibido");
      const val = lerPropriedadeSegura(hdrs, k);
      if (typeof val !== "string") falhar("cabecalho_proibido");
      contabilizarChars(estado, k);
      contabilizarChars(estado, val);
      if (/[\r\n\x00]/.test(k) || /[\r\n\x00]/.test(val)) falhar("cabecalho_proibido");
      const norm = k.trim().toLowerCase();
      if (!tem(CABECALHOS_PERMITIDOS, norm)) falhar("cabecalho_proibido");
    }
  }

  function inspecionarValor(valor, estado, profundidade, checarSegredo) {
    if (profundidade > MAX_PROFUNDIDADE) falhar("profundidade_excedida");
    if (valor === null || valor === undefined) return;
    const tipo = typeof valor;
    if (tipo === "string") {
      contabilizarChars(estado, valor);
      return;
    }
    if (tipo === "number") {
      if (!Number.isFinite(valor)) falhar("payload_invalido");
      return;
    }
    if (tipo === "boolean") return;
    if (tipo !== "object") falhar("payload_invalido");
    if (ehBinario(valor)) falhar("binario_nao_permitido");
    if (estado.vistos.has(valor)) falhar("ciclo_proibido");
    estado.vistos.add(valor);

    if (Array.isArray(valor)) {
      if (valor.length > MAX_CHAVES) falhar("payload_excessivo");
      for (let i = 0; i < valor.length; i++) {
        const el = lerPropriedadeSegura(valor, String(i));
        inspecionarValor(el, estado, profundidade + 1, checarSegredo);
      }
      estado.vistos.delete(valor);
      return;
    }

    if (!ehObjetoPlano(valor)) falhar("payload_invalido");
    if (Object.getOwnPropertySymbols(valor).length > 0) falhar("simbolo_proibido");

    const chaves = Object.getOwnPropertyNames(valor);
    for (let i = 0; i < chaves.length; i++) {
      estado.chaves += 1;
      if (estado.chaves > MAX_CHAVES) falhar("payload_excessivo");
      const k = chaves[i];
      contabilizarChars(estado, k);
      if (tem(CHAVES_PROTOTIPO, k)) falhar("prototipo_proibido");
      if (checarSegredo && ehChaveSegredo(k)) falhar("segredo_proibido");
      const v = lerPropriedadeSegura(valor, k);
      inspecionarValor(v, estado, profundidade + 1, checarSegredo);
    }
    estado.vistos.delete(valor);
  }

  function exigirChavesPermitidas(obj, permitidas) {
    if (Object.getOwnPropertySymbols(obj).length > 0) falhar("simbolo_proibido");
    const chaves = Object.getOwnPropertyNames(obj);
    for (let i = 0; i < chaves.length; i++) {
      const k = chaves[i];
      if (tem(CHAVES_PROTOTIPO, k)) falhar("prototipo_proibido");
      lerPropriedadeSegura(obj, k);
      if (!tem(permitidas, k)) {
        if (ehChaveSegredo(k)) falhar("segredo_proibido");
        falhar("payload_invalido");
      }
    }
  }

  function validarOptions(options, estado) {
    if (options === undefined || options === null) return;
    if (!ehObjetoPlano(options)) falhar("envelope_invalido");
    if (Object.getOwnPropertySymbols(options).length > 0) falhar("simbolo_proibido");
    const chaves = Object.getOwnPropertyNames(options);
    for (let i = 0; i < chaves.length; i++) {
      const k = chaves[i];
      if (tem(CHAVES_PROTOTIPO, k)) falhar("prototipo_proibido");
      if (!tem(CHAVES_OPTIONS_PERMITIDAS, k)) {
        if (ehChaveSegredo(k)) falhar("segredo_proibido");
        falhar("envelope_invalido");
      }
      const v = lerPropriedadeSegura(options, k);
      if (k === "headers" && v !== undefined && v !== null) {
        validarCabecalhos(v, estado);
      }
    }
  }

  function validarComandoEspecifico(cmd, args, estado) {
    const a = args === undefined || args === null ? {} : args;
    if (!ehObjetoPlano(a)) falhar("payload_invalido");

    if (cmd === "plugin:event|listen" || cmd === "plugin:event|unlisten") {
      if (typeof a.event !== "string" || !tem(EVENTOS_PERMITIDOS, a.event)) {
        falhar("evento_proibido");
      }
      if (cmd === "plugin:event|listen") {
        const alvo = a.target;
        const alvoOk =
          ehObjetoPlano(alvo) &&
          Object.getOwnPropertyNames(alvo).length === 2 &&
          alvo.kind === "Webview" &&
          alvo.label === "principal";
        if (!alvoOk) falhar("alvo_evento_proibido");
        if (!Number.isInteger(a.handler) || a.handler < 0) {
          falhar("payload_invalido");
        }
      } else if (!Number.isInteger(a.eventId) || a.eventId < 0) {
        falhar("payload_invalido");
      }
      return;
    }

    if (cmd === "nucleo_auth_confirmar_nivel3") {
      const chaves = Object.getOwnPropertyNames(a);
      if (chaves.length !== 1 || chaves[0] !== "desafio_id") {
        falhar("nivel3_apenas_desafio_id");
      }
      if (typeof a.desafio_id !== "string" || !a.desafio_id.trim()) {
        falhar("nivel3_apenas_desafio_id");
      }
      return;
    }

    if (cmd === "nucleo_auth_entrar_primeira_vez") {
      exigirChavesPermitidas(a, CHAVES_ENTRAR_PRIMEIRA_VEZ);
      inspecionarValor(a, estado, 0, false);
      verificarUrlExterna(a.host);
      if (typeof a.pessoa !== "string" || !a.pessoa.trim()) falhar("payload_invalido");
      if (typeof a.senha !== "string" || a.senha.length === 0) falhar("payload_invalido");
      return;
    }

    if (cmd === "nucleo_auth_parear_com_codigo") {
      exigirChavesPermitidas(a, CHAVES_PAREAR_CODIGO);
      inspecionarValor(a, estado, 0, false);
      verificarUrlExterna(a.host);
      const cod = a.segredo_ou_codigo !== undefined ? a.segredo_ou_codigo : a.codigo;
      if (typeof cod !== "string" || !cod.trim()) falhar("payload_invalido");
      return;
    }

    if (cmd === "nucleo_api_chamar") {
      exigirChavesPermitidas(a, CHAVES_API_CHAMAR_PERMITIDAS);
      verificarRotaApi(a.rota);
      contabilizarChars(estado, a.rota);
      const metodo = a.metodo === undefined ? "GET" : a.metodo;
      if (typeof metodo !== "string" || !/^(GET|HEAD|POST|PUT|PATCH|DELETE)$/i.test(metodo)) {
        falhar("metodo_invalido");
      }
      if (/^[GH]/i.test(metodo) && a.corpo !== undefined) {
        falhar("corpo_em_get_proibido");
      }
      if (a.visto_ate_evento_id !== undefined && a.visto_ate_evento_id !== null) {
        if (typeof a.visto_ate_evento_id !== "string" || !RE_CURSOR_G1.test(a.visto_ate_evento_id)) {
          falhar("cursor_invalido");
        }
      }
      if (a.idempotency_key !== undefined && a.idempotency_key !== null) {
        if (typeof a.idempotency_key !== "string" || !a.idempotency_key.trim()) {
          falhar("payload_invalido");
        }
        contabilizarChars(estado, a.idempotency_key);
      }
      if (a.origem_entrada !== undefined && a.origem_entrada !== null) {
        if (typeof a.origem_entrada !== "string") falhar("payload_invalido");
        contabilizarChars(estado, a.origem_entrada);
      }
      if (a.cabecalhos !== undefined && a.cabecalhos !== null) {
        validarCabecalhos(a.cabecalhos, estado);
      }
      if (a.corpo !== undefined) {
        inspecionarValor(a.corpo, estado, 1, false);
      }
      return;
    }

    if (cmd === "nucleo_api_abrir_fluxo") {
      verificarRotaApi(a.rota);
      if (a.ultimo_evento_id !== undefined && a.ultimo_evento_id !== null) {
        if (typeof a.ultimo_evento_id !== "string" || !RE_CURSOR_G1.test(a.ultimo_evento_id)) {
          falhar("cursor_invalido");
        }
      }
      return;
    }

    if (cmd === "nucleo_navegacao_abrir_externo") {
      verificarUrlExterna(a.url);
      return;
    }

    if (cmd === "nucleo_arquivos_baixar_rota") {
      verificarRotaApi(a.rota);
      return;
    }

    if (cmd === "nucleo_share_enviar") {
      if (a.url !== undefined && a.url !== null) verificarUrlExterna(a.url);
      if (a.rota_arquivo !== undefined && a.rota_arquivo !== null) verificarRotaApi(a.rota_arquivo);
      return;
    }

    if (cmd === "nucleo_navegacao_abrir_app_isolado" || cmd === "nucleo_desktop_abrir_app_filha") {
      if (typeof a.slug !== "string" || !RE_SLUG.test(a.slug)) falhar("slug_invalido");
      return;
    }

    if (cmd === "nucleo_desktop_abrir_no_explorer") {
      const caminho = typeof a.caminho_local === "string" ? a.caminho_local.trim() : "";
      if (
        !caminho ||
        RE_UNC.test(caminho) ||
        RE_EXPLORER_PROIBIDO.test(a.caminho_local) ||
        /(^|[\\/])\.\.([\\/]|$)/.test(caminho)
      ) {
        falhar("caminho_invalido");
      }
      return;
    }

    if (cmd === "nucleo_desktop_dnd_opaco") {
      if (typeof a.arquivo_local_id !== "string" || !RE_ID_OPACO.test(a.arquivo_local_id)) {
        falhar("id_opaco_invalido");
      }
      return;
    }

    if (cmd === "nucleo_desktop_atalhos") {
      const lista = [];
      if ("atalhos" in a && a.atalhos !== undefined) {
        if (!Array.isArray(a.atalhos)) falhar("atalho_abnt2_proibido");
        for (let i = 0; i < a.atalhos.length; i++) lista.push(a.atalhos[i]);
      }
      if ("tecla" in a && a.tecla !== undefined) lista.push(a.tecla);
      for (let i = 0; i < lista.length; i++) {
        const item = typeof lista[i] === "string" ? lista[i] : lista[i] && lista[i].tecla;
        if (ehAtalhoAbnt2Proibido(item)) {
          falhar("atalho_abnt2_proibido");
        }
      }
      return;
    }

    if (cmd === "nucleo_desktop_responder_fechamento") {
      if (a.acao !== "minimizar" && a.acao !== "continuar" && a.acao !== "encerrar") {
        falhar("acao_fechamento_invalida");
      }
      return;
    }

    if (cmd === "nucleo_desktop_fechamento_m4") {
      const modoOk = a.modo === "verificar" || (a.modo === "limpar" && a.confirmado === true);
      if (!modoOk) falhar("m4_confirmacao_obrigatoria");
    }
  }

  function hookIsolamento(mensagem) {
    if (!ehObjetoPlano(mensagem)) falhar("envelope_invalido");
    if (Object.getOwnPropertySymbols(mensagem).length > 0) falhar("simbolo_proibido");

    const chavesEnv = Object.getOwnPropertyNames(mensagem);
    for (let i = 0; i < chavesEnv.length; i++) {
      const k = chavesEnv[i];
      if (tem(CHAVES_PROTOTIPO, k)) falhar("prototipo_proibido");
      lerPropriedadeSegura(mensagem, k);
      if (!tem(CHAVES_ENVELOPE_PERMITIDAS, k)) {
        if (ehChaveSegredo(k)) falhar("segredo_proibido");
        falhar("envelope_invalido");
      }
    }

    if (mensagem.callback !== undefined && (!Number.isInteger(mensagem.callback) || mensagem.callback < 0)) {
      falhar("envelope_invalido");
    }
    if (mensagem.error !== undefined && (!Number.isInteger(mensagem.error) || mensagem.error < 0)) {
      falhar("envelope_invalido");
    }

    const cmd = mensagem.cmd;
    if (
      typeof cmd !== "string" ||
      (!tem(COMANDOS_PERMITIDOS, cmd) && !tem(COMANDOS_EVENTO_PERMITIDOS, cmd))
    ) {
      falhar("comando_proibido");
    }

    const estado = { vistos: new Set(), chaves: 0, chars: 0 };
    validarOptions(mensagem.options, estado);

    const comandoEntradaEscopada =
      cmd === "nucleo_api_chamar" ||
      cmd === "nucleo_auth_entrar_primeira_vez" ||
      cmd === "nucleo_auth_parear_com_codigo";

    if (!comandoEntradaEscopada && mensagem.payload !== undefined) {
      inspecionarValor(mensagem.payload, estado, 0, true);
    }

    validarComandoEspecifico(cmd, mensagem.payload, estado);
    return mensagem;
  }

  Object.freeze(hookIsolamento);
  Object.defineProperty(escopo, "__TAURI_ISOLATION_HOOK__", {
    value: hookIsolamento,
    writable: false,
    configurable: false,
    enumerable: true,
  });
})(globalThis);
