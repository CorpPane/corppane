#!/usr/bin/env node
// Gate de disponibilidade da extensão Chrome (CADERNO-7 C7-24.2 / C6-11 / TC7-18 / TC7-30).
//
// Consulta exclusivamente GET /api/v1/conexoes/navegadores/extensao/disponibilidade
// por soquete Unix (UDS) ou HTTP loopback / HTTPS autenticado com Bearer token.
// Zero acesso direto a arquivos de banco local (P14) e zero dependências externas.

import { closeSync, constants as fsConstants, fstatSync, lstatSync, openSync, readSync, realpathSync } from "node:fs";
import http from "node:http";
import https from "node:https";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const ESTE_ARQUIVO = fileURLToPath(import.meta.url);

export const CAMINHO_DISPONIBILIDADE = "/api/v1/conexoes/navegadores/extensao/disponibilidade";
export const JANELA_PADRAO_S = 90;
export const JANELA_MIN_S = 10;
export const JANELA_MAX_S = 600;
export const TIMEOUT_PADRAO_MS = 5_000;
export const TIMEOUT_MIN_MS = 500;
export const TIMEOUT_MAX_MS = 30_000;
export const MAX_CORPO_BYTES = 64 * 1024;
export const MAX_TOKEN_BYTES = 4 * 1024;
export const MAX_TOKEN_ARQUIVO_BYTES = 8 * 1024;
export const TOKEN_ENV_PADRAO = "ORQ_GATE_TOKEN";

export const CODIGO_ONLINE = 0;
export const CODIGO_OFFLINE_PADRAO = 10;
export const CODIGO_OFFLINE_COMPAT = 1;
export const CODIGO_ERRO = 2;

const HOSTS_LOOPBACK_ESTRITOS = new Set(["127.0.0.1", "[::1]", "localhost"]);
const RE_INTEIRO_NAO_NEGATIVO = /^\d+$/;
const RE_NOME_ENV = /^[A-Za-z_][A-Za-z0-9_]*$/;
const RE_FLAG_ECOAVEL = /^--?[a-z][a-z-]{0,30}$/;
const RE_VERSAO_MIN = /^[vV]?\d+(?:\.\d+){0,2}(?:[-+][0-9A-Za-z.-]+)?$/;
const RE_CONTROLE = /[\x00-\x1f\x7f]/;
const RE_ANSI_CSI = /\x1b\[[0-?]*[ -/]*[@-~]/g;
const RE_ANSI_OSC = /\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)/g;
const RE_CONTROLES_LINHA = /[\r\n\t\u2028\u2029]+/g;
const RE_CONTROLES_C0_C1 = /[\x00-\x1f\x7f-\x9f]/g;
const USER_AGENT = "orquestrador-chrome-online-gate/1.0";

export class ErroGate extends Error {
  constructor(codigo, mensagem, extras = {}) {
    super(mensagem);
    this.name = "ErroGate";
    this.codigo = codigo;
    if (extras.httpStatus !== undefined) this.httpStatus = extras.httpStatus;
    if (extras.transporte !== undefined) this.transporte = extras.transporte;
  }
}

export function redigirSegredo(texto, segredo) {
  if (typeof texto !== "string" || !texto) return "";
  if (typeof segredo !== "string" || segredo.length === 0) return texto;
  let limpo = texto.split(segredo).join("[REDACTED]");
  const codificado = encodeURIComponent(segredo);
  if (codificado && codificado !== segredo) {
    limpo = limpo.split(codificado).join("[REDACTED]");
  }
  return limpo;
}

function sanitizarValorToken(bruto, origem) {
  if (typeof bruto !== "string") {
    throw new ErroGate("token_invalido", `Token inválido recebido de ${origem}.`);
  }
  const limpo = bruto.trim();
  if (!limpo) {
    throw new ErroGate("token_ausente", `Token vazio em ${origem}.`);
  }
  if (Buffer.byteLength(limpo, "utf8") > MAX_TOKEN_BYTES) {
    throw new ErroGate("token_invalido", `Token excede o tamanho máximo permitido em ${origem}.`);
  }
  if (RE_CONTROLE.test(limpo) || /\s/.test(limpo)) {
    throw new ErroGate("token_invalido", `Token contém caracteres inválidos em ${origem}.`);
  }
  return limpo;
}

/**
 * Remove sequências ANSI e caracteres de controle C0/C1 para impedir falsificação de linha
 * e escape de terminal na saída em modo texto.
 */
export function sanitizarTextoSaida(texto) {
  if (typeof texto !== "string") return "";
  return texto
    .replace(RE_ANSI_CSI, "")
    .replace(RE_ANSI_OSC, "")
    .replace(RE_CONTROLES_LINHA, " ")
    .replace(RE_CONTROLES_C0_C1, "")
    .replace(/ {2,}/g, " ")
    .trim();
}

function sanitizarERedigir(texto, segredo) {
  return redigirSegredo(sanitizarTextoSaida(texto), segredo);
}

/**
 * Lê o token Bearer de um arquivo regular, rejeitando symlinks e FIFOs
 * (lstat + O_NOFOLLOW + O_NONBLOCK + fstat.isFile) e limitando a leitura a 8 KiB.
 */
export function lerTokenArquivo(caminho) {
  if (typeof caminho !== "string" || !caminho.trim() || RE_CONTROLE.test(caminho)) {
    throw new ErroGate("token_arquivo_invalido", "Caminho inválido para --token-arquivo.");
  }
  const alvo = caminho.trim();

  let st;
  try {
    st = lstatSync(alvo);
  } catch (err) {
    const cod = err && typeof err === "object" && "code" in err ? String(err.code) : "erro";
    throw new ErroGate("token_arquivo_ilegivel", `Não foi possível inspecionar --token-arquivo (${cod}).`);
  }
  if (st.isSymbolicLink()) {
    throw new ErroGate("token_arquivo_symlink", "--token-arquivo não pode ser link simbólico.");
  }
  if (!st.isFile()) {
    throw new ErroGate("token_arquivo_invalido", "--token-arquivo deve apontar para um arquivo regular.");
  }
  if (st.size > MAX_TOKEN_ARQUIVO_BYTES) {
    throw new ErroGate("token_arquivo_grande", "--token-arquivo excede o limite de 8 KiB.");
  }

  let fd;
  try {
    const flags = fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0) | (fsConstants.O_NONBLOCK ?? 0);
    fd = openSync(alvo, flags);
    const fst = fstatSync(fd);
    if (!fst.isFile()) {
      throw new ErroGate("token_arquivo_invalido", "--token-arquivo não é um arquivo regular.");
    }
    if (fst.size > MAX_TOKEN_ARQUIVO_BYTES) {
      throw new ErroGate("token_arquivo_grande", "--token-arquivo excede o limite de 8 KiB.");
    }
    const limiteLeitura = MAX_TOKEN_ARQUIVO_BYTES + 1;
    const buf = Buffer.allocUnsafe(limiteLeitura);
    let total = 0;
    while (total < limiteLeitura) {
      const lidos = readSync(fd, buf, total, limiteLeitura - total, null);
      if (lidos === 0) break;
      total += lidos;
    }
    if (total > MAX_TOKEN_ARQUIVO_BYTES) {
      throw new ErroGate("token_arquivo_grande", "--token-arquivo excede o limite de 8 KiB.");
    }
    const conteudo = buf.subarray(0, total).toString("utf8");
    return sanitizarValorToken(conteudo, "--token-arquivo");
  } catch (err) {
    if (err instanceof ErroGate) throw err;
    const cod = err && typeof err === "object" && "code" in err ? String(err.code) : "erro";
    if (cod === "ELOOP") {
      throw new ErroGate("token_arquivo_symlink", "--token-arquivo não pode ser link simbólico.");
    }
    throw new ErroGate("token_arquivo_ilegivel", `Falha ao ler --token-arquivo (${cod}).`);
  } finally {
    if (fd !== undefined) {
      try {
        closeSync(fd);
      } catch {
        // Ignora erro de fechamento após leitura concluída ou falha já tratada.
      }
    }
  }
}

function extrairHostBruto(urlTexto) {
  const idxEsquema = urlTexto.indexOf("://");
  if (idxEsquema < 0) return "";
  const resto = urlTexto.slice(idxEsquema + 3);
  const fimAutoridade = resto.search(/[/?#]/);
  const autoridade = fimAutoridade >= 0 ? resto.slice(0, fimAutoridade) : resto;
  if (!autoridade || autoridade.includes("@")) return "";
  if (autoridade.startsWith("[")) {
    const fecha = autoridade.indexOf("]");
    if (fecha < 0) return "";
    return autoridade.slice(0, fecha + 1).toLowerCase();
  }
  const idxDoisPontos = autoridade.indexOf(":");
  return (idxDoisPontos >= 0 ? autoridade.slice(0, idxDoisPontos) : autoridade).toLowerCase();
}

/**
 * Valida a URL base do núcleo:
 * - aceita https:// para qualquer host válido;
 * - aceita http:// estritamente para loopback (127.0.0.1, [::1], localhost);
 * - exige apenas a origem (u.pathname === "/"), recusando caminho/prefixo,
 *   userinfo, query string (CM-18), fragmento e caracteres de controle.
 */
export function validarUrlBase(urlStr) {
  if (typeof urlStr !== "string") {
    throw new ErroGate("url_invalida", "URL base ausente ou inválida.");
  }
  const texto = urlStr.trim();
  if (!texto || RE_CONTROLE.test(texto)) {
    throw new ErroGate("url_invalida", "URL base vazia ou com caracteres inválidos.");
  }

  let u;
  try {
    u = new URL(texto);
  } catch {
    throw new ErroGate("url_invalida", "URL base malformada.");
  }

  if (u.protocol !== "https:" && u.protocol !== "http:") {
    throw new ErroGate("url_protocolo_invalido", "Protocolo da URL deve ser https:// ou http:// (somente loopback).");
  }
  if (u.username || u.password) {
    throw new ErroGate("url_credenciais_proibidas", "URL base não pode conter usuário ou senha embutidos.");
  }
  if (u.search || texto.includes("?")) {
    throw new ErroGate("url_query_proibida", "URL base não pode conter query string; passe parâmetros pelas flags dedicadas.");
  }
  if (u.hash || texto.includes("#")) {
    throw new ErroGate("url_fragmento_proibido", "URL base não pode conter fragmento.");
  }
  if (!u.hostname) {
    throw new ErroGate("url_invalida", "URL base sem host válido.");
  }
  if (u.port === "0") {
    throw new ErroGate("url_invalida", "Porta 0 não é válida na URL base.");
  }

  const hostNormalizado = u.hostname.toLowerCase();
  if (u.protocol === "http:") {
    const hostBruto = extrairHostBruto(texto);
    if (!HOSTS_LOOPBACK_ESTRITOS.has(hostNormalizado) || !HOSTS_LOOPBACK_ESTRITOS.has(hostBruto)) {
      throw new ErroGate(
        "http_remoto_proibido",
        "Transporte http:// é permitido apenas para loopback estrito (127.0.0.1, [::1] ou localhost); use https:// para hosts remotos.",
      );
    }
  }

  const idxEsquema = texto.indexOf("://");
  const depoisEsquema = idxEsquema >= 0 ? texto.slice(idxEsquema + 3) : "";
  const idxBarra = depoisEsquema.indexOf("/");
  const caminhoBruto = idxBarra >= 0 ? depoisEsquema.slice(idxBarra) : "";
  if (u.pathname !== "/" || (caminhoBruto !== "" && caminhoBruto !== "/")) {
    throw new ErroGate(
      "url_caminho_invalido",
      "URL base deve conter apenas a origem, sem caminho ou prefixo (ex.: https://host).",
    );
  }

  return {
    url: u,
    protocolo: u.protocol === "https:" ? "https" : "http",
    origem: u.origin,
  };
}

function parsearInteiroEstrito(valor, flagNome) {
  if (typeof valor !== "string" || !RE_INTEIRO_NAO_NEGATIVO.test(valor.trim())) {
    throw new ErroGate("cli_invalida", `${flagNome} exige um número inteiro válido.`);
  }
  const n = Number.parseInt(valor.trim(), 10);
  if (!Number.isSafeInteger(n)) {
    throw new ErroGate("cli_invalida", `${flagNome} fora da faixa de inteiros seguros.`);
  }
  return n;
}

function nomeFlagSeguro(arg) {
  const idx = arg.indexOf("=");
  return idx >= 0 ? arg.slice(0, idx) : arg;
}

/**
 * Faz parsing estrito dos argumentos CLI sem nunca aceitar token por argumento (--token).
 */
export function parseArgs(argv) {
  if (!Array.isArray(argv)) {
    throw new ErroGate("cli_invalida", "Lista de argumentos inválida.");
  }

  const opts = {
    slug: null,
    janelaS: JANELA_PADRAO_S,
    versaoMin: null,
    codigoOffline: CODIGO_OFFLINE_PADRAO,
    url: null,
    socket: null,
    tokenEnv: null,
    tokenArquivo: null,
    timeoutMs: TIMEOUT_PADRAO_MS,
    json: false,
    silencioso: false,
    ajuda: false,
  };

  if (argv.length === 1 && (argv[0] === "--ajuda" || argv[0] === "--help" || argv[0] === "-h")) {
    opts.ajuda = true;
    return opts;
  }

  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    if (typeof arg !== "string") {
      throw new ErroGate("cli_invalida", "Argumento inválido.");
    }

    const ehFlagTokenPermitida =
      arg === "--token-env" ||
      arg.startsWith("--token-env=") ||
      arg === "--token-arquivo" ||
      arg.startsWith("--token-arquivo=");
    if (!ehFlagTokenPermitida && (arg.startsWith("--token") || arg.startsWith("-t"))) {
      throw new ErroGate(
        "token_cli_proibido",
        "Passar token por argumento CLI é proibido; use --token-env ou --token-arquivo.",
      );
    }

    if (arg === "--ajuda" || arg === "--help" || arg === "-h") {
      throw new ErroGate("cli_invalida", "--ajuda deve ser usado sozinho, sem outras opções.");
    }
    if (arg === "--json") {
      opts.json = true;
      continue;
    }
    if (arg === "--silencioso") {
      opts.silencioso = true;
      continue;
    }

    const lerValor = (nome) => {
      if (arg === nome) {
        if (i + 1 >= argv.length) {
          throw new ErroGate("cli_invalida", `${nome} exige um valor.`);
        }
        return argv[++i];
      }
      if (arg.startsWith(`${nome}=`)) {
        return arg.slice(nome.length + 1);
      }
      return null;
    };

    let val;
    if ((val = lerValor("--slug")) !== null) {
      const limpo = val.trim();
      if (!limpo || limpo.length > 128 || RE_CONTROLE.test(limpo)) {
        throw new ErroGate("cli_invalida", "--slug deve ser uma string não vazia (até 128 caracteres, sem controles).");
      }
      opts.slug = limpo;
      continue;
    }

    if ((val = lerValor("--janela-s")) !== null) {
      const n = parsearInteiroEstrito(val, "--janela-s");
      if (n < JANELA_MIN_S || n > JANELA_MAX_S) {
        throw new ErroGate(
          "cli_invalida",
          `--janela-s deve estar entre ${JANELA_MIN_S} e ${JANELA_MAX_S} segundos.`,
        );
      }
      opts.janelaS = n;
      continue;
    }

    if ((val = lerValor("--versao-min")) !== null) {
      const limpo = val.trim();
      if (!limpo || limpo.length > 32 || !RE_VERSAO_MIN.test(limpo)) {
        throw new ErroGate("cli_invalida", "--versao-min inválida (use formato semver, ex.: 0.3.0).");
      }
      opts.versaoMin = limpo;
      continue;
    }

    if ((val = lerValor("--codigo-offline")) !== null) {
      const n = parsearInteiroEstrito(val, "--codigo-offline");
      if (n !== CODIGO_OFFLINE_PADRAO && n !== CODIGO_OFFLINE_COMPAT) {
        throw new ErroGate("cli_invalida", "--codigo-offline aceita apenas 10 ou 1.");
      }
      opts.codigoOffline = n;
      continue;
    }

    if ((val = lerValor("--url")) !== null) {
      const limpo = val.trim();
      if (!limpo) {
        throw new ErroGate("cli_invalida", "--url exige uma URL válida.");
      }
      opts.url = limpo;
      continue;
    }

    if ((val = lerValor("--socket")) !== null) {
      const limpo = val.trim();
      if (!limpo || RE_CONTROLE.test(limpo)) {
        throw new ErroGate("cli_invalida", "--socket exige um caminho válido.");
      }
      opts.socket = limpo;
      continue;
    }

    if ((val = lerValor("--token-env")) !== null) {
      const limpo = val.trim();
      if (!RE_NOME_ENV.test(limpo)) {
        throw new ErroGate("cli_invalida", "--token-env exige um nome de variável de ambiente válido.");
      }
      opts.tokenEnv = limpo;
      continue;
    }

    if ((val = lerValor("--token-arquivo")) !== null) {
      const limpo = val.trim();
      if (!limpo || RE_CONTROLE.test(limpo)) {
        throw new ErroGate("cli_invalida", "--token-arquivo exige um caminho válido.");
      }
      opts.tokenArquivo = limpo;
      continue;
    }

    if ((val = lerValor("--timeout-ms")) !== null) {
      const n = parsearInteiroEstrito(val, "--timeout-ms");
      if (n < 1) {
        throw new ErroGate("cli_invalida", "--timeout-ms deve ser um inteiro positivo.");
      }
      opts.timeoutMs = Math.min(TIMEOUT_MAX_MS, Math.max(TIMEOUT_MIN_MS, n));
      continue;
    }

    if (arg.startsWith("-")) {
      const nome = nomeFlagSeguro(arg);
      if (RE_FLAG_ECOAVEL.test(nome)) {
        throw new ErroGate("cli_invalida", `Flag desconhecida: ${nome}`);
      }
      throw new ErroGate("cli_invalida", "Flag desconhecida inválida.");
    }
    throw new ErroGate("cli_invalida", "Argumento posicional inesperado.");
  }

  if (opts.url !== null && opts.socket !== null) {
    throw new ErroGate("transporte_conflitante", "Informe apenas --url ou --socket, nunca ambos.");
  }
  if (opts.tokenEnv !== null && opts.tokenArquivo !== null) {
    throw new ErroGate("token_conflitante", "Informe apenas --token-env ou --token-arquivo, nunca ambos.");
  }

  return opts;
}

/**
 * Resolve transporte efetivo (UDS ou HTTP/HTTPS), caminho com query params e token Bearer.
 */
export function resolverConfiguracao(opts, env = process.env) {
  if (!opts || typeof opts !== "object") {
    throw new ErroGate("cli_invalida", "Opções de configuração inválidas.");
  }

  const janelaS = opts.janelaS ?? JANELA_PADRAO_S;
  if (!Number.isInteger(janelaS) || janelaS < JANELA_MIN_S || janelaS > JANELA_MAX_S) {
    throw new ErroGate("cli_invalida", `janela_s deve ser inteiro entre ${JANELA_MIN_S} e ${JANELA_MAX_S}.`);
  }

  const codigoOffline = opts.codigoOffline ?? CODIGO_OFFLINE_PADRAO;
  if (codigoOffline !== CODIGO_OFFLINE_PADRAO && codigoOffline !== CODIGO_OFFLINE_COMPAT) {
    throw new ErroGate("cli_invalida", "codigoOffline aceita apenas 10 ou 1.");
  }

  const timeoutBruto = opts.timeoutMs ?? TIMEOUT_PADRAO_MS;
  if (!Number.isInteger(timeoutBruto) || timeoutBruto < 1) {
    throw new ErroGate("cli_invalida", "timeoutMs deve ser inteiro positivo.");
  }
  const timeoutMs = Math.min(TIMEOUT_MAX_MS, Math.max(TIMEOUT_MIN_MS, timeoutBruto));

  let modo = null;
  let socketPath = null;
  let urlInfo = null;

  if (opts.url && opts.socket) {
    throw new ErroGate("transporte_conflitante", "Informe apenas --url ou --socket, nunca ambos.");
  } else if (opts.socket) {
    modo = "uds";
    socketPath = opts.socket;
  } else if (opts.url) {
    urlInfo = validarUrlBase(opts.url);
    modo = urlInfo.protocolo;
  } else {
    const envSocket = typeof env.ORQ_NUCLEO_SOCKET === "string" ? env.ORQ_NUCLEO_SOCKET.trim() : "";
    const envUrl = typeof env.ORQ_NUCLEO_URL === "string" ? env.ORQ_NUCLEO_URL.trim() : "";
    if (envSocket && envUrl) {
      throw new ErroGate(
        "transporte_conflitante",
        "ORQ_NUCLEO_SOCKET e ORQ_NUCLEO_URL estão ambas definidas; selecione explicitamente com --socket ou --url.",
      );
    }
    if (envSocket) {
      if (RE_CONTROLE.test(envSocket)) {
        throw new ErroGate("socket_invalido", "ORQ_NUCLEO_SOCKET contém caracteres inválidos.");
      }
      modo = "uds";
      socketPath = envSocket;
    } else if (envUrl) {
      urlInfo = validarUrlBase(envUrl);
      modo = urlInfo.protocolo;
    } else {
      throw new ErroGate(
        "transporte_ausente",
        "Informe o destino do núcleo via --socket / ORQ_NUCLEO_SOCKET ou --url / ORQ_NUCLEO_URL.",
      );
    }
  }

  if (opts.tokenEnv && opts.tokenArquivo) {
    throw new ErroGate("token_conflitante", "Informe apenas --token-env ou --token-arquivo, nunca ambos.");
  }

  let token = null;
  if (opts.tokenArquivo) {
    token = lerTokenArquivo(opts.tokenArquivo);
  } else if (opts.tokenEnv) {
    if (!RE_NOME_ENV.test(opts.tokenEnv)) {
      throw new ErroGate("cli_invalida", "--token-env exige um nome de variável de ambiente válido.");
    }
    const valorEnv = env[opts.tokenEnv];
    if (typeof valorEnv !== "string" || !valorEnv.trim()) {
      throw new ErroGate(
        "token_ausente",
        "Variável de ambiente configurada para o token está ausente ou vazia.",
        { transporte: modo },
      );
    }
    token = sanitizarValorToken(valorEnv, "--token-env");
  } else {
    const valorPadrao = env[TOKEN_ENV_PADRAO];
    if (typeof valorPadrao === "string" && valorPadrao.trim().length > 0) {
      token = sanitizarValorToken(valorPadrao, TOKEN_ENV_PADRAO);
    } else if (modo !== "uds") {
      throw new ErroGate(
        "token_ausente",
        `Token Bearer obrigatório no modo ${modo.toUpperCase()} (defina ${TOKEN_ENV_PADRAO}, --token-env ou --token-arquivo).`,
        { transporte: modo },
      );
    }
  }

  const qs = new URLSearchParams();
  if (opts.slug) qs.set("slug", opts.slug);
  qs.set("janela_s", String(janelaS));
  if (opts.versaoMin) qs.set("versao_min", opts.versaoMin);

  const caminhoSemQuery = CAMINHO_DISPONIBILIDADE;
  const queryString = qs.toString();
  const caminhoComQuery = `${caminhoSemQuery}?${queryString}`;

  return {
    transporte: modo,
    socketPath,
    urlBase: urlInfo ? urlInfo.url : null,
    caminhoSemQuery,
    queryString,
    caminhoComQuery,
    token,
    slug: opts.slug ?? null,
    janelaS,
    versaoMin: opts.versaoMin ?? null,
    codigoOffline,
    timeoutMs,
    json: Boolean(opts.json),
    silencioso: Boolean(opts.silencioso),
  };
}

/**
 * Valida estritamente o contrato JSON de RespostaDisponibilidade (C7-24.1) e
 * projeta somente os campos sanitizados de SessaoDisponibilidade.
 */
export function validarRespostaDisponibilidade(dados, segredoParaRedigir = null) {
  if (!dados || typeof dados !== "object" || Array.isArray(dados)) {
    throw new ErroGate("contrato_invalido", "Resposta JSON deve ser um objeto.");
  }
  if (dados.ok !== true) {
    throw new ErroGate("resposta_nao_ok", "Resposta da API indicou ok !== true.");
  }
  if (typeof dados.disponivel !== "boolean") {
    throw new ErroGate("contrato_invalido", "Campo booleano 'disponivel' ausente ou inválido.");
  }
  if (typeof dados.motivo !== "string" || !dados.motivo.trim()) {
    throw new ErroGate("contrato_invalido", "Campo string 'motivo' ausente ou vazio.");
  }
  const motivoLimpo = sanitizarERedigir(dados.motivo, segredoParaRedigir);
  if (!motivoLimpo) {
    throw new ErroGate("contrato_invalido", "Campo string 'motivo' ausente ou vazio.");
  }

  let sessaoSanitizada = null;
  if (dados.sessao !== undefined && dados.sessao !== null) {
    const s = dados.sessao;
    if (typeof s !== "object" || Array.isArray(s)) {
      throw new ErroGate("contrato_invalido", "Campo 'sessao' deve ser um objeto.");
    }
    const out = {};
    if (s.id !== undefined) {
      if (!Number.isInteger(s.id)) {
        throw new ErroGate("contrato_invalido", "Campo 'sessao.id' inválido.");
      }
      out.id = s.id;
    }
    if (s.slug !== undefined) {
      if (typeof s.slug !== "string" || !s.slug.trim()) {
        throw new ErroGate("contrato_invalido", "Campo 'sessao.slug' inválido.");
      }
      const slugLimpo = sanitizarERedigir(s.slug, segredoParaRedigir);
      if (!slugLimpo) {
        throw new ErroGate("contrato_invalido", "Campo 'sessao.slug' inválido.");
      }
      out.slug = slugLimpo;
    }
    if (s.nome !== undefined) {
      if (typeof s.nome !== "string") {
        throw new ErroGate("contrato_invalido", "Campo 'sessao.nome' inválido.");
      }
      out.nome = sanitizarERedigir(s.nome, segredoParaRedigir);
    }
    if (s.versao !== undefined) {
      if (typeof s.versao !== "string") {
        throw new ErroGate("contrato_invalido", "Campo 'sessao.versao' inválido.");
      }
      out.versao = sanitizarERedigir(s.versao, segredoParaRedigir);
    }
    if (s.estado !== undefined) {
      if (typeof s.estado !== "string") {
        throw new ErroGate("contrato_invalido", "Campo 'sessao.estado' inválido.");
      }
      out.estado = sanitizarERedigir(s.estado, segredoParaRedigir);
    }
    if (s.abas_total !== undefined) {
      if (!Number.isInteger(s.abas_total) || s.abas_total < 0) {
        throw new ErroGate("contrato_invalido", "Campo 'sessao.abas_total' inválido.");
      }
      out.abas_total = s.abas_total;
    }
    if (s.visto_ha_s !== undefined) {
      if (s.visto_ha_s !== null && (!Number.isInteger(s.visto_ha_s) || s.visto_ha_s < 0)) {
        throw new ErroGate("contrato_invalido", "Campo 'sessao.visto_ha_s' inválido.");
      }
      out.visto_ha_s = s.visto_ha_s;
    }
    sessaoSanitizada = out;
  }

  return {
    ok: true,
    disponivel: dados.disponivel,
    motivo: motivoLimpo,
    ...(sessaoSanitizada !== null ? { sessao: sessaoSanitizada } : {}),
  };
}

function verificarSocketUds(socketPath) {
  if (process.platform === "win32") return;
  let st;
  try {
    st = lstatSync(socketPath);
  } catch (err) {
    const cod = err && typeof err === "object" && "code" in err ? String(err.code) : "erro";
    throw new ErroGate("socket_indisponivel", `Soquete UDS indisponível (${cod}).`, { transporte: "uds" });
  }
  if (st.isSymbolicLink()) {
    throw new ErroGate("socket_symlink_recusado", "Soquete UDS não pode ser link simbólico.", { transporte: "uds" });
  }
  if (!st.isSocket()) {
    throw new ErroGate("socket_invalido", "Caminho informado em --socket não é um soquete Unix.", { transporte: "uds" });
  }
}

function requisitarHttpFailClosed(config) {
  if (config.transporte === "uds") {
    verificarSocketUds(config.socketPath);
  }

  const headers = {
    Accept: "application/json",
    "User-Agent": USER_AGENT,
    Connection: "close",
  };
  if (config.transporte === "uds") {
    headers.Host = "localhost";
  }
  if (config.token) {
    headers.Authorization = `Bearer ${config.token}`;
  }

  return new Promise((resolvePromise, rejectPromise) => {
    let finalizado = false;
    let respostaRecebida = false;
    let req;
    let deadlineTimer = null;

    const limparTimer = () => {
      if (deadlineTimer !== null) {
        clearTimeout(deadlineTimer);
        deadlineTimer = null;
      }
    };

    const falhar = (err) => {
      if (finalizado) return;
      finalizado = true;
      limparTimer();
      rejectPromise(err);
    };

    const concluir = (valor) => {
      if (finalizado) return;
      finalizado = true;
      limparTimer();
      resolvePromise(valor);
    };

    const onResponse = (res) => {
      respostaRecebida = true;
      const statusCode = res.statusCode ?? 0;

      // Fail-closed: nunca seguir redirects 3xx (evita vazamento do cabeçalho Authorization).
      if (statusCode >= 300 && statusCode < 400) {
        res.resume();
        req.destroy();
        falhar(
          new ErroGate("redirect_recusado", `Redirect HTTP recusado (status ${statusCode}).`, {
            httpStatus: statusCode,
            transporte: config.transporte,
          }),
        );
        return;
      }

      if (statusCode !== 200) {
        res.resume();
        req.destroy();
        falhar(
          new ErroGate("http_status_invalido", `API devolveu HTTP ${statusCode} (esperado 200).`, {
            httpStatus: statusCode,
            transporte: config.transporte,
          }),
        );
        return;
      }

      const contentLengthHeader = res.headers["content-length"];
      if (typeof contentLengthHeader === "string" && /^\d+$/.test(contentLengthHeader.trim())) {
        const anunciado = Number.parseInt(contentLengthHeader.trim(), 10);
        if (anunciado > MAX_CORPO_BYTES) {
          res.destroy();
          req.destroy();
          falhar(
            new ErroGate("corpo_muito_grande", `Resposta excede o limite de ${MAX_CORPO_BYTES} bytes.`, {
              httpStatus: statusCode,
              transporte: config.transporte,
            }),
          );
          return;
        }
      }

      const pedacos = [];
      let totalBytes = 0;

      res.on("data", (chunk) => {
        if (finalizado) return;
        const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        totalBytes += buf.length;
        if (totalBytes > MAX_CORPO_BYTES) {
          res.destroy();
          req.destroy();
          falhar(
            new ErroGate("corpo_muito_grande", `Resposta excede o limite de ${MAX_CORPO_BYTES} bytes.`, {
              httpStatus: statusCode,
              transporte: config.transporte,
            }),
          );
          return;
        }
        pedacos.push(buf);
      });

      res.on("error", (err) => {
        const cod = err && typeof err === "object" && "code" in err ? String(err.code) : "erro";
        falhar(
          new ErroGate("erro_rede", `Falha ao ler resposta HTTP (${cod}).`, {
            httpStatus: statusCode,
            transporte: config.transporte,
          }),
        );
      });

      res.on("end", () => {
        if (finalizado) return;
        if (!res.complete) {
          falhar(
            new ErroGate("resposta_incompleta", "Conexão encerrada antes do fim da resposta HTTP.", {
              httpStatus: statusCode,
              transporte: config.transporte,
            }),
          );
          return;
        }
        const texto = Buffer.concat(pedacos, totalBytes).toString("utf8");
        concluir({ statusCode, texto });
      });

      res.on("close", () => {
        if (!finalizado && !res.complete) {
          falhar(
            new ErroGate("resposta_incompleta", "Resposta HTTP interrompida antes da conclusão.", {
              httpStatus: statusCode,
              transporte: config.transporte,
            }),
          );
        }
      });
    };

    try {
      if (config.transporte === "uds") {
        req = http.request(
          {
            socketPath: config.socketPath,
            path: config.caminhoComQuery,
            method: "GET",
            headers,
            agent: false,
          },
          onResponse,
        );
      } else if (config.transporte === "https") {
        const destino = new URL(config.urlBase.origin);
        destino.pathname = config.caminhoSemQuery;
        destino.search = config.queryString;
        if (destino.origin !== config.urlBase.origin) {
          throw new ErroGate("url_invalida", "Origem efetiva divergente da URL base.");
        }
        req = https.request(
          destino,
          {
            method: "GET",
            headers,
            agent: false,
            rejectUnauthorized: true,
          },
          onResponse,
        );
      } else {
        const destino = new URL(config.urlBase.origin);
        destino.pathname = config.caminhoSemQuery;
        destino.search = config.queryString;
        if (destino.origin !== config.urlBase.origin) {
          throw new ErroGate("url_invalida", "Origem efetiva divergente da URL base.");
        }
        req = http.request(
          destino,
          {
            method: "GET",
            headers,
            agent: false,
          },
          onResponse,
        );
      }
    } catch (err) {
      const msg = redigirSegredo(err instanceof Error ? err.message : String(err), config.token);
      falhar(new ErroGate("erro_rede", `Falha ao iniciar requisição: ${msg}`, { transporte: config.transporte }));
      return;
    }

    // Deadline total (mantém o event loop ativo até resolver/falhar e é sempre limpo em limparTimer).
    deadlineTimer = setTimeout(() => {
      if (finalizado) return;
      req.destroy();
      falhar(
        new ErroGate("timeout", `Tempo limite excedido (${config.timeoutMs} ms).`, {
          transporte: config.transporte,
        }),
      );
    }, config.timeoutMs);

    req.setTimeout(config.timeoutMs, () => {
      if (finalizado) return;
      req.destroy();
      falhar(
        new ErroGate("timeout", `Tempo limite de conexão excedido (${config.timeoutMs} ms).`, {
          transporte: config.transporte,
        }),
      );
    });

    req.on("upgrade", (res, socket) => {
      if (socket && typeof socket.destroy === "function") {
        socket.destroy();
      }
      req.destroy();
      const statusUpgrade = res && typeof res.statusCode === "number" ? res.statusCode : 101;
      falhar(
        new ErroGate("http_status_invalido", `Protocolo HTTP ${statusUpgrade} Switching Protocols recusado.`, {
          httpStatus: statusUpgrade,
          transporte: config.transporte,
        }),
      );
    });

    req.on("connect", (res, socket) => {
      if (socket && typeof socket.destroy === "function") {
        socket.destroy();
      }
      req.destroy();
      const statusConnect = res && typeof res.statusCode === "number" ? res.statusCode : 0;
      falhar(
        new ErroGate("http_status_invalido", `Resposta HTTP CONNECT (${statusConnect}) recusada.`, {
          httpStatus: statusConnect,
          transporte: config.transporte,
        }),
      );
    });

    req.on("error", (err) => {
      const cod = err && typeof err === "object" && "code" in err ? String(err.code) : "erro";
      falhar(
        new ErroGate("erro_rede", `Erro de comunicação com o núcleo (${cod}).`, {
          transporte: config.transporte,
        }),
      );
    });

    req.on("close", () => {
      if (finalizado) return;
      if (!respostaRecebida) {
        falhar(
          new ErroGate("resposta_incompleta", "Conexão encerrada antes de receber resposta HTTP.", {
            transporte: config.transporte,
          }),
        );
        return;
      }
      setImmediate(() => {
        if (!finalizado) {
          falhar(
            new ErroGate("resposta_incompleta", "Requisição encerrada antes da conclusão da resposta HTTP.", {
              transporte: config.transporte,
            }),
          );
        }
      });
    });

    req.end();
  });
}

/**
 * Executa a consulta de disponibilidade já com a configuração resolvida.
 */
export async function consultarDisponibilidade(config) {
  const { statusCode, texto } = await requisitarHttpFailClosed(config);

  let json;
  try {
    json = JSON.parse(texto);
  } catch {
    throw new ErroGate("json_invalido", "Corpo da resposta não é JSON válido.", {
      httpStatus: statusCode,
      transporte: config.transporte,
    });
  }

  const validado = validarRespostaDisponibilidade(json, config.token);
  const codigoSaida = validado.disponivel ? CODIGO_ONLINE : config.codigoOffline;

  return {
    ok: true,
    disponivel: validado.disponivel,
    codigo_saida: codigoSaida,
    motivo: validado.motivo,
    transporte: config.transporte,
    http_status: statusCode,
    ...(validado.sessao !== undefined ? { sessao: validado.sessao } : {}),
  };
}

export function textoAjuda() {
  return [
    "Uso: chrome-online-gate.mjs [opções]",
    "",
    "Consulta GET /api/v1/conexoes/navegadores/extensao/disponibilidade (UDS ou HTTP loopback/HTTPS).",
    "",
    "Opções de transporte:",
    "  --socket <caminho>          Soquete Unix do núcleo (fallback: ORQ_NUCLEO_SOCKET)",
    "  --url <origem>              Origem https:// ou http:// loopback, sem caminho (fallback: ORQ_NUCLEO_URL)",
    "  --token-env <VAR>           Variável de ambiente com Bearer token (padrão: ORQ_GATE_TOKEN)",
    "  --token-arquivo <caminho>   Arquivo regular (não symlink) com Bearer token",
    "",
    "Opções de consulta e saída:",
    `  --slug <slug>               Filtra sessão específica da extensão Chrome`,
    `  --janela-s <10..600>        Janela máxima desde o último contato (padrão: ${JANELA_PADRAO_S})`,
    "  --versao-min <semver>       Versão mínima exigida da extensão (ex.: 0.3.0)",
    `  --codigo-offline <10|1>     Código de saída quando offline (padrão: ${CODIGO_OFFLINE_PADRAO})`,
    `  --timeout-ms <500..30000>   Tempo limite em ms, clampado (padrão: ${TIMEOUT_PADRAO_MS})`,
    "  --json                      Imprime resposta estruturada em JSON no stdout",
    "  --silencioso                Suprime toda saída em stdout e stderr",
    "  --ajuda                     Mostra esta ajuda (somente isolada) e sai com código 0",
    "",
    "Códigos de saída:",
    "  0   Extensão online e compatível",
    "  10  Extensão offline/pausada/versão insuficiente (ou 1 com --codigo-offline 1)",
    "  2   Erro técnico (CLI, transporte, autenticação, HTTP != 200, rede/timeout ou contrato)",
  ].join("\n");
}

function formatarResumoTexto(res, segredo = null) {
  if (!res.ok) {
    const cod = sanitizarERedigir(res.erro?.codigo ?? "tecnico", segredo) || "tecnico";
    const msg = sanitizarERedigir(res.erro?.mensagem ?? "falha técnica", segredo) || "falha técnica";
    return `erro [${cod}]: ${msg}`;
  }
  const motivo = sanitizarERedigir(res.motivo, segredo);
  const sessaoTexto = res.sessao
    ? {
        slug: sanitizarERedigir(res.sessao.slug ?? "", segredo),
        versao: sanitizarERedigir(res.sessao.versao ?? "", segredo),
        nome: sanitizarERedigir(res.sessao.nome ?? "", segredo),
        estado: sanitizarERedigir(res.sessao.estado ?? "", segredo),
      }
    : null;

  if (res.disponivel) {
    if (sessaoTexto && sessaoTexto.slug) {
      const ver = sessaoTexto.versao ? ` v${sessaoTexto.versao}` : "";
      const visto = typeof res.sessao?.visto_ha_s === "number" ? `, visto há ${res.sessao.visto_ha_s}s` : "";
      return `online: ${sessaoTexto.slug}${ver} (${motivo}${visto})`;
    }
    return `online: ${motivo}`;
  }
  const slug = sessaoTexto && sessaoTexto.slug ? ` (${sessaoTexto.slug})` : "";
  return `offline: ${motivo}${slug}`;
}

/**
 * Executa o fluxo completo do gate (CLI args + env -> resultado estruturado),
 * convertendo qualquer falha técnica para codigo_saida = 2 sem vazar segredos.
 */
export async function executarGate(argv = [], env = process.env) {
  let tokenConhecido =
    env && typeof env[TOKEN_ENV_PADRAO] === "string" && env[TOKEN_ENV_PADRAO].trim()
      ? env[TOKEN_ENV_PADRAO].trim()
      : null;
  try {
    const opts = parseArgs(argv);
    if (opts.ajuda) {
      return {
        ok: true,
        ajuda: true,
        codigo_saida: CODIGO_ONLINE,
        texto_ajuda: textoAjuda(),
      };
    }
    const config = resolverConfiguracao(opts, env);
    if (config.token) tokenConhecido = config.token;
    return await consultarDisponibilidade(config);
  } catch (err) {
    const codigoErro = err instanceof ErroGate ? err.codigo : "erro_interno";
    const mensagemBruta = err instanceof Error ? err.message : String(err);
    const mensagem = sanitizarERedigir(mensagemBruta, tokenConhecido);
    return {
      ok: false,
      disponivel: false,
      codigo_saida: CODIGO_ERRO,
      ...(err instanceof ErroGate && err.transporte ? { transporte: err.transporte } : {}),
      ...(err instanceof ErroGate && err.httpStatus !== undefined ? { http_status: err.httpStatus } : {}),
      erro: {
        codigo: codigoErro,
        mensagem,
      },
    };
  }
}

function detectarFlagsSaidaFallback(argv) {
  let json = false;
  let silencioso = false;
  const flagsComValor = new Set([
    "--slug",
    "--janela-s",
    "--versao-min",
    "--codigo-offline",
    "--url",
    "--socket",
    "--token-env",
    "--token-arquivo",
    "--timeout-ms",
    "--token",
    "-t",
  ]);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (flagsComValor.has(a)) {
      i++;
      continue;
    }
    if (a === "--json") json = true;
    else if (a === "--silencioso") silencioso = true;
  }
  return { json, silencioso };
}

function ehExecucaoDireta() {
  if (!process.argv[1]) return false;
  try {
    return realpathSync(process.argv[1]) === realpathSync(ESTE_ARQUIVO);
  } catch {
    return resolve(process.argv[1]) === ESTE_ARQUIVO;
  }
}

if (ehExecucaoDireta()) {
  const argv = process.argv.slice(2);
  let flagsSaida;
  try {
    const opts = parseArgs(argv);
    flagsSaida = { json: opts.json, silencioso: opts.silencioso };
  } catch {
    flagsSaida = detectarFlagsSaidaFallback(argv);
  }

  const resultado = await executarGate(argv, process.env);

  if (resultado.ajuda) {
    process.stdout.write(`${resultado.texto_ajuda}\n`);
    process.exit(CODIGO_ONLINE);
  }

  if (!flagsSaida.silencioso) {
    if (flagsSaida.json) {
      process.stdout.write(`${JSON.stringify(resultado)}\n`);
    } else if (resultado.ok) {
      process.stdout.write(`${formatarResumoTexto(resultado)}\n`);
    } else {
      process.stderr.write(`${formatarResumoTexto(resultado)}\n`);
    }
  }

  process.exit(resultado.codigo_saida);
}
