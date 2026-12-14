#!/usr/bin/env node
// P4: orçamento de desempenho (TESTES.md seção 2; ARQUITETURA-V2 seção 7).
// Sobe a pilha local de verdade (scripts/pilha-local.sh: servico + motor
// pareado + agente falso) e mede, em rodadas seguidas, cada uma com pilha
// nova:
//   1. motor e serviço parados por N s (padrão 600): RSS, PSS, memória privada
//      e pico (VmHWM);
//   2. 20 sessões do agente falso soltando texto por N s (padrão 600): pico do
//      grupo serviço + motor + anfitriões persistentes (sem os agentes falsos),
//      com quebra exata de RSS/PSS/privada por processo anfitrião e sobrecarga
//      por sessão; no mesmo tempo, a rota quente da API (leituras e escrita)
//      com 20 sessões ativas, p50/p95/p99;
//   3. evento até a tela: 1 pedaço a cada 20 ms por 60 s numa sessão, da hora
//      do evento no motor (campo `hora`) até a chegada no fluxo SSE do
//      serviço (cliente da tela), conferindo ordem e perda pelo número;
//   4. tamanho dos executáveis (como estão e sem símbolos).
// A carga da máquina (load average) vai junto de cada fase.
//
// Uso:
//   node scripts/p4/p4.mjs --alvo-dir <pasta com servico, motor e motor-agente-falso>
//        --saida <pasta> [--rodadas 3] [--ocioso-s 600] [--carga-s 600]
//        [--sessoes 20] [--latencia-pedacos 3000]
// Sem dependência externa: só Node.
import { spawn, spawnSync } from "node:child_process";
import {
  readFileSync,
  readdirSync,
  rmSync,
  writeFileSync,
  mkdirSync,
  statSync,
  unlinkSync,
  createWriteStream,
  existsSync,
} from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const AQUI = path.dirname(fileURLToPath(import.meta.url));
const RAIZ = path.resolve(AQUI, "..", "..");

function args() {
  const a = process.argv.slice(2);
  const o = { rodadas: 3, ociosoS: 600, cargaS: 600, sessoes: 20, latenciaPedacos: 3000 };
  for (let i = 0; i < a.length; i++) {
    const v = a[i + 1];
    switch (a[i]) {
      case "--alvo-dir": o.alvo = path.resolve(v); i++; break;
      case "--saida": o.saida = path.resolve(v); i++; break;
      case "--rodadas": o.rodadas = Number(v); i++; break;
      case "--ocioso-s": o.ociosoS = Number(v); i++; break;
      case "--carga-s": o.cargaS = Number(v); i++; break;
      case "--sessoes": o.sessoes = Number(v); i++; break;
      case "--latencia-pedacos": o.latenciaPedacos = Number(v); i++; break;
      default: throw new Error(`argumento desconhecido: ${a[i]}`);
    }
  }
  if (!o.alvo || !o.saida) throw new Error("uso: --alvo-dir <pasta> --saida <pasta>");
  return o;
}

const dormir = (ms) => new Promise((r) => setTimeout(r, ms));
const agora = () => Date.now();
const carga = () => readFileSync("/proc/loadavg", "utf8").split(" ").slice(0, 3).map(Number);

function percentil(v, p) {
  if (!v.length) return null;
  const s = [...v].sort((a, b) => a - b);
  return s[Math.min(s.length - 1, Math.ceil((p / 100) * s.length) - 1)];
}
const resumo = (v) => ({
  n: v.length,
  p50: percentil(v, 50),
  p95: percentil(v, 95),
  p99: percentil(v, 99),
  max: v.length ? Math.max(...v) : null,
});

const mib = (kib) => (kib == null ? null : Math.round((kib / 1024) * 10) / 10);
const mib2 = (kib) => (kib == null ? null : Math.round((kib / 1024) * 100) / 100);

function resumoKib(vals) {
  const limpos = vals.filter((x) => typeof x === "number" && Number.isFinite(x));
  if (!limpos.length) {
    return { n: 0, min: null, p50: null, p95: null, max: null, media: null, total: null };
  }
  const soma = limpos.reduce((acc, x) => acc + x, 0);
  return {
    n: limpos.length,
    min: mib2(Math.min(...limpos)),
    p50: mib2(percentil(limpos, 50)),
    p95: mib2(percentil(limpos, 95)),
    max: mib2(Math.max(...limpos)),
    media: mib2(soma / limpos.length),
    total: mib(soma),
  };
}

// ---------------------------------------------------------------- memória
function memoria(pid) {
  const st = readFileSync(`/proc/${pid}/status`, "utf8");
  const kb = (k) => Number((st.match(new RegExp(`^${k}:\\s+(\\d+) kB`, "m")) || [0, 0])[1]);
  let pss = null;
  let pssAnon = null;
  let pssFile = null;
  let privClean = null;
  let privDirty = null;
  let sharedClean = null;
  let sharedDirty = null;
  let anon = null;
  let swap = null;
  let swapPss = null;
  try {
    const r = readFileSync(`/proc/${pid}/smaps_rollup`, "utf8");
    const skb = (k) => {
      const m = r.match(new RegExp(`^${k}:\\s+(\\d+) kB`, "m"));
      return m ? Number(m[1]) : null;
    };
    pss = skb("Pss");
    pssAnon = skb("Pss_Anon");
    pssFile = skb("Pss_File");
    privClean = skb("Private_Clean");
    privDirty = skb("Private_Dirty");
    sharedClean = skb("Shared_Clean");
    sharedDirty = skb("Shared_Dirty");
    anon = skb("Anonymous");
    swap = skb("Swap");
    swapPss = skb("SwapPss");
  } catch {}
  const statRaw = readFileSync(`/proc/${pid}/stat`, "utf8");
  const cpu = statRaw.slice(statRaw.lastIndexOf(") ") + 2).split(" ");
  const priv = privClean != null && privDirty != null ? privClean + privDirty : null;
  const shared = sharedClean != null && sharedDirty != null ? sharedClean + sharedDirty : null;
  return {
    rss_kib: kb("VmRSS"),
    hwm_kib: kb("VmHWM"),
    pss_kib: pss,
    pss_anon_kib: pssAnon,
    pss_file_kib: pssFile,
    priv_kib: priv,
    shared_kib: shared,
    anon_kib: anon,
    swap_kib: swap,
    swap_pss_kib: swapPss,
    cpu_ticks: Number(cpu[11]) + Number(cpu[12]),
  };
}

function cmdlineDe(pid) {
  try {
    return readFileSync(`/proc/${pid}/cmdline`, "utf8").split("\0").filter(Boolean);
  } catch {
    return null;
  }
}

function processos(pids) {
  const p = {};
  for (const pid of pids) {
    try {
      const comm = readFileSync(`/proc/${pid}/comm`, "utf8").trim();
      if (comm === "servico" || comm === "motor") p[comm] = pid;
    } catch {}
  }
  if (!p.servico || !p.motor) throw new Error(`pids da pilha sem servico ou motor: ${JSON.stringify(pids)}`);
  return p;
}

/**
 * Descobre os processos `motor anfitriao` vivos pertencentes à pilha atual a
 * partir dos descritores gravados em `$XDG_DATA_HOME/motor/anfitrioes/*.json`,
 * conferindo `/proc/<pid>/cmdline` para evitar PID reaproveitado e separando
 * explicitamente os processos do agente falso (`pid_agente`).
 */
function anfitrioesDaPilha(info) {
  const dir = path.join(info.pasta, "motor/home/.local/share/motor/anfitrioes");
  if (!existsSync(dir)) return [];
  const lista = [];
  let entradas = [];
  try {
    entradas = readdirSync(dir);
  } catch {
    return [];
  }
  for (const nome of entradas) {
    if (!nome.endsWith(".json")) continue;
    try {
      const d = JSON.parse(readFileSync(path.join(dir, nome), "utf8"));
      const pid = Number(d.pid_anfitriao);
      if (!Number.isInteger(pid) || pid <= 0) continue;
      const argv = cmdlineDe(pid);
      if (!argv) continue;
      const ehAnfitriao = argv.includes("anfitriao") && argv.some((a) => a.includes(info.pasta));
      if (!ehAnfitriao) continue;
      let pidAgente = Number(d.pid_agente);
      if (!Number.isInteger(pidAgente) || pidAgente <= 0) pidAgente = null;
      else {
        const argvAg = cmdlineDe(pidAgente);
        if (!argvAg || !argvAg.some((a) => a.includes(info.pasta))) pidAgente = null;
      }
      lista.push({ sessao: String(d.sessao ?? nome), pid, pid_agente: pidAgente });
    } catch {}
  }
  return lista;
}

function amostrarGrupo(pids, info) {
  const servico = memoria(pids.servico);
  const motor = memoria(pids.motor);
  const listaAnf = anfitrioesDaPilha(info);
  const anfs = [];
  const agentes = [];
  for (const item of listaAnf) {
    try {
      anfs.push({ sessao: item.sessao, pid: item.pid, ...memoria(item.pid) });
    } catch {}
    if (item.pid_agente) {
      try {
        agentes.push({ sessao: item.sessao, pid: item.pid_agente, ...memoria(item.pid_agente) });
      } catch {}
    }
  }
  const soma = (arr, campo) => arr.reduce((acc, x) => acc + (x[campo] ?? 0), 0);
  const smRss = servico.rss_kib + motor.rss_kib;
  const smPss = (servico.pss_kib ?? 0) + (motor.pss_kib ?? 0);
  const anfRss = soma(anfs, "rss_kib");
  const anfPss = soma(anfs, "pss_kib");
  const anfPriv = soma(anfs, "priv_kib");
  const anfSwapPss = soma(anfs, "swap_pss_kib");
  return {
    servico,
    motor,
    anfs,
    agentes,
    sm_rss_kib: smRss,
    sm_pss_kib: smPss,
    anf_rss_kib: anfRss,
    anf_pss_kib: anfPss,
    anf_priv_kib: anfPriv,
    anf_swap_pss_kib: anfSwapPss,
    motor_total_rss_kib: motor.rss_kib + anfRss,
    motor_total_pss_kib: (motor.pss_kib ?? 0) + anfPss,
    grupo_rss_kib: smRss + anfRss,
    grupo_pss_kib: smPss + anfPss,
  };
}

// ---------------------------------------------------------------- pilha
async function subirPilha(o, pastaRodada) {
  const log = createWriteStream(path.join(pastaRodada, "pilha.log"));
  const filho = spawn("bash", [path.join(RAIZ, "scripts/pilha-local.sh"), "--alvo-dir", o.alvo, "--roteiro", path.join(AQUI, "roteiro-p4.toml")], {
    cwd: RAIZ,
    stdio: ["ignore", "pipe", "pipe"],
  });
  filho.stderr.pipe(log);
  const linha = await new Promise((ok, falha) => {
    let buf = "";
    const t = setTimeout(() => falha(new Error("a pilha não subiu em 180 s")), 180000);
    filho.stdout.on("data", (d) => {
      buf += d.toString();
      const i = buf.indexOf("\n");
      if (i >= 0) { clearTimeout(t); ok(buf.slice(0, i)); }
    });
    filho.on("exit", (c) => { clearTimeout(t); falha(new Error(`a pilha saiu com ${c}`)); });
  });
  return { filho, info: JSON.parse(linha) };
}

async function descerPilha(p) {
  if (p.filho.exitCode === null) {
    p.filho.kill("SIGTERM");
    for (let i = 0; i < 100 && p.filho.exitCode === null; i++) await dormir(100);
  }
  if (p.filho.exitCode !== null && p.info?.pasta && path.basename(p.info.pasta).startsWith("pilha-n1.")) {
    try { rmSync(p.info.pasta, { recursive: true, force: true }); } catch {}
  }
}

// ---------------------------------------------------------------- HTTP
function cliente(info) {
  const base = new URL(info.alvo);
  const agente = new http.Agent({ keepAlive: true, maxSockets: 16 });
  let cookie = "";
  async function pedir(metodo, caminho, corpo, extra = {}) {
    const dados = corpo === undefined ? null : Buffer.from(JSON.stringify(corpo));
    const t0 = performance.now();
    return new Promise((ok, falha) => {
      const r = http.request(
        { host: base.hostname, port: base.port, method: metodo, path: caminho, agent: agente,
          headers: { Origin: info.origem, Accept: "application/json", ...(cookie ? { Cookie: cookie } : {}),
            ...(dados ? { "Content-Type": "application/json", "Content-Length": dados.length } : {}), ...extra } },
        (res) => {
          const partes = [];
          res.on("data", (c) => partes.push(c));
          res.on("end", () => {
            const ms = performance.now() - t0;
            const sc = res.headers["set-cookie"];
            if (sc) cookie = sc.map((c) => c.split(";")[0]).join("; ");
            let json = null;
            try { json = JSON.parse(Buffer.concat(partes).toString()); } catch {}
            ok({ status: res.statusCode, json, ms });
          });
        },
      );
      r.on("error", falha);
      r.setTimeout(30000, () => r.destroy(new Error(`${metodo} ${caminho}: sem resposta em 30 s`)));
      if (dados) r.write(dados);
      r.end();
    });
  }
  function fluxo(caminho, aoEvento) {
    let req;
    let fechado = false;
    const abrir = () => {
      req = http.get({ host: base.hostname, port: base.port, path: caminho,
        headers: { Accept: "text/event-stream", Origin: info.origem, Cookie: cookie } }, (res) => {
        let buf = "";
        res.on("data", (c) => {
          const chegou = agora();
          buf += c.toString();
          let i;
          while ((i = buf.indexOf("\n\n")) >= 0) {
            const bloco = buf.slice(0, i);
            buf = buf.slice(i + 2);
            const dados = bloco.split("\n").filter((l) => l.startsWith("data:")).map((l) => l.slice(5).trimStart()).join("\n");
            const ev = bloco.split("\n").find((l) => l.startsWith("event:"))?.slice(6).trim();
            if (!dados) continue;
            try { aoEvento(JSON.parse(dados), chegou, ev); } catch {}
          }
        });
        res.on("end", () => { if (!fechado) setTimeout(abrir, 200); });
      });
      req.on("error", () => { if (!fechado) setTimeout(abrir, 200); });
    };
    abrir();
    return () => { fechado = true; req?.destroy(); };
  }
  return { pedir, fluxo, fechar: () => agente.destroy() };
}

async function entrar(c, info) {
  const adm = info.pessoas.find((p) => p.papel === "administrador");
  const senha = readFileSync(adm.senha_arquivo, "utf8").trim();
  const r = await c.pedir("POST", "/api/v1/sessao-web/entrar", { pessoa: adm.pessoa, senha });
  if (r.status !== 200 || r.json?.ok !== true) throw new Error(`entrar: ${r.status} ${JSON.stringify(r.json)}`);
}

let chaveN = 0;
// Comando que muda estado, com chave de idempotência: 202 (C-25) repete a
// mesma chave até o resultado sair.
async function comando(c, metodo, caminho, corpo) {
  const chave = `p4-${process.pid}-${++chaveN}`;
  const t0 = performance.now();
  for (let i = 0; i < 120; i++) {
    const r = await c.pedir(metodo, caminho, corpo, { "Idempotency-Key": chave });
    if (r.status !== 202) return { ...r, ms_total: performance.now() - t0 };
    await dormir(250);
  }
  throw new Error(`${metodo} ${caminho}: ficou em 202`);
}

async function abrirSessao(c, info, primeiro) {
  const corpo = { no: info.no, agente: "falso", perfil: "teste", pasta: info.pasta_trabalho, modo: { classe: "pergunta_sempre" } };
  if (primeiro) corpo.primeiro_pedido = { texto: primeiro };
  const r = await comando(c, "POST", "/api/v1/sessoes", corpo);
  if (r.status !== 200 || !r.json?.sessao) throw new Error(`abrir sessão: ${r.status} ${JSON.stringify(r.json)}`);
  return r.json.sessao;
}

// ---------------------------------------------------------------- fases
async function faseOciosa(o, pids) {
  const ini = { carga: carga(), t: agora() };
  const cpu0 = { servico: memoria(pids.servico).cpu_ticks, motor: memoria(pids.motor).cpu_ticks };
  if (o.ociosoS > 0) await dormir(o.ociosoS * 1000);
  const m = { servico: memoria(pids.servico), motor: memoria(pids.motor) };
  const tick = 100; // _SC_CLK_TCK no Linux
  const cpu = (q) => (o.ociosoS > 0 ? Math.round(((m[q].cpu_ticks - cpu0[q]) / tick / o.ociosoS) * 100 * 1000) / 1000 : null);
  return {
    segundos: o.ociosoS, carga_inicio: ini.carga, carga_fim: carga(),
    motor: { rss_mib: mib(m.motor.rss_kib), pss_mib: mib(m.motor.pss_kib), priv_mib: mib(m.motor.priv_kib), pico_mib: mib(m.motor.hwm_kib), cpu_pct: cpu("motor") },
    servico: { rss_mib: mib(m.servico.rss_kib), pss_mib: mib(m.servico.pss_kib), priv_mib: mib(m.servico.priv_kib), pico_mib: mib(m.servico.hwm_kib), cpu_pct: cpu("servico") },
  };
}

async function faseCarga(o, c, info, pids, parado) {
  const politica = path.join(info.pasta, "motor/home/.config/motor/politica.toml");
  const p = readFileSync(politica, "utf8");
  // A pilha deixa 4 sessões acordadas; a P4 pede 20 em turno.
  writeFileSync(politica, p.replace(/teto_sessoes_acordadas = \d+/, `teto_sessoes_acordadas = ${o.sessoes + 5}`));
  const cargaIni = carga();
  let eventosGlobais = 0;
  const fecharGlobal = c.fluxo("/api/v1/fluxo", () => { eventosGlobais++; });
  const sessoes = [];
  for (let i = 0; i < o.sessoes; i++) sessoes.push(await abrirSessao(c, info, "p4-carga"));
  let pedacosVistos = 0;
  const fecharSessao1 = c.fluxo(`/api/v1/sessoes/${sessoes[0]}/fluxo`, (ev) => { if (ev.nome === "mensagem.pedaco") pedacosVistos++; });
  const t0 = agora();
  const fim = t0 + o.cargaS * 1000;

  let picoServicoMotorRss = 0;
  let picoServicoMotorPss = 0;
  let picoAnfitrioesRss = 0;
  let picoAnfitrioesPss = 0;
  let picoAnfitrioesPriv = 0;
  let picoMotorTotalRss = 0;
  let picoMotorTotalPss = 0;
  let picoGrupoRss = 0;
  let picoGrupoPss = 0;
  let minAnfitrioes = Infinity;
  let maxAnfitrioes = 0;
  let amostras = 0;
  const serieMemoria = [];
  let proxCheckpointS = 0;

  const registrarAmostra = () => {
    try {
      const a = amostrarGrupo(pids, info);
      picoServicoMotorRss = Math.max(picoServicoMotorRss, a.sm_rss_kib);
      picoServicoMotorPss = Math.max(picoServicoMotorPss, a.sm_pss_kib);
      picoAnfitrioesRss = Math.max(picoAnfitrioesRss, a.anf_rss_kib);
      picoAnfitrioesPss = Math.max(picoAnfitrioesPss, a.anf_pss_kib);
      picoAnfitrioesPriv = Math.max(picoAnfitrioesPriv, a.anf_priv_kib);
      picoMotorTotalRss = Math.max(picoMotorTotalRss, a.motor_total_rss_kib);
      picoMotorTotalPss = Math.max(picoMotorTotalPss, a.motor_total_pss_kib);
      picoGrupoRss = Math.max(picoGrupoRss, a.grupo_rss_kib);
      picoGrupoPss = Math.max(picoGrupoPss, a.grupo_pss_kib);
      minAnfitrioes = Math.min(minAnfitrioes, a.anfs.length);
      maxAnfitrioes = Math.max(maxAnfitrioes, a.anfs.length);
      amostras++;
      const tS = Math.round((agora() - t0) / 1000);
      if (tS >= proxCheckpointS) {
        serieMemoria.push({
          t_s: tS,
          anfitrioes: a.anfs.length,
          servico_pss_mib: mib(a.servico.pss_kib),
          motor_pss_mib: mib(a.motor.pss_kib),
          anfitrioes_pss_mib: mib(a.anf_pss_kib),
          anfitrioes_priv_mib: mib(a.anf_priv_kib),
          grupo_pss_mib: mib(a.grupo_pss_kib),
          grupo_rss_mib: mib(a.grupo_rss_kib),
        });
        proxCheckpointS = tS < 30 ? tS + 10 : tS + 30;
      }
      return a;
    } catch {
      return null;
    }
  };

  registrarAmostra();
  const amostrar = setInterval(registrarAmostra, 1000);
  const rotas = {
    "GET /api/v1/sessoes": [],
    "GET /api/v1/sessoes/{s}": [],
    "GET /api/v1/permissoes": [],
    "GET /api/v1/sessoes/{s}/eventos": [],
    "POST /api/v1/sessoes/{s}/mensagens": [],
  };
  const status = {};
  let i = 0;
  while (agora() < fim) {
    const s = sessoes[i % sessoes.length];
    const nome = Object.keys(rotas)[i % 4];
    let r;
    if (nome === "GET /api/v1/sessoes") r = await c.pedir("GET", "/api/v1/sessoes?limite=50");
    else if (nome === "GET /api/v1/sessoes/{s}") r = await c.pedir("GET", `/api/v1/sessoes/${s}`);
    else if (nome === "GET /api/v1/permissoes") r = await c.pedir("GET", "/api/v1/permissoes");
    else r = await c.pedir("GET", `/api/v1/sessoes/${s}/eventos?desde_evento=0&limite=50`);
    rotas[nome].push(r.ms);
    status[r.status] = (status[r.status] ?? 0) + 1;
    // Escrita quente: um pedido para a fila de uma sessão em turno, a cada 12 leituras.
    if (i % 12 === 11) {
      const w = await comando(c, "POST", `/api/v1/sessoes/${s}/mensagens`, { texto: "p4-fila" });
      rotas["POST /api/v1/sessoes/{s}/mensagens"].push(w.ms_total);
      status[`POST ${w.status}`] = (status[`POST ${w.status}`] ?? 0) + 1;
    }
    i++;
    await dormir(250);
  }
  clearInterval(amostrar);
  const snapFim = registrarAmostra() ?? amostrarGrupo(pids, info);
  const cargaFim = carga();
  fecharGlobal();
  fecharSessao1();
  for (const s of sessoes) await comando(c, "POST", `/api/v1/sessoes/${s}/fechar`, {});
  let restantesAposFechar = anfitrioesDaPilha(info).length;
  for (let k = 0; k < 30 && restantesAposFechar > 0; k++) {
    await dormir(100);
    restantesAposFechar = anfitrioesDaPilha(info).length;
  }

  const anfDist = {
    quantidade: snapFim.anfs.length,
    esperados: o.sessoes,
    ativos_min_max: [minAnfitrioes === Infinity ? 0 : minAnfitrioes, maxAnfitrioes],
    rss_mib: resumoKib(snapFim.anfs.map((x) => x.rss_kib)),
    pss_mib: resumoKib(snapFim.anfs.map((x) => x.pss_kib)),
    priv_mib: resumoKib(snapFim.anfs.map((x) => x.priv_kib)),
    pss_anon_mib: resumoKib(snapFim.anfs.map((x) => x.pss_anon_kib)),
    pss_file_mib: resumoKib(snapFim.anfs.map((x) => x.pss_file_kib)),
    shared_mib: resumoKib(snapFim.anfs.map((x) => x.shared_kib)),
    hwm_mib: resumoKib(snapFim.anfs.map((x) => x.hwm_kib)),
    swap_pss_total_mib: mib(snapFim.anf_swap_pss_kib),
  };

  const motorParadoPss = parado?.motor?.pss_mib ?? null;
  const grupoParadoPss =
    parado?.motor?.pss_mib != null && parado?.servico?.pss_mib != null
      ? parado.motor.pss_mib + parado.servico.pss_mib
      : null;
  const picoMotorTotalPssMib = mib(picoMotorTotalPss);
  const picoGrupoPssMib = mib(picoGrupoPss);
  const sobrecargaPorSessao = {
    anfitriao_pss_medio_mib: anfDist.pss_mib.media,
    anfitriao_priv_medio_mib: anfDist.priv_mib.media,
    anfitriao_rss_medio_mib: anfDist.rss_mib.media,
    delta_motor_e_anfitrioes_pss_por_sessao_mib:
      motorParadoPss != null && o.sessoes > 0
        ? Math.round(((picoMotorTotalPssMib - motorParadoPss) / o.sessoes) * 100) / 100
        : null,
    delta_grupo_total_pss_por_sessao_mib:
      grupoParadoPss != null && o.sessoes > 0
        ? Math.round(((picoGrupoPssMib - grupoParadoPss) / o.sessoes) * 100) / 100
        : null,
  };

  const agentesExcluidos = {
    quantidade: snapFim.agentes.length,
    rss_total_mib: mib(snapFim.agentes.reduce((acc, x) => acc + x.rss_kib, 0)),
    pss_total_mib: mib(snapFim.agentes.reduce((acc, x) => acc + (x.pss_kib ?? 0), 0)),
  };

  const todas = Object.values(rotas).flat();
  return {
    segundos: o.cargaS,
    sessoes: o.sessoes,
    carga_inicio: cargaIni,
    carga_fim: cargaFim,
    amostras,
    pico_grupo_pss_mib: picoGrupoPssMib,
    pico_grupo_rss_mib: mib(picoGrupoRss),
    pico_servico_motor_pss_mib: mib(picoServicoMotorPss),
    pico_servico_motor_rss_mib: mib(picoServicoMotorRss),
    pico_motor_com_anfitrioes_pss_mib: picoMotorTotalPssMib,
    pico_motor_com_anfitrioes_rss_mib: mib(picoMotorTotalRss),
    pico_anfitrioes_pss_mib: mib(picoAnfitrioesPss),
    pico_anfitrioes_rss_mib: mib(picoAnfitrioesRss),
    pico_anfitrioes_priv_mib: mib(picoAnfitrioesPriv),
    pico_processo_mib: {
      servico: mib(snapFim.servico.hwm_kib),
      motor: mib(snapFim.motor.hwm_kib),
    },
    soma_dos_picos_servico_motor_mib: mib(snapFim.servico.hwm_kib + snapFim.motor.hwm_kib),
    fim_carga: {
      servico: {
        rss_mib: mib(snapFim.servico.rss_kib),
        pss_mib: mib(snapFim.servico.pss_kib),
        priv_mib: mib(snapFim.servico.priv_kib),
        hwm_mib: mib(snapFim.servico.hwm_kib),
      },
      motor: {
        rss_mib: mib(snapFim.motor.rss_kib),
        pss_mib: mib(snapFim.motor.pss_kib),
        priv_mib: mib(snapFim.motor.priv_kib),
        hwm_mib: mib(snapFim.motor.hwm_kib),
      },
      total_grupo_pss_mib: mib(snapFim.grupo_pss_kib),
      total_grupo_rss_mib: mib(snapFim.grupo_rss_kib),
      total_motor_com_anfitrioes_pss_mib: mib(snapFim.motor_total_pss_kib),
      total_motor_com_anfitrioes_rss_mib: mib(snapFim.motor_total_rss_kib),
    },
    anfitriao_por_sessao: anfDist,
    sobrecarga_por_sessao: sobrecargaPorSessao,
    anfitrioes_restantes_apos_fechar: restantesAposFechar,
    agentes_falsos_excluidos: agentesExcluidos,
    serie_memoria: serieMemoria,
    eventos_no_fluxo_global: eventosGlobais,
    pedacos_no_fluxo_da_sessao_1: pedacosVistos,
    rota_quente: {
      todas: resumo(todas),
      ...Object.fromEntries(Object.entries(rotas).map(([k, v]) => [k, resumo(v)])),
    },
    status_http: status,
  };
}

async function faseLatencia(o, c, info) {
  if (o.latenciaPedacos <= 0) return null;
  const s = await abrirSessao(c, info, null);
  const lat = [];
  const numeros = [];
  let fimTurno = false, primeiro = null, enviado = 0, ultimoId = -1, foraDeOrdem = 0;
  const fechar = c.fluxo(`/api/v1/sessoes/${s}/fluxo`, (ev, chegou) => {
    if (typeof ev.evento_id === "number") {
      if (ev.evento_id <= ultimoId) foraDeOrdem++;
      ultimoId = Math.max(ultimoId, ev.evento_id);
    }
    if (ev.nome === "mensagem.pedaco") {
      lat.push(chegou - Date.parse(ev.hora));
      if (primeiro === null && enviado) primeiro = chegou - enviado;
      for (const m of String(ev.dados?.texto ?? "").matchAll(/#(\d+)/g)) numeros.push(Number(m[1]));
    }
    if (ev.nome === "turno.fim") fimTurno = true;
  });
  await dormir(1000);
  const cargaIni = carga();
  enviado = agora();
  await comando(c, "POST", `/api/v1/sessoes/${s}/mensagens`, { texto: "p4-latencia" });
  const prazo = agora() + (o.latenciaPedacos * 20 + 60000);
  while (!fimTurno && agora() < prazo) await dormir(200);
  await dormir(500);
  fechar();
  await comando(c, "POST", `/api/v1/sessoes/${s}/fechar`, {});
  let buracos = 0;
  for (let k = 1; k < numeros.length; k++) if (numeros[k] !== numeros[k - 1] + 1) buracos++;
  return {
    pedacos_esperados: o.latenciaPedacos, pedacos_vistos: numeros.length, eventos: lat.length,
    primeiro: numeros[0] ?? null, ultimo: numeros.at(-1) ?? null, saltos_ou_trocas: buracos, eventos_fora_de_ordem: foraDeOrdem,
    turno_terminou: fimTurno, primeiro_pedaco_ms: primeiro,
    evento_ate_o_cliente_ms: resumo(lat), carga_inicio: cargaIni, carga_fim: carga(),
  };
}

function executaveis(o) {
  const r = {};
  for (const n of ["servico", "motor"]) {
    const f = path.join(o.alvo, n);
    const tam = statSync(f).size;
    let semSimbolos = null;
    const tmp = path.join(o.saida, `${n}.sem-simbolos`);
    const s = spawnSync("strip", ["-o", tmp, f]);
    if (s.status === 0) {
      semSimbolos = statSync(tmp).size;
      try { unlinkSync(tmp); } catch {}
    }
    r[n] = { bytes: tam, mb: Math.round((tam / 1e6) * 10) / 10, sem_simbolos_bytes: semSimbolos, sem_simbolos_mb: semSimbolos && Math.round((semSimbolos / 1e6) * 10) / 10 };
  }
  return r;
}

// ---------------------------------------------------------------- rodadas
async function rodada(o, n) {
  const pasta = path.join(o.saida, `rodada-${n}`);
  mkdirSync(pasta, { recursive: true });
  const r = { rodada: n, inicio: new Date().toISOString() };
  const p = await subirPilha(o, pasta);
  try {
    const pids = processos(p.info.pids);
    const c = cliente(p.info);
    await entrar(c, p.info);
    r.parado = await faseOciosa(o, pids);
    r.carga = await faseCarga(o, c, p.info, pids, r.parado);
    r.latencia = await faseLatencia(o, c, p.info);
    c.fechar();
  } finally {
    await descerPilha(p);
  }
  r.fim = new Date().toISOString();
  writeFileSync(path.join(pasta, "resultado.json"), JSON.stringify(r, null, 1));
  return r;
}

const o = args();
mkdirSync(o.saida, { recursive: true });
const tudo = { comando: process.argv.slice(2), executaveis: executaveis(o), rodadas: [] };
for (let n = 1; n <= o.rodadas; n++) {
  const r = await rodada(o, n);
  tudo.rodadas.push(r);
  writeFileSync(path.join(o.saida, "p4.json"), JSON.stringify(tudo, null, 1));
  console.log(JSON.stringify({
    rodada: n,
    motor_parado_mib: r.parado.motor.rss_mib,
    grupo_pico_pss_mib: r.carga.pico_grupo_pss_mib,
    grupo_pico_rss_mib: r.carga.pico_grupo_rss_mib,
    servico_motor_pico_pss_mib: r.carga.pico_servico_motor_pss_mib,
    anfitrioes_n: r.carga.anfitriao_por_sessao.quantidade,
    anfitrioes_pss_total_mib: r.carga.anfitriao_por_sessao.pss_mib.total,
    anfitriao_pss_medio_mib: r.carga.anfitriao_por_sessao.pss_mib.media,
    anfitriao_priv_medio_mib: r.carga.anfitriao_por_sessao.priv_mib.media,
    anfitriao_rss_medio_mib: r.carga.anfitriao_por_sessao.rss_mib.media,
    delta_motor_anf_sessao_mib: r.carga.sobrecarga_por_sessao.delta_motor_e_anfitrioes_pss_por_sessao_mib,
    restantes_apos_fechar: r.carga.anfitrioes_restantes_apos_fechar,
    rota_quente_p95_ms: r.carga.rota_quente.todas.p95,
    evento_p95_ms: r.latencia?.evento_ate_o_cliente_ms?.p95 ?? null,
    pedacos: r.latencia ? `${r.latencia.pedacos_vistos}/${r.latencia.pedacos_esperados}` : "pulado",
    carga: r.carga.carga_inicio,
  }));
}
if (!existsSync(path.join(o.saida, "p4.json"))) process.exit(1);
