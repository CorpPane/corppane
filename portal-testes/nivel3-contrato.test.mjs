// R5-1..R5-4: contrato do Nível 3 nativo entre as cascas (Android/iOS) e o servidor.
// - os nomes do GET e o corpo do POST das cascas são os do servidor (c3_pessoas.rs);
// - a mensagem assinada é montar_mensagem_nivel3_aparelho, com vetor comum Rust/Kotlin/Swift;
// - validade do desafio (TTL) <= prazo do JS (120 s): se alguém subir o TTL ou baixar o prazo, reprova;
// - R5-3 (cancelamento por tentativa), R5-4 (sonda do tipo de casca no Android), R5-2 (tela trata o canal travado);
// - R2-1/R2-2: o desktop (desktop_core, Rust) segue o mesmo contrato, lido do fonte como Kotlin e Swift;
// - B1/N1/B2: verificador Ed25519 real no desktop com vetor do Node; prazo efetivo min(expira_em, agora+120) no Nível 3 do desktop; revelar recusado sem SAS.
// - R1-1/R1-2/R1-3: pareamento do desktop no contrato do servidor, prazo de 120 s exato e sem
//   Windows Hello quando não há atestação.
// Execução: node --test portal-testes/nivel3-contrato.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash } from 'node:crypto';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

import { WEB } from './medir.mjs';

const RAIZ = join(WEB, '..', '..', '..');
const LAZY = join(WEB, 'ativos', 'js', 'lazy');
const ler = (r) => readFileSync(join(RAIZ, r), 'utf8').replace(/\r\n/g, '\n');
const impLazy = (f) => import(pathToFileURL(join(LAZY, f)).href);
const { equal: eq, deepEqual: deq, ok } = assert;

// R1-5: cada fonte é lida dentro do teste que a usa (arquivo ausente reprova só quem depende dele).
const memo = (f) => { let v; return () => (v ??= f()); };
const fatia = (t, ini, fim) => t.slice(t.indexOf(ini), t.indexOf(fim, t.indexOf(ini)));
const KT = memo(() => ler('mobile/android/app/src/main/java/com/orquestrador/mobile/OrquestradorBridgePlugin.kt'));
const KT_CONTRATO = memo(() => ler('mobile/android/app/src/main/java/com/orquestrador/mobile/Nivel3Contrato.kt'));
const KT_P256 = memo(() => ler('mobile/android/app/src/main/java/com/orquestrador/mobile/AssinaturaP256.kt'));
const SW = memo(() => ler('mobile/ios/App/App/OrquestradorBridgePlugin.swift'));
const C3 = memo(() => ler('crates/servico/src/c3_pessoas.rs'));
const VERIF = memo(() => ler('crates/clientes-nativos/src/verificadores.rs'));
const N3_KT = memo(() => fatia(KT(), 'fun confirmarNivel3', '/** Sec-W1'));
const N3_SW = memo(() => fatia(SW(), 'private func confirmarNivel3', 'MARK: - Isolamento'));
const DSK_SESSAO = memo(() => ler('crates/desktop-core/src/sessao_cliente.rs'));
const DSK_N3 = memo(() => ler('crates/desktop-core/src/pareamento_nivel3.rs'));
const DSK_TESTES = memo(() => ler('crates/desktop-core/tests/desktop_core.rs'));
const N3_DSK = memo(() => fatia(DSK_N3(), 'pub async fn confirmar_nivel3(', '/// Comportamento após erro'));

// O mesmo algoritmo de montar_mensagem_nivel3_aparelho, escrito aqui sem olhar as cascas.
const campo = (s) => { const b = Buffer.from(s, 'utf8'); const l = Buffer.alloc(4); l.writeUInt32BE(b.length); return Buffer.concat([l, b]); };
const mensagem = (id, h) => Buffer.concat([Buffer.from('nivel3/biometria-aparelho/v1\0'), campo(id), campo(h)]);
const VETOR = {
  desafio: '0f1e2d3c4b5a69788796a5b4c3d2e1f0',
  hash: createHash('sha256').update('vetor-nivel3-aparelho/v1').digest('hex'),
};

test('R5-1: vetor comum — Rust, Kotlin e Swift testam os mesmos bytes que o algoritmo do servidor', () => {
  const m = mensagem(VETOR.desafio, VETOR.hash);
  eq(m.length, 133);
  const sha = createHash('sha256').update(m).digest('hex');
  eq(sha, '216bff42560251a6bc4e3ba3536c997428cea54f36dfab798f6c3527ccc7cbbd');
  const testes = {
    rust: ler('crates/clientes-nativos/tests/verificadores.rs'),
    kotlin: ler('mobile/android/app/src/test/java/com/orquestrador/mobile/Nivel3ContratoTest.kt'),
    swift: ler('mobile/ios/App/Tests/OrquestradorMobileBridgeTests/Nivel3ContratoTests.swift'),
    desktop: DSK_TESTES(),
  };
  for (const [nome, t] of Object.entries(testes)) {
    for (const v of [VETOR.desafio, VETOR.hash, sha]) ok(t.includes(`"${v}"`), `${nome} sem o valor ${v.slice(0, 12)}…`);
    ok(/\b133\b/.test(t), `${nome} confere o tamanho`);
  }
  // O domínio é o mesmo nos três lados (o \0 escrito do jeito de cada linguagem).
  ok(VERIF().includes('b"nivel3/biometria-aparelho/v1\\0"'));
  ok(KT_CONTRATO().includes('"nivel3/biometria-aparelho/v1\\u0000"'));
  ok(SW().includes('"nivel3/biometria-aparelho/v1\\u{0}"'));
  // Comprimento em u32 big-endian na frente de cada campo (anexar_campo_canonico).
  ok(/fn anexar_campo_canonico[\s\S]{0,200}u32::try_from\(dados\.len\(\)\)[\s\S]{0,80}to_be_bytes/.test(ler('crates/clientes-nativos/src/lib.rs')));
  ok(/buf\.putInt\(dados\.size\)/.test(KT_CONTRATO()) && /ByteBuffer\.allocate/.test(KT_CONTRATO()), 'Kotlin: ByteBuffer (big-endian)');
  ok(/UInt32\(dados\.count\)\.bigEndian/.test(SW()), 'Swift: u32 big-endian');
});

test('R5-1: GET — as cascas leem os nomes que o servidor devolve', () => {
  const get = fatia(C3(), 'Ok(ok_json(json!({\n        "ok": true,\n        "desafio_id": id,', '})))');
  ok(get.includes('"acao_hash_sha256": acao_hash') && get.includes('"resumo_canonico": resumo'), 'servidor mudou os nomes');
  // : só o Android lê o desafio (o iPhone confirma o Nível 3 pela Passkey).
  ok(N3_KT().includes('"resumo_canonico"') && N3_KT().includes('"acao_hash_sha256"'), 'Kotlin lê os nomes do servidor');
  ok(!/resumo_oficial|hash_acao"/.test(N3_KT() + N3_SW()), 'nome antigo');
  ok(/Nivel3Contrato\.hashValido\(hashAcao\)/.test(N3_KT()), 'hash 64 hex conferido');
});

test('R5-1: POST — corpo só com campos de CorpoConfirmar (deny_unknown_fields) e metodo "aparelho"', () => {
  const corpo = fatia(C3(), 'struct CorpoConfirmar {', '\n}');
  ok(/#\[serde\(deny_unknown_fields\)\]\s*struct CorpoConfirmar/.test(C3()));
  const campos = new Set([...corpo.matchAll(/^\s+(\w+): /gm)].map((m) => m[1]));
  ok(campos.has('metodo') && campos.has('assinatura_aparelho'));
  // Kotlin
  const kt = /fun corpoConfirmar\(assinaturaB64Url: String\)[^=]*=\s*linkedMapOf\(([^)]*)\)/.exec(KT_CONTRATO());
  ok(kt, 'Kotlin: corpoConfirmar');
  const chavesKt = [...kt[1].matchAll(/"(\w+)" to/g)].map((m) => m[1]);
  deq(chavesKt, ['metodo', 'assinatura_aparelho']);
  ok(/"metodo" to "aparelho"/.test(kt[1]));
  ok(/JSONObject\(Nivel3Contrato\.corpoConfirmar\(assinaturaB64\)\)/.test(N3_KT()));
  // Swift
  const sw = /static func corpoConfirmar\(assinaturaB64Url: String\) -> \[String: Any\] \{\s*\[([^\]]*)\]/.exec(SW());
  ok(sw, 'Swift: corpoConfirmar');
  deq([...sw[1].matchAll(/"(\w+)":/g)].map((m) => m[1]), ['metodo', 'assinatura_aparelho']);
  ok(/"metodo": "aparelho"/.test(sw[1]));
  for (const c of [...chavesKt]) ok(campos.has(c), `campo ${c} fora de CorpoConfirmar`);
  ok(!/assinatura_dispositivo/.test(KT() + SW()), 'nome antigo do POST sumiu das duas cascas');
});

test('R5-1: as cascas assinam a mensagem canônica (não o hash cru), em r||s Base64URL', () => {
  ok(/val mensagem = Nivel3Contrato\.montarMensagem\(desafioId, hashAcao\)/.test(N3_KT()));
  ok(/sig\.update\(mensagem\)/.test(N3_KT()) && !/sig\.update\(hashAcao/.test(N3_KT()));
  ok(/derParaIeeeP1363\(der, 32\)/.test(N3_KT()) && /getUrlEncoder\(\)\.withoutPadding\(\)/.test(N3_KT()));
  // A assinatura não volta ao JS (não tem uso lá).
  ok(!/put\("assinatura/.test(N3_KT()));
  // O servidor confere essa mensagem com a chave atestada (não com a do DPoP).
  ok(/carregar_atestacao_valida\(pool, &pessoa, &ap_id, agora\)[\s\S]{0,800}montar_mensagem_nivel3_aparelho\(id, &hash\)/.test(C3()));
});

test('R5-1: recusa do servidor volta ao JS em motivo (ex.: atestacao_ausente), sem o prefixo auth.', () => {
  ok(/val motivo = motivoServidor\(res, "confirmacao_recusada"\)[\s\S]{0,200}limparAtestacaoNivel3\(\)[\s\S]{0,120}falhar\(Nivel3Contrato\.motivoParaATela\(motivo\)\)/.test(N3_KT()), "atestacao_ausente limpa a marca e volta ao JS");
  ok(/removePrefix\("auth\."\)/.test(KT()));
  ok(/codigo\.prefix\(5\) == "auth\."/.test(SW()), 'Swift tira o prefixo (sem hasPrefix: Sec-W2)');
  ok(/"auth\.\{\}", e\.codigo/.test(C3()) && /"atestacao_ausente"/.test(ler('crates/clientes-nativos/src/atestacao.rs')));
});

test('regra: validade do desafio Nível 3 (TTL) <= prazo do JS para o Nível 3', async () => {
  const js = readFileSync(join(LAZY, 'nativo.js'), 'utf8');
  const prazo = /const prazoDe = \(m\) => \(m === NIVEL3 \? (\d+) :/.exec(js);
  ok(prazo, 'prazoDe do Nível 3 não encontrado em nativo.js');
  const prazoS = Number(prazo[1]) / 1000;
  const ttls = {
    'c3_pessoas.rs TTL_DESAFIO_S (o que a rota usa)': /const TTL_DESAFIO_S: i64 = (\d+);/.exec(C3()),
    'equipe TTL_MAX_DESAFIO_CONFIRMACAO_S': /pub const TTL_MAX_DESAFIO_CONFIRMACAO_S: i64 = (\d+);/.exec(ler('crates/equipe/src/c3/middleware_e_ip.rs')),
    'clientes-nativos TTL_NIVEL3_MAX_S': /pub const TTL_NIVEL3_MAX_S: i64 = (\d+);/.exec(ler('crates/clientes-nativos/src/nivel3.rs')),
  };
  for (const [nome, m] of Object.entries(ttls)) {
    ok(m, `${nome} não encontrado`);
    ok(Number(m[1]) <= prazoS, `${nome} = ${m[1]} s passa do prazo do JS (${prazoS} s): a confirmação pode valer depois de o JS desistir`);
  }
  ok(/ttl_s: TTL_DESAFIO_S/.test(C3()), 'a rota cria o desafio com TTL_DESAFIO_S');
});

// ---------- comportamento do transporte (R5-3, R5-4) e da tela (R5-2) ----------
function canalFalso() {
  let ouvinte = null;
  const enviados = [];
  return {
    enviados,
    canal: { postMessage: (m) => enviados.push(JSON.parse(m)), addEventListener: (_n, f) => { ouvinte = f; } },
    resp: (i, x) => ouvinte({ data: JSON.stringify({ ...x, ponte_id: enviados[i].id }) }),
  };
}
// setImmediate: os testes trocam o setTimeout pelo relógio deles.
const esp = () => new Promise((r) => setImmediate(r));

test('R5-3: duas tentativas do mesmo desafio têm tentativas diferentes; o cancelamento leva a da que desistiu', async () => {
  const { transporteIos } = await impLazy('nativo.js');
  const pedidos = [];
  const ouv = {};
  const g = {
    CustomEvent: class { constructor(t, o) { this.type = t; this.detail = o && o.detail; } },
    addEventListener: (t, f) => { ouv[t] = f; },
    dispatchEvent: (ev) => { pedidos.push(ev.detail); return true; },
  };
  const stO = globalThis.setTimeout;
  const timers = [];
  globalThis.setTimeout = (fn, ms) => { timers.push({ fn, ms }); return timers.length; };
  try {
    const inv = transporteIos(g);
    const p1 = inv('auth.confirmarNivel3', { desafio_id: 'desafio_mesmo1' }).catch((e) => e.message);
    const p2 = inv('auth.confirmarNivel3', { desafio_id: 'desafio_mesmo1' }).catch((e) => e.message);
    ok(pedidos[0].args.tentativa && pedidos[0].args.tentativa !== pedidos[1].args.tentativa);
    eq(pedidos[0].args.tentativa, pedidos[0].id);
    timers[0].fn(); // a tentativa 1 desiste
    eq(await p1, 'ponte_tempo');
    deq(pedidos[2], { id: pedidos[2].id, metodo: 'auth.cancelarNivel3', args: { desafio_id: 'desafio_mesmo1', tentativa: pedidos[0].id } });
    ouv['orq:ponte:resp']({ detail: { id: pedidos[1].id, ok: true, dados: { ok: true } } });
    deq(await p2, { ok: true }, 'a tentativa 2 segue');
  } finally { globalThis.setTimeout = stO; }
  // Casca: registro por tentativa; cancelamento de tentativa que já acabou não deixa marca.
  ok(/fun cancelarNivel3\(desafioId: String, tentativa: String\)[\s\S]{0,300}if \(!nivel3Ativas\.contains\(chave\)\) return false/.test(KT()));
  ok(/nivel3Ativas\.remove\(chave\)\s*nivel3Prompts\.remove\(chave\)\s*nivel3Cancelados\.remove\(chave\)/.test(N3_KT()));
  ok(/nivel3Prompts\[chave\] = prompt/.test(N3_KT()));
  ok(/fun chaveTentativa\(desafioId: String, tentativa: String\): String = "\$desafioId\|\$tentativa"/.test(KT_CONTRATO()));
  ok(/RE_TENTATIVA = Regex\("\^\[A-Za-z0-9_-\]\{0,64\}\$"\)/.test(KT_CONTRATO()), 'tentativa sem "|" (a chave não colide)');
});

test('R5-4: Android — iniciarNativo manda a sonda antes de qualquer chamada da tela; com biometria_nivel3 desligada o Nível 3 não chama a casca', async () => {
  const M = await impLazy('nativo.js');
  const c = canalFalso();
  const g = {
    Capacitor: { isNativePlatform: () => true, getPlatform: () => 'android', Plugins: {} },
    trustedTypes: { createPolicy: (_n, r) => ({ createScriptURL: (u) => r.createScriptURL(u) }) },
    orquestradorNativoCanal: c.canal,
    open: () => null,
  };
  const stO = globalThis.setTimeout;
  const timers = [];
  globalThis.setTimeout = (fn, ms) => { timers.push({ fn, ms }); return timers.length; };
  try {
    const ponte = await M.iniciarNativo(g);
    eq(c.enviados.length, 1);
    eq(c.enviados[0].metodo, 'auth.estadoSessao');
    c.resp(0, { autenticado: true });
    await esp();
    // Hoje biometria_nivel3 está desligada: o contrato devolve {ok:false} sem chamar a casca. O caminho com a
    // capacidade ligada é o do transporte, no teste seguinte.
    deq(await ponte.auth.confirmarNivel3({ desafio_id: 'desafio_primeiro' }), { ok: false });
    eq(c.enviados.length, 1);
  } finally { globalThis.setTimeout = stO; }
  ok(/if \(plat === 'android'\) invocar\('auth\.estadoSessao'\)\.catch\(\(\) => \{\}\);/.test(readFileSync(join(LAZY, 'nativo.js'), 'utf8')));
});

test('R5-4: depois da sonda respondida com ponte_id, o Nível 3 que desiste manda o cancelamento', async () => {
  const { transporteAndroid } = await impLazy('nativo.js');
  const c = canalFalso();
  const stO = globalThis.setTimeout;
  const timers = [];
  globalThis.setTimeout = (fn, ms) => { timers.push({ fn, ms }); return timers.length; };
  try {
    const inv = transporteAndroid({ orquestradorNativoCanal: c.canal });
    const sonda = inv('auth.estadoSessao').catch(() => {});
    await esp();
    c.resp(0, { autenticado: true });
    await sonda;
    const p = inv('auth.confirmarNivel3', { desafio_id: 'desafio_primeiro' }).catch((e) => e.message);
    await esp();
    eq(c.enviados[1].metodo, 'auth.confirmarNivel3');
    const t120 = timers.filter((x) => x.ms === 120000).pop();
    ok(t120, 'prazo de 120 s do Nível 3');
    t120.fn();
    eq(await p, 'ponte_tempo');
    eq(c.enviados[2].metodo, 'auth.cancelarNivel3');
    deq(c.enviados[2].args, { desafio_id: 'desafio_primeiro', tentativa: c.enviados[1].id });
  } finally { globalThis.setTimeout = stO; }
});

function apiComPonte(ponte, passkeys = []) {
  globalThis.window = { orquestradorNativo: ponte };
  const corpos = [];
  return impLazy('servidores-api.js').then((A) => Object.assign(A.criarApiServidores({
    fetchImpl: async (_u, o) => (corpos.push(JSON.parse(o.body)), { status: 201, ok: true, headers: { get: () => 'application/json' }, json: async () => ({ desafio_id: 'des_n3_000001' }) }),
    // Passkey do navegador (n4t-desafio) trocada no teste: guarda o pedido e devolve outro desafio
    confirmarPasskey: async (acao, alvo) => (passkeys.push([acao, alvo]), 'des_passkey_01'),
  }), { corpos }));
}

test('R5-2 e R5-1 (tela): canal travado vira aviso de recarregar; capacidade desligada ou sem atestação segue para a Passkey', async () => {
  const antes = globalThis.window;
  try {
    // canal travado
    let api = await apiComPonte({ capacidades: { biometria_nivel3: true }, auth: { confirmarNivel3: async () => { throw new Error('ponte_travada_recarregue'); } } });
    let e = await api.obterDesafioNivel3('remover_servidor_ssh', {}).catch((x) => x);
    eq(e.codigo, 'ponte_travada_recarregue');
    ok(/Recarregue o app/.test(e.message));
    // capacidade desligada: não chama a casca nem cria desafio; vai direto à Passkey com {acao_codigo, alvo}
    let chamou = false;
    let pk = [];
    api = await apiComPonte({ capacidades: { biometria_nivel3: false }, auth: { confirmarNivel3: async () => { chamou = true; return { ok: false }; } } }, pk);
    eq(await api.obterDesafioNivel3('remover_servidor_ssh', { servidor_id: 'srv_1' }), 'des_passkey_01');
    eq(chamou, false);
    eq(api.corpos.length, 0, 'sem desafio a mais na rota');
    deq(pk, [['remover_servidor_ssh', { servidor_id: 'srv_1' }]]);
    // servidor sem atestação da chave: o desafio da casca fica sem uso e a Passkey confirma
    pk = [];
    api = await apiComPonte({ capacidades: { biometria_nivel3: true }, auth: { confirmarNivel3: async () => ({ ok: false, cancelado: false, motivo: 'atestacao_ausente' }) } }, pk);
    eq(await api.obterDesafioNivel3('remover_servidor_ssh', { servidor_id: 'srv_1' }), 'des_passkey_01');
    deq(api.corpos, [{ acao_codigo: 'remover_servidor_ssh', alvo: { servidor_id: 'srv_1' } }], 'desafio da casca com o corpo que a rota confere');
    eq(pk.length, 1);
    // cancelado pela pessoa e prazo: não cai na Passkey
    pk = [];
    api = await apiComPonte({ capacidades: { biometria_nivel3: true }, auth: { confirmarNivel3: async () => ({ ok: false, cancelado: true }) } }, pk);
    eq((await api.obterDesafioNivel3('x', {}).catch((x) => x)).codigo, 'nivel3_cancelado');
    api = await apiComPonte({ capacidades: { biometria_nivel3: true }, auth: { confirmarNivel3: async () => { throw new Error('ponte_tempo'); } } }, pk);
    eq((await api.obterDesafioNivel3('x', {}).catch((x) => x)).codigo, 'nivel3_cancelado');
    eq(pk.length, 0);
    // confirmado pela casca
    api = await apiComPonte({ capacidades: { biometria_nivel3: true }, auth: { confirmarNivel3: async () => ({ ok: true, cancelado: false }) } });
    eq(await api.obterDesafioNivel3('x', {}), 'des_n3_000001');
  } finally { globalThis.window = antes; }
});

// ---------- R1: metodos_aceitos, s baixo, SFTP e regex do Swift ----------
test('R1-1: as cascas leem metodos_aceitos e, sem "aparelho", não geram chave nem abrem a biometria', () => {
  ok(/"metodos_aceitos": metodos_aceitos\(srv, tipo, acao\.as_deref\(\)\.unwrap_or_default\(\)\)/.test(C3()), 'servidor anuncia metodos_aceitos no GET');
  ok(/if srv\.cfg\.cadernos\.c3_pessoas\.nivel3_por_aparelho \{\s*m\.push\("aparelho"\)/.test(C3()), '"aparelho" só com a flag');
  const kt = N3_KT();
  const iKt = kt.indexOf('Nivel3Contrato.aceitaAparelho(');
  ok(iKt > 0 && iKt > kt.indexOf('"metodos_aceitos"'), 'Kotlin lê metodos_aceitos');
  ok(iKt < kt.indexOf('atestarChaveNivel3(host)') && iKt < kt.indexOf('prompt.authenticate('), 'Kotlin confere antes da chave e do prompt');
  ok(/aceitaAparelho\([\s\S]{0,120}\)\) \{\s*falhar\("metodo_aparelho_desligado"\)\s*return@naRede/.test(kt));
  ok(/fun aceitaAparelho\(metodosAceitos: List<String>\?\): Boolean = metodosAceitos\?\.contains\("aparelho"\) == true/.test(KT_CONTRATO()));
  ok(/static func aceitaAparelho\(_ metodosAceitos: \[String\]\?\) -> Bool \{ metodosAceitos\?\.contains\("aparelho"\) == true \}/.test(SW()));
});

test('R1-1 (tela): metodo_aparelho_desligado segue para a Passkey, como atestacao_ausente', async () => {
  const antes = globalThis.window;
  try {
    // a tela abre o diálogo de Passkey (n4t-desafio, trocado no teste) com {acao_codigo, alvo}
    const pk = [];
    const api = await apiComPonte({ capacidades: { biometria_nivel3: true }, auth: { confirmarNivel3: async () => ({ ok: false, cancelado: false, motivo: 'metodo_aparelho_desligado' }) } }, pk);
    eq(await api.obterDesafioNivel3('remover_servidor_ssh', { servidor_id: 'srv_1' }), 'des_passkey_01');
    deq(pk, [['remover_servidor_ssh', { servidor_id: 'srv_1' }]]);
    // N2: a lista do Google fora do ar também leva ao diálogo de Passkey.
    const pk3 = [];
    const api3 = await apiComPonte({ capacidades: { biometria_nivel3: true }, auth: { confirmarNivel3: async () => ({ ok: false, cancelado: false, motivo: 'atestacao_indisponivel' }) } }, pk3);
    eq(await api3.obterDesafioNivel3('x', {}), 'des_passkey_01');
    deq(pk3, [['x', {}]]);
    // outro motivo qualquer segue como cancelado (não vira Passkey por engano)
    const pk2 = [];
    const api2 = await apiComPonte({ capacidades: { biometria_nivel3: true }, auth: { confirmarNivel3: async () => ({ ok: false, cancelado: false, motivo: 'erro_interno' }) } }, pk2);
    eq((await api2.obterDesafioNivel3('x', {}).catch((x) => x)).codigo, 'nivel3_cancelado');
    eq(pk2.length, 0);
  } finally { globalThis.window = antes; }
});

test('B-3 (#4165): ttl_acima_120s segue para a Passkey — motivo do mobile e rejeição do desktop (ErroDesktop nivel3.*)', async () => {
  const antes = globalThis.window;
  try {
    // A forma que chega à tela: o desktop_core recusa com ErroDesktop {codigo:"nivel3.ttl_acima_120s"}
    // (o Tauri rejeita o invoke com esse objeto); o mobile responde {ok:false, motivo:"x"} sem prefixo.
    ok(/"nivel3\.ttl_acima_120s"/.test(DSK_N3()) && /pub codigo: String,/.test(ler('crates/desktop-core/src/lib.rs')));
    const casos = [
      [async () => ({ ok: false, cancelado: false, motivo: 'ttl_acima_120s' }), true],
      [async () => ({ ok: false, cancelado: false, motivo: 'nivel3.ttl_acima_120s' }), true],
      [async () => { throw { status: 403, codigo: 'nivel3.ttl_acima_120s', mensagem: 'x', regra: 'CM-27' }; }, true],
      [async () => { throw { status: 403, codigo: 'nivel3.atestacao_ausente', mensagem: 'x' }; }, true],
      [async () => { throw { status: 403, codigo: 'nivel3.metodo_aparelho_desligado', mensagem: 'x' }; }, true],
      [async () => { throw { status: 403, codigo: 'nivel3.desafio_expirado', mensagem: 'x' }; }, false],
      [async () => { throw new Error('qualquer'); }, false],
      [async () => ({ ok: false, cancelado: true }), false],
      [async () => ({ ok: false, cancelado: false, motivo: 'ttl_acima_120s_x' }), false],
    ];
    for (const [confirmarNivel3, passkey] of casos) {
      const pk = [];
      const api = await apiComPonte({ capacidades: { biometria_nivel3: true }, auth: { confirmarNivel3 } }, pk);
      const r = await api.obterDesafioNivel3('remover_servidor_ssh', { servidor_id: 'srv_1' }).catch((x) => x);
      if (passkey) { eq(r, 'des_passkey_01', String(confirmarNivel3)); deq(pk, [['remover_servidor_ssh', { servidor_id: 'srv_1' }]]); }
      else { eq(r.codigo, 'nivel3_cancelado', String(confirmarNivel3)); eq(pk.length, 0); }
    }
  } finally { globalThis.window = antes; }
});

// R1-2: vetor de s alto comum (chave fixa, mensagem do vetor do Nível 3).
const P256_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551n;
const VETOR_S = {
  pub: 'BGD-1LolWp0xyWHrdMY1bWjASbiSO2H6bOZpYi5g8p-2eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk',
  alto: '453f57337cdca35c3b2ff46c714a8461be254479337625de92750c319a5a58acba07e916ec03eadba29e7c70adb2bef57d95448ecb1c0ce23c726397ba36dd57',
  baixo: '453f57337cdca35c3b2ff46c714a8461be254479337625de92750c319a5a58ac45f816e813fc15255d61838f524d410a3f51b61edbfb91a2b747672b422c47fa',
};

test('R1-2: vetor de s alto — as duas formas valem para a chave, só a baixa passa no servidor; os três lados trazem o vetor', async () => {
  const { createPublicKey, verify } = await import('node:crypto');
  const pub = Buffer.from(VETOR_S.pub, 'base64url');
  const chave = createPublicKey({ key: { kty: 'EC', crv: 'P-256', x: pub.subarray(1, 33).toString('base64url'), y: pub.subarray(33).toString('base64url') }, format: 'jwk' });
  const m = mensagem(VETOR.desafio, VETOR.hash);
  for (const rs of [VETOR_S.alto, VETOR_S.baixo]) ok(verify('sha256', m, { key: chave, dsaEncoding: 'ieee-p1363' }, Buffer.from(rs, 'hex')));
  const s = (h) => BigInt('0x' + h.slice(64));
  ok(s(VETOR_S.alto) > P256_N / 2n, 'o vetor alto tem s > n/2');
  ok(s(VETOR_S.baixo) <= P256_N / 2n);
  eq(s(VETOR_S.baixo), P256_N - s(VETOR_S.alto), 'baixo = n − alto');
  eq(VETOR_S.alto.slice(0, 64), VETOR_S.baixo.slice(0, 64), 'r igual');
  // o servidor recusa s alto (o motivo da normalização)
  ok(/sig\.filter\(\|s\| s\.normalize_s\(\)\.is_none\(\)\)/.test(VERIF()));
  const testes = {
    rust: ler('crates/clientes-nativos/tests/verificadores.rs'),
    kotlin: ler('mobile/android/app/src/test/java/com/orquestrador/mobile/AssinaturaP256Test.kt'),
    swift: ler('mobile/ios/App/Tests/OrquestradorMobileBridgeTests/Nivel3ContratoTests.swift'),
    desktop: DSK_TESTES(),
  };
  for (const [nome, t] of Object.entries(testes)) for (const v of Object.values(VETOR_S)) ok(t.includes(`"${v}"`), `${nome} sem ${v.slice(0, 12)}…`);
  ok(/assert!\(!v\.verificar_posse\(AlgoritmoChaveAparelho::P256, chave, &msg, &alto\)\?\);\s*assert!\(v\.verificar_posse\(AlgoritmoChaveAparelho::P256, chave, &msg, &baixo\)\?\);/.test(testes.rust), 'Rust: alto recusado, baixo aceito');
});

test('R1-2: Kotlin e Swift normalizam s em toda assinatura P-256 que vai ao servidor (Nível 3 e DPoP)', () => {
  // Kotlin: derParaIeeeP1363 (usado pelo Nível 3 e pelo DPoP) termina em sBaixo
  ok(/return if \(tamanhoComponente == 32\) AssinaturaP256\.sBaixo\(saida\) else saida/.test(KT()));
  eq((KT().match(/derParaIeeeP1363\(der, 32\)/g) || []).length, 2, 'Nível 3 e DPoP passam pela conversão');
  ok(/val ORDEM: BigInteger = BigInteger\("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16\)/.test(KT_P256()));
  ok(/if \(s <= METADE\) return rs/.test(KT_P256()) && /ORDEM\.subtract\(s\)/.test(KT_P256()));
  // Swift: DPoP (o Nível 3 do iPhone é só pela Passkey)
  ok(/let sig = AssinaturaP256\.sBaixo\(\(try\? chave\.signature\(for: Data\(entrada\.utf8\)\)\.rawRepresentation\) \?\? Data\(\)\)/.test(SW()));
  // As constantes do Swift são n e n/2 de verdade.
  const lista = (nome) => {
    const m = new RegExp(`static let ${nome}: \\[UInt8\\] = \\[([^\\]]*)\\]`).exec(SW());
    return m && BigInt('0x' + [...m[1].matchAll(/0x([0-9A-Fa-f]{2})/g)].map((x) => x[1]).join(''));
  };
  eq(lista('ordem'), P256_N);
  eq(lista('metade'), P256_N / 2n);
});

test('R1-2: o algoritmo do Swift (subtração byte a byte com empréstimo), portado, bate com n − s', () => {
  // Porte literal de AssinaturaP256.sBaixo do Swift, para provar o empréstimo nos casos de borda.
  const be = (x) => Buffer.from(x.toString(16).padStart(64, '0'), 'hex');
  const ordem = be(P256_N);
  const metade = be(P256_N / 2n);
  const sBaixo = (rs) => {
    const s = rs.subarray(32);
    if (Buffer.compare(s, metade) <= 0) return rs;
    const novo = Buffer.alloc(32);
    let emp = 0;
    for (let i = 31; i >= 0; i--) {
      let d = ordem[i] - s[i] - emp;
      if (d < 0) { d += 256; emp = 1; } else emp = 0;
      novo[i] = d;
    }
    return Buffer.concat([rs.subarray(0, 32), novo]);
  };
  eq(sBaixo(Buffer.from(VETOR_S.alto, 'hex')).toString('hex'), VETOR_S.baixo);
  eq(sBaixo(Buffer.from(VETOR_S.baixo, 'hex')).toString('hex'), VETOR_S.baixo);
  const r = Buffer.alloc(32, 7);
  for (const s of [P256_N / 2n, P256_N / 2n + 1n, P256_N - 1n, P256_N - 256n, P256_N - 0x10000n]) {
    const saida = sBaixo(Buffer.concat([r, be(s)]));
    const esperado = s > P256_N / 2n ? P256_N - s : s;
    eq(BigInt('0x' + saida.subarray(32).toString('hex')), esperado, `s = ${s.toString(16)}`);
  }
  ok(/if s == metade \|\| s\.lexicographicallyPrecedes\(metade\) \{ return rs \}/.test(SW()), 'o Swift tem a mesma comparação');
  ok(/var d = Int\(ordem\[i\]\) - Int\(s\[i\]\) - emprestimo/.test(SW()), 'e a mesma subtração');
});

test('R1-4: SFTP no app — falha de baixarRota avisa a pessoa (e pede recarregar com o canal travado)', () => {
  const sftp = readFileSync(join(LAZY, 'servidores-sftp.js'), 'utf8');
  const b = fatia(sftp, 'function baixar(', 'async function ler(');
  ok(/try \{\s*const r = n\.arquivos\.baixarRota\(/.test(b));
  ok(/r\.then\(null, falhou\)/.test(b) && /catch \(e\) \{\s*falhou\(e\);/.test(b));
  ok(/ponte_travada_recarregue'\s*\?\s*'O app perdeu a conversa com o aparelho\. Recarregue o app/.test(b));
});

test('R1-6 e R1-7: doc do UrlGuardaIOS no lugar; regex do Swift sem aceitar \\n no fim', () => {
  ok(/sem nenhuma checagem de prefixo sobre strings cruas\.\npublic enum UrlGuardaIOS \{/.test(SW()), 'doc colado ao UrlGuardaIOS');
  ok(/pattern: "\^\[A-Za-z0-9_-\]\{0,64\}\\\\z"/.test(SW()) && /pattern: "\^\[0-9a-f\]\{64\}\\\\z"/.test(SW()));
  ok(/h\.utf8\.count == 64 && casa\(reHash, h\)/.test(SW()));
});

// ---------- R2-1 e R2-2: o desktop (desktop_core) no mesmo contrato ----------
// Constante [u8; 32] do Rust (0x.. separados por vírgula) como BigInt.
const constRust = (src, nome) => {
  const m = new RegExp(`pub const ${nome}: \\[u8; 32\\] = \\[([^\\]]*)\\]`).exec(src);
  return m && BigInt('0x' + [...m[1].matchAll(/0x([0-9a-f]{2})/gi)].map((x) => x[1]).join(''));
};

test('R2-1: desktop — os três pontos que assinam passam pelo ponto único que normaliza s', () => {
  const sc = DSK_SESSAO();
  const pn = DSK_N3();
  // As constantes são n e n/2 de verdade.
  eq(constRust(sc, 'ORDEM_P256'), P256_N);
  eq(constRust(sc, 'METADE_ORDEM_P256'), P256_N / 2n);
  // Ponto único: P-256 exige r||s de 64 bytes e devolve s_baixo_p256; Ed25519 passa direto.
  const ponto = fatia(sc, 'pub fn assinatura_aparelho_para_servidor(', '\n}\n');
  ok(/AlgoritmoChave::Ed25519 => Ok\(assinatura\)/.test(ponto));
  ok(/if assinatura\.len\(\) != 64 \{[\s\S]{0,120}"assinatura\.p256_formato_invalido"/.test(ponto), 'P-256 fora de r||s falha fechado');
  ok(/Ok\(s_baixo_p256\(&assinatura\)\)/.test(ponto));
  ok(/let assinatura = assinador\.assinar\(mensagem\)\?;\s*assinatura_aparelho_para_servidor\(assinador\.algoritmo\(\), assinatura\)/.test(sc));
  ok(/assinador\.assinar_nivel3_com_presenca\(resumo_servidor_exibido, mensagem_canonica\)\?;\s*assinatura_aparelho_para_servidor\(assinador\.algoritmo\(\), assinatura\)/.test(sc));
  // Os três pontos: DPoP, prova de posse e Nível 3.
  ok(/let assinatura = assinar_para_servidor\(assinador, signing_input\.as_bytes\(\)\)\?;/.test(fatia(sc, 'pub fn construir_prova_dpop', '\n}\n')), 'DPoP');
  ok(/let prova_posse_bytes = assinar_para_servidor\(assinador, &mensagem_posse\)\?;/.test(pn), 'prova de posse');
  ok(/assinar_nivel3_para_servidor\(&\*\*sessao\.assinador\(\), &prompt, &mensagem\)\?/.test(N3_DSK()), 'Nível 3');
  // Nenhuma outra chamada direta à porta fora do ponto único.
  const diretas = [...(sc + pn).matchAll(/\.(assinar|assinar_nivel3_com_presenca)\(/g)].length;
  eq(diretas, 2, 'só as duas chamadas dentro de assinar_para_servidor / assinar_nivel3_para_servidor');
  // O vetor comum está no teste Rust do desktop, com alto → baixo.
  ok(/assert_eq!\(s_baixo_p256\(&alto\), baixo/.test(DSK_TESTES()));
  // DPoP P-256: JWK EC com x e y (o servidor recusa jwk sem y), a partir da SEC1 de 65 bytes.
  const jwk = fatia(sc, 'fn jwk_publica_dpop(', '\n}\n');
  ok(/chave_publica\.len\(\) != 65 \|\| chave_publica\[0\] != 0x04/.test(jwk));
  ok(/"x": codificar_base64url_sem_padding\(&chave_publica\[1\.\.33\]\)/.test(jwk) && /"y": codificar_base64url_sem_padding\(&chave_publica\[33\.\.65\]\)/.test(jwk));
  ok(/texto\("y"\)/.test(VERIF()), 'o servidor confere y no JWK EC');
});

test('R2-1: o algoritmo do desktop (overflowing_sub com empréstimo), portado, bate com n − s', () => {
  ok(/for \(\(destino, &o\), &b\) in novo\s*\.iter_mut\(\)\s*\.zip\(ORDEM_P256\.iter\(\)\)\s*\.zip\(s\.iter\(\)\)\s*\.rev\(\)/.test(DSK_SESSAO()));
  ok(/if s <= &METADE_ORDEM_P256\[\.\.\] \{\s*return rs\.to_vec\(\);/.test(DSK_SESSAO()));
  const be = (x) => Buffer.from(x.toString(16).padStart(64, '0'), 'hex');
  const ordem = be(P256_N);
  const metade = be(P256_N / 2n);
  // Porte literal: (d1, e1) = o − b; (d2, e2) = d1 − emp; emp = e1 || e2.
  const sBaixo = (rs) => {
    if (rs.length !== 64) return rs;
    const s = rs.subarray(32);
    if (Buffer.compare(s, metade) <= 0) return rs;
    const novo = Buffer.alloc(32);
    let emp = false;
    for (let i = 31; i >= 0; i--) {
      const d1 = ordem[i] - s[i];
      const e1 = d1 < 0;
      const d2 = ((d1 + 256) % 256) - (emp ? 1 : 0);
      const e2 = d2 < 0;
      novo[i] = (d2 + 256) % 256;
      emp = e1 || e2;
    }
    return Buffer.concat([rs.subarray(0, 32), novo]);
  };
  eq(sBaixo(Buffer.from(VETOR_S.alto, 'hex')).toString('hex'), VETOR_S.baixo);
  eq(sBaixo(Buffer.from(VETOR_S.baixo, 'hex')).toString('hex'), VETOR_S.baixo);
  const r = Buffer.alloc(32, 7);
  for (const s of [P256_N / 2n, P256_N / 2n + 1n, P256_N - 1n, P256_N - 255n, P256_N - 256n, P256_N - 0x10000n, P256_N - (1n << 200n), 1n << 255n]) {
    const saida = sBaixo(Buffer.concat([r, be(s)]));
    eq(BigInt('0x' + saida.subarray(32).toString('hex')), s > P256_N / 2n ? P256_N - s : s, `s = ${s.toString(16)}`);
    ok(saida.subarray(0, 32).equals(r), 'r intacto');
  }
});

test('R2-2: desktop — GET com os nomes do servidor e metodos_aceitos antes do prompt', () => {
  const get = fatia(C3(), 'Ok(ok_json(json!({\n        "ok": true,\n        "desafio_id": id,', '})))');
  for (const k of ['desafio_id', 'acao_codigo', 'acao_hash_sha256', 'resumo_canonico', 'expira_em', 'metodos_aceitos']) ok(get.includes(`"${k}":`), `servidor sem ${k}`);
  const st = fatia(DSK_N3(), 'pub struct ResumoDesafioNivel3Servidor {', '\n}\n');
  ok(/pub resumo_canonico: String/.test(st) && /pub acao_hash_sha256: String/.test(st));
  ok(/#\[serde\(rename = "expira_em", alias = "expira_em_s"\)\]\s*pub expira_em_s: i64/.test(st), 'expira_em do servidor');
  ok(/#\[serde\(default\)\]\s*pub acao_codigo: Option<String>/.test(st), 'acao_codigo pode vir null');
  ok(/#\[serde\(default, skip_serializing_if = "Option::is_none"\)\]\s*pub criado_em_s: Option<i64>/.test(st), 'criado_em_s opcional (o servidor não manda)');
  ok(/#\[serde\(default\)\]\s*pub metodos_aceitos: Option<Vec<String>>/.test(st));
  ok(!/resumo_oficial|hash_acao"/.test(st + N3_DSK()), 'sem nome antigo');
  ok(/pub const METODO_NIVEL3_APARELHO: &str = "aparelho";/.test(DSK_N3()));
  ok(/\.is_some_and\(\|m\| m\.iter\(\)\.any\(\|x\| x == METODO_NIVEL3_APARELHO\)\)/.test(DSK_N3()), 'ausente/null/sem aparelho fecha com falha');
  const n3 = N3_DSK();
  const iChk = n3.indexOf('if !resumo.aceita_aparelho()');
  ok(iChk > 0 && iChk < n3.indexOf('assinar_nivel3_para_servidor('), 'confere antes do prompt');
  ok(/if !resumo\.aceita_aparelho\(\) \{\s*return Err\(ErroDesktop::proibido\(\s*"nivel3\.metodo_aparelho_desligado"/.test(n3));
});

test('R2-2: desktop — assina montar_mensagem_nivel3_aparelho e posta só {metodo, assinatura_aparelho}', () => {
  const sc = DSK_SESSAO();
  const mm = fatia(sc, 'pub fn montar_mensagem_nivel3_aparelho(', '\n}\n');
  ok(mm.includes('b"nivel3/biometria-aparelho/v1\\0"'), 'mesmo domínio do servidor');
  ok(/u32::try_from\(dados\.len\(\)\)\.unwrap_or\(u32::MAX\);\s*buf\.extend_from_slice\(&tam\.to_be_bytes\(\)\)/.test(mm), 'u32 big-endian');
  ok(/anexar_campo\(&mut buf, desafio_id\.as_bytes\(\)\);\s*anexar_campo\(&mut buf, acao_hash_sha256\.as_bytes\(\)\);/.test(mm), 'ordem: desafio_id, depois hash');
  // O mesmo vetor do servidor, no teste Rust do desktop.
  ok(/montar_mensagem_nivel3_aparelho\(VETOR_N3_DESAFIO, VETOR_N3_HASH\)[\s\S]{0,80}assert_eq!\(m\.len\(\), 133\);\s*assert_eq!\(sha256_hex\(&m\), VETOR_N3_SHA_MENSAGEM\)/.test(DSK_TESTES()));
  const n3 = N3_DSK();
  ok(/let mensagem = montar_mensagem_nivel3_aparelho\(&resumo\.desafio_id, &resumo\.acao_hash_sha256\);/.test(n3));
  ok(!/hash_bytes/.test(n3), 'não assina mais os bytes crus do hash');
  // Corpo do POST: as chaves que o desktop manda são exatamente metodo e assinatura_aparelho.
  const corpo = /RequisicaoApiDesktop::post_json\(\s*rota_post,[\s\S]*?&json!\(\{([\s\S]*?)\}\),/.exec(n3);
  ok(corpo, 'corpo do POST');
  deq([...corpo[1].matchAll(/^\s*"(\w+)":/gm)].map((m) => m[1]), ['metodo', 'assinatura_aparelho']);
  ok(/"metodo": METODO_NIVEL3_APARELHO,\s*"assinatura_aparelho": assinatura_b64url,/.test(corpo[1]));
  const campos = new Set([...fatia(C3(), 'struct CorpoConfirmar {', '\n}').matchAll(/^\s+(\w+): /gm)].map((m) => m[1]));
  for (const c of ['metodo', 'assinatura_aparelho']) ok(campos.has(c), `campo ${c} fora de CorpoConfirmar`);
  // Recusa do servidor vira motivo sem auth. (atestacao_ausente → Passkey na tela).
  ok(/format!\(\s*"nivel3\.\{\}",\s*motivo_servidor_nivel3\(&resp_post\.corpo, "confirmacao_recusada"\)/.test(n3));
  ok(/strip_prefix\("auth\."\)/.test(DSK_N3()));
});

// ---------- R1-1, R1-2 e R1-3: pareamento, prazo e atestação no desktop ----------
const PAR_SRV = memo(() => ler('crates/clientes-nativos/src/pareamento.rs'));
const ROTA_PAR = memo(() => ler('crates/servico/src/m1_aparelhos.rs'));
const PAR_DSK = memo(() => fatia(DSK_N3(), 'pub async fn executar_pareamento_commit_reveal', '// ── Confirmação Nível 3'));
// Algoritmo do servidor (pareamento.rs), escrito aqui sem olhar o desktop.
const campoB = (b) => { b = Buffer.isBuffer(b) ? b : Buffer.from(b, 'utf8'); const l = Buffer.alloc(4); l.writeUInt32BE(b.length); return Buffer.concat([l, b]); };
const sha = (b) => createHash('sha256').update(b).digest();
const VPAR = {
  desafio: '0f1e2d3c4b5a69788796a5b4c3d2e1f0',
  nonceC: Buffer.alloc(32, 0x11),
  nonceS: sha('vetor-pareamento/nonce-servidor').toString('hex'),
  expira: 1700000120n,
  srvPub: Buffer.alloc(32, 0x22).toString('base64url'),
};

test('R1-1: os domínios e a ordem dos campos do desktop são os do servidor', () => {
  // O servidor: domínio e campos de cada mensagem, na ordem.
  const corpoFn = (src, nome) => fatia(src, `fn ${nome}(`, '\n}\n');
  const posse = corpoFn(PAR_SRV(), 'montar_mensagem_prova_posse');
  ok(posse.includes('b"pareamento-aparelho/reveal-posse/v1\\0"'));
  deq([...posse.matchAll(/anexar_campo_canonico\(&mut buf, ([^)]*\))/g)].map((m) => m[1].replace(/\.as_bytes\(\)|\(\)/g, '').trim()),
    ['desafio_id', 'compromisso_hash', 'nonce_servidor_hex', 'nonce_cliente_hex', 'algoritmo.como_str', 'plataforma.como_str', 'nome_aparelho)'].map((x) => x.replace(')', '')));
  ok(corpoFn(PAR_SRV(), 'montar_mensagem_commit_servidor').includes('&expira_em.to_be_bytes()'));
  ok(corpoFn(PAR_SRV(), 'calcular_compromisso_hex').includes('b"pareamento-aparelho/commit/v1\\0"'));
  ok(PAR_SRV().includes('b"pareamento-aparelho/sas/v2\\0"') && PAR_SRV().includes('b"pareamento-aparelho/codigo-curto/v1\\0"'));
  // O servidor confere a posse sobre essa mensagem, com nome_limpo (trim).
  ok(/let msg_posse = montar_mensagem_prova_posse\([\s\S]{0,260}nome_limpo,\s*\);\s*let posse_ok = verificador\.verificar_posse\(/.test(PAR_SRV()));
  // O desktop: os mesmos domínios e a mesma ordem.
  const d = DSK_N3();
  for (const dom of ['commit/v1', 'commit-servidor/v1', 'reveal-posse/v1', 'sas/v2', 'codigo-curto/v1']) ok(d.includes(`b"pareamento-aparelho/${dom}\\0"`), `desktop sem ${dom}`);
  const posseD = fatia(d, 'pub fn montar_mensagem_prova_posse(', '\n}\n');
  deq([...posseD.matchAll(/anexar_campo_canonico\(&mut buf, ([^)]*\))/g)].map((m) => m[1].replace(/\.as_bytes\(\)|\(\)/g, '').trim()),
    ['desafio_id', 'compromisso_hash', 'nonce_servidor_hex', 'nonce_cliente_hex', 'algoritmo.as_str', 'plataforma', 'nome_aparelho)'].map((x) => x.replace(')', '')));
  // A posse assinada é essa mensagem, com o nome sem espaços nas pontas (como o servidor).
  ok(/let nome = pedido\.nome_aparelho\.trim\(\);/.test(PAR_DSK()));
  ok(/let mensagem_posse = montar_mensagem_prova_posse\(\s*&fase1\.desafio_id,\s*&compromisso_hex,\s*&fase1\.nonce_servidor_hex,\s*&nonce_cliente_hex,\s*algoritmo,\s*&pedido\.plataforma,\s*nome,\s*\);/.test(PAR_DSK()));
  ok(!/fase1\.desafio_servidor\b|assinar_para_servidor\(assinador, fase1/.test(PAR_DSK()), 'não assina mais o desafio cru');
});

test('R1-1: corpos do commit e do revelar são os do CorpoResgatar (deny_unknown_fields)', () => {
  const enumSrc = fatia(ROTA_PAR(), 'enum CorpoResgatar {', '\n}\n');
  ok(/#\[serde\(tag = "fase", rename_all = "snake_case", deny_unknown_fields\)\]\s*enum CorpoResgatar/.test(ROTA_PAR()));
  const variante = (nome) => new Set([...fatia(enumSrc, `${nome} {`, '},').matchAll(/^\s+(\w+): /gm)].map((m) => m[1]));
  const commitSrv = variante('Commit');
  const revelarSrv = variante('Revelar');
  const corpo = (fase) => {
    const m = new RegExp(`json!\\(\\{\\s*"fase": "${fase}",([\\s\\S]*?)\\}\\)\\)`).exec(PAR_DSK());
    ok(m, `corpo ${fase} do desktop`);
    return [...m[1].matchAll(/"(\w+)":/g)].map((x) => x[1]);
  };
  const c = corpo('commit');
  deq(c, ['codigo_curto', 'compromisso']);
  for (const k of c) ok(commitSrv.has(k), `commit: ${k} fora do servidor`);
  const r = corpo('revelar');
  deq(new Set(r), revelarSrv, 'revelar: exatamente os campos do servidor');
  // Resposta do commit: o desktop lê só campos que RespostaCommitPareamento tem.
  const resp = new Set([...fatia(PAR_SRV(), 'pub struct RespostaCommitPareamento {', '\n}').matchAll(/pub (\w+): /g)].map((m) => m[1]));
  const lidos = [...fatia(DSK_N3(), 'struct RespostaFaseCommit {', '\n}').matchAll(/^\s+(\w+): /gm)].map((m) => m[1]);
  deq(lidos, ['desafio_id', 'nonce_servidor_hex', 'chave_servidor_pub_b64url', 'assinatura_servidor_b64url', 'expira_em']);
  for (const k of lidos) ok(resp.has(k), `resposta do commit sem ${k}`);
  // Nonce do cliente em hex (o servidor exige 64 hex) e plataformas iguais às do servidor.
  ok(/let nonce_cliente_hex = codificar_hex\(&nonce_32\);/.test(PAR_DSK()));
  const platSrv = [...fatia(ler('crates/clientes-nativos/src/lib.rs'), 'pub enum PlataformaCliente', 'pub fn parse').matchAll(/=> "(\w+)"/g)].map((m) => m[1]);
  const platDsk = [...fatia(DSK_N3(), 'pub const PLATAFORMAS_PAREAMENTO', '];').matchAll(/"(\w+)"/g)].map((m) => m[1]);
  deq(platDsk, platSrv);
  // Pino da chave do servidor e assinatura conferida antes de revelar.
  const p = PAR_DSK();
  ok(p.indexOf('pareamento.chave_servidor_divergente') < p.indexOf('verificar_assinatura_servidor('));
  ok(p.indexOf('verificar_assinatura_servidor(') < p.indexOf('"fase": "revelar"'));
});

test('R1-1: vetor comum — o desktop traz os valores do algoritmo do servidor', () => {
  const pub = Buffer.from(VETOR_S.pub, 'base64url');
  const comp = sha(Buffer.concat([Buffer.from('pareamento-aparelho/commit/v1\0'), campoB(pub), campoB(VPAR.nonceC)])).toString('hex');
  const exp = Buffer.alloc(8); exp.writeBigInt64BE(VPAR.expira);
  const mc = Buffer.concat([Buffer.from('pareamento-aparelho/commit-servidor/v1\0'), campoB(VPAR.desafio), campoB(comp), campoB(VPAR.nonceS), campoB(exp)]);
  const ncHex = VPAR.nonceC.toString('hex');
  const mp = Buffer.concat([Buffer.from('pareamento-aparelho/reveal-posse/v1\0'), ...[VPAR.desafio, comp, VPAR.nonceS, ncHex, 'p256', 'desktop_win', 'PC Trabalho'].map(campoB)]);
  const cred = sha(Buffer.concat([Buffer.from('pareamento-aparelho/codigo-curto/v1\0'), campoB(VPAR.desafio), campoB('AB23CD45EF')])).toString('hex');
  const d = sha(Buffer.concat([Buffer.from('pareamento-aparelho/sas/v2\0'), ...[VPAR.desafio, comp, VETOR_S.pub, VPAR.srvPub, cred, ncHex, VPAR.nonceS].map(campoB)]));
  const sas = String(d.readUInt32BE(0) % 10000).padStart(4, '0');
  eq(mc.length, 223);
  eq(mp.length, 314);
  const t = DSK_TESTES();
  for (const v of [VPAR.nonceS, comp, sha(mc).toString('hex'), sha(mp).toString('hex'), cred, `"${sas}"`]) ok(t.includes(v.startsWith('"') ? v : `"${v}"`), `desktop sem ${v.slice(0, 12)}…`);
  ok(/assert_eq!\(mc\.len\(\), 223\);/.test(t) && /assert_eq!\(mp\.len\(\), 314\);/.test(t));
  ok(/const VETOR_PAR_NONCE_CLIENTE_BYTE: u8 = 0x11;/.test(t));
});

test('R1-2 + B1 (#4109): prazo sem folga e sem recusa por relógio atrasado — prazo efetivo min(expira_em, agora+120)', () => {
  ok(!/FOLGA_RELOGIO/.test(DSK_N3()), 'a folga saiu');
  ok(/const TTL_MAX_DESAFIO_NIVEL3_S: i64 = 120;/.test(DSK_N3()));
  // O servidor cria o desafio com 120 s exatos: um relógio do desktop 1 s atrasado já veria 121.
  ok(/const TTL_DESAFIO_S: i64 = 120;/.test(C3()), 'TTL do servidor');
  const f = fatia(DSK_N3(), 'pub fn prazo_efetivo_nivel3(', '\n}\n');
  // B-2: com ou sem criado_em, o prazo efetivo tem o teto de agora+120.
  ok(/Some\(_\) \| None => Ok\(expira_em_s\.min\(agora_s\.saturating_add\(TTL_MAX_DESAFIO_NIVEL3_S\)\)\)/.test(f), 'prazo efetivo min(expira_em, agora+120), sem recusa');
  ok(!/Some\(_\) => Ok\(expira_em_s\)/.test(f), 'com criado_em não vale o expira_em cru');
  // B-1: mesma borda do servidor (vencido com expira_em <= agora).
  ok(/expira_em <= agora/.test(C3()), 'borda do servidor');
  ok(/if expira_em_s <= agora_s \{/.test(f));
  ok(/Some\(criado\) if expira_em_s\.saturating_sub\(criado\) > TTL_MAX_DESAFIO_NIVEL3_S/.test(f), 'com criado_em: teto 120 s');
  ok(!/saturating_sub\(agora_s\) > TTL_MAX/.test(DSK_N3()), 'a recusa por validade restante saiu');
  // Porte da função: o prazo efetivo nunca passa de 120 s contados daqui nem do expira_em.
  const prazo = (exp, criado, agora) => { if (exp <= agora) return 'desafio_expirado'; if (criado != null && exp - criado > 120) return 'ttl_acima_120s'; return Math.min(exp, agora + 120); };
  const ag = 1_700_000_010;
  eq(prazo(ag + 125, null, ag), ag + 120, 'relógio 5 s atrasado confirma');
  for (let r = 1; r <= 400; r++) { const p = prazo(ag + r, null, ag); ok(p - ag <= 120 && p <= ag + r); }
  eq(prazo(ag - 1, null, ag), 'desafio_expirado');
  eq(prazo(ag, null, ag), 'desafio_expirado', 'B-1: segundo exato já venceu');
  eq(prazo(ag + 520, ag + 400, ag), ag + 120, 'B-2: servidor 400 s à frente não dá 520 s de prompt');
  eq(prazo(ag + 100, ag - 21, ag), 'ttl_acima_120s');
  // Ordem em confirmar_nivel3: método e atestação antes do prazo; prazo antes do prompt; prazo de novo depois.
  const n3 = N3_DSK();
  const iMet = n3.indexOf('aceita_aparelho()'), iAt = n3.indexOf('tem_atestacao_aparelho()'), iPrazo = n3.indexOf('prazo_efetivo_nivel3(');
  const iHello = n3.indexOf('assinar_nivel3_para_servidor('), iDepois = n3.indexOf('agora_unix_s() >= prazo_efetivo_s'), iPost = n3.indexOf('/confirmar"');
  ok(iMet > 0 && iMet < iAt && iAt < iPrazo && iPrazo < iHello && iHello < iDepois && iDepois < iPost, 'ordem método → atestação → prazo → prompt → prazo → POST');
  const t = DSK_TESTES();
  ok(/fn b1_relogio_do_desktop_5_s_atrasado_continua_confirmando\(/.test(t) && /confirmar_com_expira\(1_700_000_135,/.test(t));
  ok(/fn b1_prazo_efetivo_nunca_passa_de_120_s_contados_no_desktop\(/.test(t));
  ok(/fn b1_prompt_que_passa_do_prazo_efetivo_desiste_sem_post\(/.test(t) && /\[\(119, true\), \(120, false\)\]/.test(t));
  ok(/MockRelogio::novo\(1_700_000_010\)/.test(fatia(t, 'fn sessao_admin_p256(', '\n}\n')));
});

test('B2 (#4109): verificador Ed25519 real no desktop — vetor do Node, dependência e lock', async () => {
  const { createPublicKey, verify } = await import('node:crypto');
  const t = DSK_TESTES();
  const cte = (n) => new RegExp(`const ${n}: &str =\\s*"([0-9a-f]+)";`).exec(t)[1];
  const pubSec1 = Buffer.from(VETOR_S.pub, 'base64url');
  const comp = sha(Buffer.concat([Buffer.from('pareamento-aparelho/commit/v1\0'), campoB(pubSec1), campoB(VPAR.nonceC)])).toString('hex');
  const exp = Buffer.alloc(8); exp.writeBigInt64BE(VPAR.expira);
  const mc = Buffer.concat([Buffer.from('pareamento-aparelho/commit-servidor/v1\0'), campoB(VPAR.desafio), campoB(comp), campoB(VPAR.nonceS), campoB(exp)]);
  const chaveDe = (hex) => createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x: Buffer.from(hex, 'hex').toString('base64url') }, format: 'jwk' });
  const sig = Buffer.from(cte('VETOR_ED_SERVIDOR_SIG'), 'hex');
  eq(sig.length, 64);
  ok(verify(null, mc, chaveDe(cte('VETOR_ED_SERVIDOR_PUB')), sig), 'válida passa');
  const m = Buffer.from(mc); m[0] ^= 1;
  ok(!verify(null, m, chaveDe(cte('VETOR_ED_SERVIDOR_PUB')), sig), 'bit trocado recusa');
  ok(!verify(null, mc, chaveDe(cte('VETOR_ED_OUTRA_PUB')), sig), 'outra chave recusa');
  // O verificador real: mesma regra do servidor (32 + 64 bytes, verify_strict), atrás da porta.
  const v = fatia(DSK_N3(), 'impl VerificadorAssinaturaServidor for VerificadorEd25519Servidor', '\n}\n');
  ok(/ed25519_dalek::VerifyingKey::from_bytes\(&chave\)/.test(v) && /\.verify_strict\(mensagem, &ed25519_dalek::Signature::from_bytes\(&assinatura\)\)/.test(v));
  ok(/<\[u8; 32\]>::try_from\(chave_servidor\)/.test(v) && /<\[u8; 64\]>::try_from\(assinatura\)/.test(v));
  ok(/vk\.verify_strict\(mensagem, &EdSignature::from_bytes\(&arr\)\)/.test(VERIF()), 'servidor usa verify_strict');
  ok(/fn b2_verificador_ed25519_real_com_vetor_do_node\(/.test(t));
  // Dependência na mesma versão dos crates que já a usam; lock só ganha a aresta, sem pacote novo.
  ok(/\ned25519-dalek = "3\.0\.0"\n/.test(ler('crates/nucleo-redesenho/Cargo.toml')));
  ok(/\ned25519-dalek = "3\.0\.0"\n/.test(ler('crates/clientes-nativos/Cargo.toml')));
  const lock = ler('Cargo.lock');
  const entrada = fatia(lock, 'name = "nucleo-redesenho"\n', '\n\n');
  ok(/\n "ed25519-dalek",\n/.test(entrada));
  eq([...lock.matchAll(/\nname = "ed25519-dalek"\n/g)].length, 1, 'um só pacote ed25519-dalek no lock');
});

test('N1 (#4109): revelar recusado não devolve sas_local', () => {
  const p = fatia(DSK_N3(), 'pub async fn executar_pareamento_commit_reveal', '// ── Confirmação Nível 3');
  ok(/sas_local: aceito\.then_some\(sas_local\),/.test(p));
  ok(!/sas_local: Some\(sas_local\)/.test(p));
  const t = DSK_TESTES();
  const n1 = fatia(t, 'async fn n1_revelar_recusado_nao_devolve_sas_local(', '\n}\n');
  ok(/servidor_pareamento_falso_com_status_revelar\(/.test(n1) && /403,/.test(n1));
  ok(/assert_eq!\(res\.sas_local, None\);/.test(n1) && /"recusado_no_reveal"/.test(n1));
});

test('R1-3: sem atestação o desktop não abre o Windows Hello (o servidor recusaria com atestacao_ausente)', () => {
  // O servidor exige atestação no método aparelho.
  ok(/carregar_atestacao_valida\(pool, &pessoa, &ap_id, agora\)/.test(C3()));
  // A porta tem padrão sem atestação; o desktop confere antes do prompt e devolve o motivo da tela.
  ok(/fn tem_atestacao_aparelho\(&self\) -> bool \{\s*false\s*\}/.test(DSK_SESSAO()));
  const n3 = N3_DSK();
  const iMet = n3.indexOf('if !resumo.aceita_aparelho()');
  const iAt = n3.indexOf('if !sessao.assinador().tem_atestacao_aparelho()');
  const iHello = n3.indexOf('assinar_nivel3_para_servidor(');
  ok(iMet > 0 && iMet < iAt && iAt < iHello, 'metodos_aceitos, depois atestação, depois o prompt');
  ok(/tem_atestacao_aparelho\(\) \{\s*return Err\(ErroDesktop::proibido\(\s*"nivel3\.atestacao_ausente"/.test(n3));
});
