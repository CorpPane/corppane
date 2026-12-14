//  (decisão do Leo: Android com a atestação do Google, iPhone só por Passkey), sobre o contrato do Nível 3 nativo.
// - vínculo v2 do Android (sem a chave) com vetor comum Rust/Kotlin, e o v1 só para Apple/TPM;
// - raízes do Google fixadas no código: o SHA-256 e a validade declarados batem com os certificados;
// - servidor: verificador de produção do Android, política vinda da config (vazia recusa), lista de revogação antes
//   de gastar o desafio, sem crate nova no Cargo.lock;
// - casca Android: a chave do Nível 3 só nasce na atestação (desafio → chave com o vínculo → cadeia → servidor);
// - casca iOS: não abre biometria nem assina para o Nível 3; responde metodo_aparelho_desligado (Passkey).
// Execução: node --test portal-testes/nivel3-atestacao.test.mjs

import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { createHash, X509Certificate } from 'node:crypto';
import { join } from 'node:path';

import { WEB } from './medir.mjs';

const RAIZ = join(WEB, '..', '..', '..');
const LAZY = join(WEB, 'ativos', 'js', 'lazy');
const ler = (r) => readFileSync(join(RAIZ, r), 'utf8');
const { equal: eq, deepEqual: deq, ok } = assert;
const memo = (f) => { let v; return () => (v ??= f()); };
const fatia = (t, ini, fim) => t.slice(t.indexOf(ini), t.indexOf(fim, t.indexOf(ini) + ini.length));

const ANDROID = memo(() => ler('crates/clientes-nativos/src/atestacao_android.rs'));
const ATEST = memo(() => ler('crates/clientes-nativos/src/atestacao.rs'));
const M1 = memo(() => ler('crates/servico/src/m1_aparelhos.rs'));
const C3 = memo(() => ler('crates/servico/src/c3_pessoas.rs'));
const KT = memo(() => ler('mobile/android/app/src/main/java/com/orquestrador/mobile/OrquestradorBridgePlugin.kt'));
const KT_CONTRATO = memo(() => ler('mobile/android/app/src/main/java/com/orquestrador/mobile/Nivel3Contrato.kt'));
const SW = memo(() => ler('mobile/ios/App/App/OrquestradorBridgePlugin.swift'));
const N3_KT = memo(() => fatia(KT(), 'fun confirmarNivel3', '/** Sec-W1'));
const N3_SW = memo(() => fatia(SW(), 'private func confirmarNivel3', 'MARK: - Isolamento'));

// O vínculo v2, escrito aqui sem olhar as fontes.
const campo = (s) => { const b = Buffer.from(s, 'utf8'); const l = Buffer.alloc(4); l.writeUInt32BE(b.length); return Buffer.concat([l, b]); };
const vinculoV2 = (ap, d, n) => createHash('sha256')
  .update(Buffer.concat([Buffer.from('aparelho/atestacao/v2/android\0'), campo(ap), campo(d), campo(n), campo('p256')]))
  .digest('hex');

test('#1626: vínculo v2 do Android — mesmo vetor no Rust e no Kotlin, sem a chave; v1 segue para Apple e TPM', () => {
  const v = vinculoV2('ap-vetor', '0f1e2d3c4b5a69788796a5b4c3d2e1f0', 'bm9uY2UtdmV0b3I');
  eq(v, '1b74ebaed1984246a3a4c31d5eb928e83ca10edb22dea06ce8435636d5f292e1');
  ok(ler('crates/clientes-nativos/tests/atestacao_android.rs').includes(`"${v}"`), 'teste Rust com o vetor');
  ok(ler('mobile/android/app/src/test/java/com/orquestrador/mobile/Nivel3ContratoTest.kt').includes(`"${v}"`), 'teste Kotlin com o vetor');
  ok(ATEST().includes('b"aparelho/atestacao/v2/android\\0"'));
  ok(KT_CONTRATO().includes('"aparelho/atestacao/v2/android\\u0000"'));
  const v2 = fatia(ATEST(), 'pub fn montar_vinculo_atestacao_v2_android(', '\n}');
  ok(!/chave/.test(v2.replace(/\/\/[^\n]*/g, '')), 'o v2 não leva a chave');
  ok(/FormatoAtestacao::AndroidKeyAttestation => \{\s*montar_vinculo_atestacao_v2_android\(/.test(ATEST()));
  ok(/FormatoAtestacao::AppleAppAttest \| FormatoAtestacao::WindowsTpm => \{\s*montar_vinculo_atestacao\(/.test(ATEST()));
  ok(/let vinculo = vinculo_do_formato\(\s*pedido\.formato,/.test(ATEST()), 'registrar_atestacao usa o vínculo do formato');
  // A chave fica presa pela folha: o verificador compara o ponto do SPKI com a chave enviada.
  ok(/if !igual_tempo_constante\(ponto, &chave\) \{\s*return Err\(recusa\("chave_divergente"\)\);/.test(ANDROID()));
});

test('#1626: raízes do Google fixadas no código — SHA-256 e validade declarados batem com os certificados', () => {
  for (const [nome, rotulo] of [['RSA_2022', 'serialNumber=f92009e853b6b045'], ['EC_2025', 'CN=Key Attestation CA1']]) {
    const pem = new RegExp(`pub const RAIZ_GOOGLE_${nome}_PEM: &str = "(-----BEGIN CERTIFICATE-----[\\s\\S]*?-----END CERTIFICATE-----)";`).exec(ANDROID());
    ok(pem, `PEM ${nome}`);
    const x = new X509Certificate(pem[1]);
    ok(x.subject.includes(rotulo.split('=')[1]), `${nome}: ${x.subject}`);
    eq(x.subject, x.issuer, `${nome} é raiz (autoassinada)`);
    ok(x.verify(x.publicKey), `${nome}: assinatura própria`);
    const sha = new RegExp(`pub const RAIZ_GOOGLE_${nome}_SHA256: &str =\\s*"([0-9a-f]{64})";`).exec(ANDROID());
    eq(sha[1], x.fingerprint256.replace(/:/g, '').toLowerCase(), `${nome}: SHA-256 declarado`);
    const num = (c) => Number(new RegExp(`const RAIZ_GOOGLE_${nome}_${c}: i64 = ([\\d_]+);`).exec(ANDROID())[1].replace(/_/g, ''));
    eq(num('NAO_ANTES'), Date.parse(x.validFrom) / 1000, `${nome}: início da validade`);
    eq(num('NAO_DEPOIS'), Date.parse(x.validTo) / 1000, `${nome}: fim da validade`);
  }
  ok(/r\.nao_antes <= agora_s && agora_s < r\.nao_depois/.test(ANDROID()), 'raiz só vale dentro da validade');
  ok(/webpki::ALL_VERIFICATION_ALGS/.test(ANDROID()) && /verify_for_usage\(/.test(ANDROID()), 'cadeia pelo webpki');
});

test('#1626: servidor — produção é o verificador do Android, política da config (vazia recusa), lista antes do desafio', () => {
  // Config: vazia por padrão, boot verificado exigido por padrão, conferida na subida.
  const cfg = fatia(C3(), 'impl Default for ConfigAtestacaoAndroid', '\n}');
  ok(/pacotes: Vec::new\(\),\s*digests_assinatura_sha256: Vec::new\(\),\s*exigir_boot_verificado: true,/.test(cfg));
  ok(/pub atestacao_android: ConfigAtestacaoAndroid,/.test(C3()));
  ok(/self\.atestacao_android\.conferir\(\)/.test(C3()));
  ok(/if !self\.politica\.configurada\(\) \{\s*return Err\(recusa\("atestacao_android_nao_configurada"\)\);/.test(ANDROID()));
  ok(/!self\.pacotes\.is_empty\(\) && !self\.digests_assinatura_sha256\.is_empty\(\)/.test(ANDROID()));
  // Estado: o verificador de produção é o do Android, com a política da config.
  ok(/None => &self\.atestacao_android,/.test(M1()));
  ok(!/VerificadorAtestacaoIndisponivel/.test(M1()), 'o servidor não usa mais o que recusa tudo');
  ok(/cfg\.cadernos\.c3_pessoas\.atestacao_android\.politica\(\)/.test(ler('crates/servico/src/lib.rs')));
  // A lista de revogação vem antes de gastar o desafio (503 sem lista).
  const h = fatia(M1(), 'async fn atestacao_interno(', '\n}');
  ok(h.indexOf('est.preparar_atestacao(d.formato, agora)') > 0 && h.indexOf('est.preparar_atestacao(') < h.indexOf('registrar_atestacao('));
  ok(/ErroApi::novo\(503, &e\.codigo, &e\.mensagem, true\)/.test(h));
  ok(/fn cache_ou_indisponivel\(&self, agora_s: i64\)[\s\S]{0,160}if self\.lista_vale\(agora_s\) \{\s*Ok\(\(\)\)\s*\} else \{\s*Err\(revogacao_indisponivel\(\)\)/.test(ANDROID()), 'falha fechada sem cache válido');
  ok(/pub const LISTA_VALIDADE_MAX_S: i64 = 48 \* 3600;/.test(ANDROID()));
  ok(/pub const URL_LISTA_REVOGACAO: &str = "https:\/\/android\.googleapis\.com\/attestation\/status";/.test(ANDROID()));
  // Sem crate nova: rustls-webpki já estava no Cargo.lock (pelo rustls) e só ganhou a aresta direta.
  const lock = ler('Cargo.lock');
  eq((lock.match(/^name = "rustls-webpki"$/gm) || []).length, 1, 'uma versão só');
  ok(/name = "nucleo-clientes-nativos"[\s\S]{0,900}"rustls-webpki",/.test(lock));
  ok(/rustls-webpki = \{ version = "0\.103\.17", default-features = false, features = \["ring", "std"\] \}/.test(ler('crates/clientes-nativos/Cargo.toml')));
  ok(/name = "rustls"\nversion = "[^"]+"\nsource = "[^"]+"\nchecksum = "[^"]+"\ndependencies = \[[^\]]*"rustls-webpki"/.test(lock), 'o rustls já puxava o webpki');
});

test('#1626: corpo da atestação da casca Android = CorpoAtestacao do servidor', () => {
  const corpo = fatia(M1(), 'struct CorpoAtestacao {', '\n}');
  ok(/#\[serde\(deny_unknown_fields\)\]\s*struct CorpoAtestacao/.test(M1()));
  const campos = [...corpo.matchAll(/^\s+(\w+): /gm)].map((m) => m[1]);
  const kt = /fun corpoAtestacao\([\s\S]*?\): Map<String, String> = linkedMapOf\(([\s\S]*?)\n    \)/.exec(KT_CONTRATO());
  ok(kt, 'Kotlin: corpoAtestacao');
  deq([...kt[1].matchAll(/"(\w+)" to/g)].map((m) => m[1]), campos);
  ok(/"formato" to FORMATO_ATESTACAO/.test(kt[1]) && /const val FORMATO_ATESTACAO = "android_key_attestation"/.test(KT_CONTRATO()));
  ok(/const val ALGORITMO = "p256"/.test(KT_CONTRATO()));
});

test('#1626: Android — a chave do Nível 3 só nasce na atestação, e o método aparelho só depois dela', () => {
  const n3 = N3_KT();
  const iAtest = n3.indexOf('if (chaveNivel3Atestada()) null else atestarChaveNivel3(host)');
  ok(iAtest > 0, 'atesta antes de usar a chave');
  ok(iAtest > n3.indexOf('Nivel3Contrato.aceitaAparelho('), 'depois de conferir metodos_aceitos');
  ok(iAtest < n3.indexOf('ks.getKey(ALIAS_CHAVE_NIVEL3') && iAtest < n3.indexOf('prompt.authenticate('));
  ok(/if \(falhaAtestacao != null\) \{\s*falhar\(Nivel3Contrato\.motivoFalhaAtestacao\(falhaAtestacao\)\)\s*return@naRede/.test(n3), 'não atestou: Passkey');
  ok(!/garantirChaveHardware\(ALIAS_CHAVE_NIVEL3/.test(KT()), 'nenhum caminho gera a chave do Nível 3 sem desafio');
  // Geração: apaga, gera com o desafio e a mesma política (biometria forte a cada uso), lê a cadeia.
  const g = fatia(KT(), 'private fun gerarChaveNivel3Atestada(', '\n    }\n\n');
  ok(g.indexOf('deleteEntry(ALIAS_CHAVE_NIVEL3)') < g.indexOf('generateKeyPair()'));
  ok(/\.setAttestationChallenge\(desafio\)/.test(g) && /\.setUserAuthenticationRequired\(true\)/.test(g));
  ok(/setUserAuthenticationParameters\(0, KeyProperties\.AUTH_BIOMETRIC_STRONG\)/.test(g) && /setUserAuthenticationValidityDurationSeconds\(-1\)/.test(g));
  ok(/getCertificateChain\(ALIAS_CHAVE_NIVEL3\)/.test(g));
  // Ordem do fluxo: desafio → chave com o vínculo v2 → cadeia ao servidor → marca local só com 2xx.
  const a = fatia(KT(), 'private fun atestarChaveNivel3(', '\n    }\n\n');
  const ordem = ['limparAtestacaoNivel3()', '"/api/v1/aparelhos/atestacao/desafio"', 'Nivel3Contrato.vinculoV2Android(aparelhoId, desafioId, nonce)',
    'Nivel3Contrato.codificarCadeia(cadeia)', '"/api/v1/aparelhos/atestacao", corpo', 'if (res.optInt("status") !in 200..299) return', '.putString(CHAVE_N3_ATESTADA, chave)'];
  for (let i = 1; i < ordem.length; i++) ok(a.indexOf(ordem[i - 1]) >= 0 && a.indexOf(ordem[i - 1]) < a.indexOf(ordem[i]), `${ordem[i - 1]} antes de ${ordem[i]}`);
  // R4-3: chave invalidada perde a marca; o próximo Nível 3 gera e atesta outra. Servidor sem atestação: idem.
  ok(/catch \(_: KeyPermanentlyInvalidatedException\) \{\s*limparAtestacaoNivel3\(\)/.test(n3));
  ok(/if \(motivo == "atestacao_ausente"\) limparAtestacaoNivel3\(\)/.test(n3));
  ok(/Nivel3Contrato\.atestacaoVigente\(\s*cofre\.getString\(CHAVE_N3_ATESTADA, null\),\s*chavePublicaNivel3B64\(\),/.test(KT()), 'só vale para a chave que existe agora');
});

test('#1626: iOS — Nível 3 só pela Passkey: sem biometria, sem chave, sem anunciar a capacidade', async () => {
  const n3 = N3_SW();
  ok(/private func confirmarNivel3\(desafioId: String, tentativa: String\) -> \[String: Any\] \{\s*Nivel3Contrato\.respostaSoPasskey\(\)\s*\}/.test(n3));
  ok(/internal func cancelarNivel3\(desafioId: String, tentativa: String\) -> Bool \{\s*false\s*\}/.test(n3));
  for (const proibido of ['LAContext', 'evaluatePolicy', 'SecKeyCreateSignature', 'URLRequest', 'lerKeychain']) ok(!n3.includes(proibido), `Nível 3 do iOS sem ${proibido}`);
  ok(!/LAContext|import LocalAuthentication|obterChaveNivel3SecureEnclave|SecKeyCreateRandomKey/.test(SW()), 'nada de biometria nem chave do Secure Enclave para o Nível 3');
  ok(/public static func respostaSoPasskey\(\) -> \[String: Any\] \{\s*\["ok": false, "cancelado": false, "motivo": "metodo_aparelho_desligado"\]\s*\}/.test(SW()));
  ok(/func testIphoneSoPasskey\(\)/.test(ler('mobile/ios/App/Tests/OrquestradorMobileBridgeTests/Nivel3ContratoTests.swift')));
  // A tela leva esse motivo para a Passkey (servidores-api.js).
  ok(/const PASSKEY_N3 = new Set\(\[[^\]]*'atestacao_ausente'[^\]]*'atestacao_indisponivel'[^\]]*'metodo_aparelho_desligado'/.test(readFileSync(join(LAZY, 'servidores-api.js'), 'utf8')));
  // O JS não anuncia biometria_nivel3 para a casca do iPhone.
  const M = await import(join(LAZY, 'nativo.js'));
  eq(M.CAPACIDADES_MOBILE.biometria_nivel3, undefined);
  ok(/capacidades: CAPACIDADES_MOBILE,/.test(readFileSync(join(LAZY, 'nativo.js'), 'utf8')));
});

test('R2 da atestação: M1 — validade presa ao menor notAfter da cadeia e teto de 30 dias no Android', () => {
  const v = fatia(ANDROID(), 'fn verificar_atestacao(', 'fn verificar_assercao(');
  ok(/let \(emissor, raiz_nao_depois\) = self\.conferir_cadeia\(/.test(v));
  ok(/\.filter\(\|\(der, _\)\| !self\.raizes\.iter\(\)\.any\(\|r\| r\.der\.as_slice\(\) == \*\*der\)\)\s*\.map\(\|\(_, c\)\| c\.nao_depois\)\s*\.fold\(raiz_nao_depois, i64::min\);/.test(v), 'menor notAfter fora a cópia da raiz');
  ok(/valida_ate: Some\(valida_ate\),/.test(v) && !/valida_ate: None/.test(v));
  ok(/nao_depois = Some\(ler_tempo_x509\(&fim\)\?\);/.test(ANDROID()), 'notAfter lido no parser do certificado');
  ok(/pub const VALIDADE_MAX_ATESTACAO_ANDROID_S: i64 = 30 \* 86_400;/.test(ATEST()));
  ok(/FormatoAtestacao::AndroidKeyAttestation => VALIDADE_MAX_ATESTACAO_ANDROID_S,/.test(ATEST()));
  ok(/\.saturating_add\(validade_max_atestacao_s\(pedido\.formato\)\);/.test(ATEST()));
  ok(/assert_eq!\(r\.valida_ate, AGORA \+ 301 \+ 30 \* 86_400\);/.test(ler('crates/clientes-nativos/tests/m1_wire_1b_b1.rs')));
  // As datas dos testes Rust (sem rodar) conferidas aqui: rcgen 2034-01-01 e 2027-01-15, e o notAfter da raiz EC.
  const t = ler('crates/clientes-nativos/tests/atestacao_android.rs');
  eq(Number(/const FIM_FOLHA: i64 = ([\d_]+);/.exec(t)[1].replaceAll('_', '')), Date.UTC(2034, 0, 1) / 1000);
  eq(Number(/const FIM_INTER_CURTO: i64 = ([\d_]+);/.exec(t)[1].replaceAll('_', '')), Date.UTC(2027, 0, 15) / 1000);
  ok(/date_time_ymd\(2027, 1, 15\)/.test(t) && /pf\.not_after = date_time_ymd\(2034, 1, 1\);/.test(t));
  eq(Date.UTC(2028, 1, 29, 23, 59, 59) / 1000, 1_835_481_599);
  eq(Date.UTC(1950, 0, 1) / 1000, -631_152_000);
});

test('R2 da atestação: B1 só biometria; B2 pausa de 60 s; B4 entrada ruim ignorada e registrada; N3 subida recusa', () => {
  ok(/\|\| hw\.user_auth_type != Some\(USER_AUTH_BIOMETRIA\)/.test(ANDROID()), 'B1: userAuthType == 2');
  const t = ler('crates/clientes-nativos/tests/atestacao_android.rs');
  ok(/"biometria ou PIN",\s*\|o\| o\.user_auth_type = Some\(3\),\s*"chave_sem_biometria_por_uso",/.test(t));
  ok(!/o\.user_auth_type = Some\(3\);/.test(t), 'o 3 não é mais aceito em lugar nenhum do teste');
  // B2
  ok(/pub const PAUSA_APOS_FALHA_S: i64 = 60;/.test(ANDROID()));
  const g = fatia(ANDROID(), 'pub async fn garantir_lista_revogacao(', '\n    }\n');
  const iPausa = g.indexOf('if self.em_pausa(agora_s)');
  ok(iPausa > 0 && iPausa < g.indexOf('self.baixando.try_lock()'), 'na pausa, responde antes de entrar na fila');
  ok(/Err\(_\) if self\.lista_vale\(agora_s\) => return Ok\(\(\)\),/.test(g), 'com cache, não espera a busca dos outros');
  ok(/self\.ultima_falha\.store\(agora_s, Ordering::Relaxed\);/.test(g));
  ok(/chamadas\.load\(Ordering::SeqCst\), 1\);/.test(t), 'o teste prova que a pausa não busca');
  // B4
  const l = fatia(ANDROID(), 'pub fn interpretar_lista_revogacao(', '\n}\n');
  ok(/ignoradas \+= 1;\s*continue;/.test(l));
  ok(/if seriais\.is_empty\(\) && ignoradas > 0 \{\s*return Err\(invalida\(/.test(l), 'nada aproveitável: fechado');
  ok(/\.ok_or_else\(\|\| invalida\("sem entries"\)\)\?;/.test(l), 'estrutura errada: fechado');
  ok(/if let Some\(n\) = self\.atestacao_android\.tomar_aviso_lista\(\) \{\s*crate::util::registrar\(/.test(M1()), 'o servidor registra a entrada ignorada');
  // N3
  ok(/if self\.nivel3_por_aparelho && !self\.atestacao_android\.politica\(\)\.configurada\(\) \{\s*return Err\(/.test(C3()));
  ok(/fn metodo_aparelho_ligado_sem_politica_android_e_recusado_na_subida\(\)/.test(ler('crates/servico/tests/m1_wire_1ba.rs')));
  // N1 no doc da config.
  ok(/Desligar tira\s*\/\/\/ também a confiança do pacote e do digest/.test(C3()));
});

test('R2 da atestação: N2 e B3 na casca Android', () => {
  const n3 = N3_KT();
  ok(/val falhaAtestacao = synchronized\(travaAtestacaoNivel3\) \{\s*if \(chaveNivel3Atestada\(\)\) null else atestarChaveNivel3\(host\)\s*\}/.test(n3), 'B3: uma atestação por vez');
  ok(/fun motivoFalhaAtestacao\(falha: String\): String =\s*if \(falha == "atestacao_revogacao_indisponivel"\) "atestacao_indisponivel" else "atestacao_ausente"/.test(KT_CONTRATO()));
  // O código do servidor que o Kotlin compara é o que o Rust devolve no 503.
  ok(/"atestacao_revogacao_indisponivel",\s*"lista de revogação do Google indisponível/.test(ANDROID()));
  ok(/fun listaDoGoogleForaDoArNaoViraAtestacaoAusente\(\)/.test(ler('mobile/android/app/src/test/java/com/orquestrador/mobile/Nivel3ContratoTest.kt')));
});

test('R2 da atestação: M1(b) — séries da cadeia gravadas (migração 060) e reconferidas a cada uso', () => {
  const MIG = 'crates/fundacao/migracoes/nucleo/060-aparelhos-atestacoes-seriais.sql';
  const sql = ler(MIG);
  ok(/ALTER TABLE aparelhos_atestacoes ADD COLUMN seriais_cadeia TEXT\s*CHECK \(seriais_cadeia IS NULL OR length\(seriais_cadeia\) BETWEEN 1 AND 400\);/.test(sql));
  ok(/CREATE TRIGGER trg_ap_atest_seriais_imutavel_upd\s*BEFORE UPDATE OF seriais_cadeia ON aparelhos_atestacoes/.test(sql));
  // Número dado pelo na: núcleo 060 (061 e eventos 012 são da D1-WIRE).
  const esq = ler('crates/fundacao/src/esquema.rs');
  ok(/"060-aparelhos-atestacoes-seriais\.sql"/.test(esq));
  ok(/pub const VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO: u32 = 60;/.test(esq));
  // Migrações depois da 060 (067/068 da distribuição) a tiram do fim das listas: confere presença.
  ok(/versao: VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO,\s*nome: NOME_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO,\s*sql: SQL_NUCLEO_ATESTACAO_SERIAIS,\s*\},/.test(esq), 'na lista do núcleo');
  ok(/MIGRACOES_COM_GUARDA_DE_FORMA[\s\S]*NOME_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO,\n/.test(esq), 'na guarda de forma');
  ok(/VERSAO_MIGRACAO_ATESTACAO_SERIAIS_NUCLEO,\s*"trigger",\s*"trg_ap_atest_seriais_imutavel_upd",\s*\),/.test(esq), 'sentinela');
  ok(/assert_eq!\(triggers_nucleo, \d+\);/.test(ler('crates/fundacao/tests/unidade_e_seguranca.rs')));
  // Gravação e leitura.
  const at = ATEST();
  ok(/seriais_cadeia\) \\\s*VALUES \(\?, \?, \?, \?, \?, \?, \?, \?, \?, 0, \?, \?, \?\)/.test(at));
  ok(/\.bind\(seriais\.as_deref\(\)\)/.test(at));
  ok(/trilha_recusa\(pool_eventos, &pedido, "seriais_invalidos"\)/.test(at));
  ok(/let Some\(seriais_cadeia\) = separar_seriais\(seriais\.as_deref\(\)\) else \{\s*return Err\(ausente\(\)\);/.test(at));
  // Uso: o verificador reconfere antes da asserção; o servidor garante a lista antes (503 sem ela).
  const v = fatia(at, 'pub async fn verificar_assinatura_atestada(', '\n}\n');
  ok(v.indexOf('verificador.conferir_revogacao_no_uso(registro, agora_s)?;') > 0 && v.indexOf('conferir_revogacao_no_uso') < v.indexOf('verificador.verificar_assercao('));
  const u = fatia(ANDROID(), 'fn conferir_revogacao_no_uso(', '\n    }\n');
  ok(/if registro\.seriais_cadeia\.is_empty\(\) \{\s*return Err\(ausente\(\)\);/.test(u), 'linha sem séries: atesta de novo');
  ok(/if self\.algum_revogado\(&registro\.seriais_cadeia, agora_s\)\? \{\s*return Err\(ausente\(\)\);/.test(u), 'revogada: 403; sem lista: 503 do algum_revogado');
  const c = fatia(C3(), 'let registro = carregar_atestacao_valida(pool, &pessoa, &ap_id, agora)', 'aparelho_confirmador = Some(ap_id);');
  ok(c.indexOf('.preparar_atestacao(registro.formato, agora)') > 0 && c.indexOf('.preparar_atestacao(') < c.indexOf('verificar_assinatura_atestada('));
  ok(/if e\.status == 503 && e\.codigo == "atestacao_revogacao_indisponivel" \{\s*return ErroApi::novo\(503, &e\.codigo, &e\.mensagem, true\);/.test(C3()));
  // A casca leva o 503 do /confirmar à Passkey.
  ok(/fun motivoParaATela\(motivo: String\): String =\s*if \(motivo == "atestacao_revogacao_indisponivel"\) "atestacao_indisponivel" else motivo/.test(KT_CONTRATO()));
  ok(/falhar\(Nivel3Contrato\.motivoParaATela\(motivo\)\)/.test(N3_KT()));
  // Testes Rust escritos (sem rodar).
  const t = ler('crates/clientes-nativos/tests/atestacao_android.rs');
  ok(/fn uso_reconfere_a_cadeia_gravada_contra_a_lista\(\)/.test(t) && /assert_eq!\(ok\.seriais_cadeia, vec!\["7f01", "a1b", "1"\]\);/.test(t));
  ok(/fn banco_em_059_sobe_para_060_com_seriais_nulos_e_imutaveis\(\)/.test(ler('crates/fundacao/tests/migracao_cadernos.rs')));
});

test('#1626: PROVENANCE registra as raízes e a lista de revogação, com SHA-256 e endereço públicos', () => {
  const p = ler('PROVENANCE.md');
  ok(p.includes('cedb1cb6dc896ae5ec797348bce9286753c2b38ee71ce0fbe34a9a1248800dfc') && p.includes('6d9db4ce6c5c0b293166d08986e05774a8776ceb525d9e4329520de12ba4bcc0'));
  ok(p.includes('https://android.googleapis.com/attestation/root') && p.includes('https://android.googleapis.com/attestation/status'));
});
