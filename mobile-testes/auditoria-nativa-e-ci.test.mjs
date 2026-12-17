import test from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, lstatSync, readdirSync, readFileSync } from 'node:fs';
import { join, relative, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { REGRAS_HIGIENE } from '../scripts/gate-p10.mjs';

const RAIZ = resolve(fileURLToPath(new URL('..', import.meta.url)));

function ler(rel) {
  return readFileSync(resolve(RAIZ, rel), 'utf8');
}

function semComentarios(src) {
  return src.replace(/(?<!:)\/\/.*$|\/\*[\s\S]*?\*\//gm, '');
}

function listarTodos(dirRel, saida = []) {
  const base = resolve(RAIZ, dirRel);
  for (const ent of readdirSync(base, { withFileTypes: true })) {
    const cheio = join(base, ent.name);
    const st = lstatSync(cheio);
    assert.equal(st.isSymbolicLink(), false, `Symlink proibido: ${relative(RAIZ, cheio)}`);
    if (st.isDirectory()) {
      listarTodos(relative(RAIZ, cheio), saida);
    } else if (st.isFile()) {
      saida.push(relative(RAIZ, cheio).replaceAll('\\', '/'));
    }
  }
  return saida;
}

function extrairConstanteRust(src, nome) {
  const m = src.match(new RegExp(`pub const ${nome}:\\s*&str\\s*=\\s*"([^"]+)";`));
  assert.ok(m, `constante ${nome} deve existir em crates/servico/src/seguranca.rs`);
  return m[1];
}

test('CM-40.2 / CM-40.4 / Sec-W4 / R2-6: capacitor.config.json, package.json e package-lock.json endurecidos (sem node_modules nem www)', () => {
  const cap = JSON.parse(ler('mobile/capacitor.config.json'));
  const pkg = JSON.parse(ler('mobile/package.json'));

  assert.equal(cap.webDir, 'www');
  assert.equal(Object.hasOwn(cap.server || {}, 'url'), false, 'Sec-W4: server.url proibido');
  assert.equal(cap.server.cleartext, false);
  assert.deepEqual(cap.server.allowNavigation, []);
  assert.equal(cap.plugins.CapacitorHttp.enabled, false);
  assert.equal(cap.plugins.CapacitorCookies.enabled, false);
  assert.equal(cap.android.webContentsDebuggingEnabled, false);
  assert.equal(cap.android.allowMixedContent, false);
  assert.ok(cap.plugins.SystemBars, 'SystemBars obrigatório para Android 15/16 edge-to-edge');

  assert.match(pkg.dependencies['@capacitor/core'], /^8\.6\./);
  assert.match(pkg.dependencies['@capacitor/android'], /^8\.6\./);
  assert.match(pkg.dependencies['@capacitor/ios'], /^8\.6\./);
  assert.equal(pkg.orquestrador.android.targetSdk, 36);
  assert.equal(pkg.orquestrador.android.systemBars, true);
  assert.equal(pkg.orquestrador.ios.packageManager, 'spm');
  assert.equal(pkg.orquestrador.ios.xcode, '26');

  // R2-6: mobile/package-lock.json presente e coerente para `npm ci --ignore-scripts`, sem `mobile/node_modules/`
  assert.equal(existsSync(resolve(RAIZ, 'mobile/package-lock.json')), true, 'R2-6: mobile/package-lock.json obrigatório');
  assert.equal(existsSync(resolve(RAIZ, 'mobile/node_modules')), false, 'mobile/node_modules não deve existir no worktree');
  const lock = JSON.parse(ler('mobile/package-lock.json'));
  assert.ok(lock.lockfileVersion >= 2);
  assert.equal(lock.packages?.['node_modules/@capacitor/core']?.version, '8.6.0');
  assert.equal(lock.packages?.['node_modules/@capacitor/android']?.version, '8.6.0');
  assert.equal(lock.packages?.['node_modules/@capacitor/ios']?.version, '8.6.0');
  assert.equal(lock.packages?.['node_modules/@capacitor/cli']?.version, '8.6.0');

  // mobile/www/ não pode existir commitado nem estar fora do .gitignore
  assert.match(ler('mobile/.gitignore'), /^www\/$/m);
  assert.equal(existsSync(resolve(RAIZ, 'mobile/www')), false, 'mobile/www/ não deve ficar gravado no worktree');
});

test('Android (R1-MOB-01..20, R2-1, R2-5, R2-7, R2-8): manifestos, Gradle, MainActivity, BridgePlugin e FCM', () => {
  const segRust = ler('crates/servico/src/seguranca.rs');
  const cspConteudoCanonica = extrairConstanteRust(segRust, 'CSP_CONTEUDO');
  const cspPreviaCanonica = extrairConstanteRust(segRust, 'CSP_PREVIA');

  const manifest = ler('mobile/android/app/src/main/AndroidManifest.xml');
  const netSec = ler('mobile/android/app/src/main/res/xml/network_security_config.xml');
  const dataRules = ler('mobile/android/app/src/main/res/xml/data_extraction_rules.xml');
  const gradle = ler('mobile/android/app/build.gradle');
  const mainAct = ler('mobile/android/app/src/main/java/com/orquestrador/mobile/MainActivity.kt');
  const bridgeKt = ler('mobile/android/app/src/main/java/com/orquestrador/mobile/OrquestradorBridgePlugin.kt');
  const fcmKt = ler('mobile/android/app/src/main/java/com/orquestrador/mobile/OrquestradorFirebaseMessagingService.kt');

  const mainActLimpo = semComentarios(mainAct);
  const bridgeKtLimpo = semComentarios(bridgeKt);
  const fcmKtLimpo = semComentarios(fcmKt);

  // Manifestos Sec-W6 / Sec-W7 / M-23 / W-125 / W-129 / W-133
  assert.match(manifest, /android:usesCleartextTraffic="false"/);
  assert.match(manifest, /android:allowBackup="false"/);
  assert.match(manifest, /android:fullBackupContent="false"/);
  assert.match(manifest, /android:dataExtractionRules="@xml\/data_extraction_rules"/);
  assert.match(manifest, /android:networkSecurityConfig="@xml\/network_security_config"/);
  assert.match(manifest, /android:enableOnBackInvokedCallback="true"/);
  assert.match(manifest, /firebase_messaging_auto_init_enabled[\s\S]*?android:value="false"/);
  assert.match(manifest, /OrquestradorFirebaseMessagingService/);
  assert.match(manifest, /com\.google\.firebase\.MESSAGING_EVENT/);
  assert.match(manifest, /android:autoVerify="true"/);
  assert.match(manifest, /android:pathPrefix="\/conversas\/nova"/);
  assert.match(manifest, /android\.intent\.action\.SEND/);
  assert.match(manifest, /android\.intent\.action\.SEND_MULTIPLE/);
  const esquemas = [...manifest.matchAll(/android:scheme="([^"]+)"/g)].map((m) => m[1]);
  assert.ok(esquemas.length > 0 && esquemas.every((s) => s === 'https'), 'AndroidManifest só pode declarar scheme https');

  // Sec-W7 e M-23
  assert.match(netSec, /cleartextTrafficPermitted="false"/);
  assert.match(netSec, /<certificates\s+src="system"\s*\/>/);
  assert.equal(/src="user"/i.test(netSec), false, 'network_security_config não pode confiar em CA de usuário');
  assert.match(dataRules, /<cloud-backup>/);
  assert.match(dataRules, /<device-transfer>/);
  assert.match(dataRules, /domain="sharedpref"/);
  assert.match(dataRules, /domain="database"/);

  // Gradle targetSdk 36 + firebase-messaging + falha de assinatura release
  assert.match(gradle, /targetSdk\s*=\s*36/);
  assert.match(gradle, /compileSdk\s*=\s*36/);
  assert.match(gradle, /firebase-messaging/);
  assert.match(gradle, /"WEBVIEW_DEBUG",\s*"false"/);
  assert.match(gradle, /GradleException/);

  // Achados #1, #2 e R2-1: registro antes de super.onCreate, instância única, b.setWebViewClient(...) e CookieHandler.setDefault(null)
  const idxSuper = mainActLimpo.indexOf('super.onCreate(savedInstanceState)');
  assert.ok(mainActLimpo.indexOf('registerPlugin(OrquestradorBridgePlugin::class.java)') > 0 && mainActLimpo.indexOf('registerPlugin(OrquestradorBridgePlugin::class.java)') < idxSuper);
  assert.ok(mainActLimpo.indexOf('registerPlugin(CapacitorHttpBloqueadoPlugin::class.java)') > 0 && mainActLimpo.indexOf('registerPlugin(CapacitorHttpBloqueadoPlugin::class.java)') < idxSuper);
  assert.ok(mainActLimpo.indexOf('registerPlugin(CapacitorCookiesBloqueadoPlugin::class.java)') > 0 && mainActLimpo.indexOf('registerPlugin(CapacitorCookiesBloqueadoPlugin::class.java)') < idxSuper);
  assert.equal(/OrquestradorBridgePlugin\s*\(\s*this\s*\)/.test(mainActLimpo), false);
  assert.match(mainActLimpo, /bridge\?\.getPlugin\("OrquestradorBridge"\)/);
  assert.match(bridgeKtLimpo, /override fun load\(\)/);
  assert.match(bridgeKtLimpo, /removeJavascriptInterface\("CapacitorCookiesAndroidInterface"\)/);
  assert.match(bridgeKtLimpo, /CookieHandler\.setDefault\(null\)/);
  assert.match(bridgeKtLimpo, /b\.setWebViewClient\(clienteEndurecido\)/);
  assert.equal(/webView\.webViewClient\s*=/.test(bridgeKtLimpo), false, 'R2-1: não atribuir diretamente a webView.webViewClient (usar b.setWebViewClient)');
  assert.match(bridgeKtLimpo, /WebViewCompat\.addWebMessageListener/);
  assert.equal(/addJavascriptInterface\s*\(/.test(mainActLimpo), false, 'Sec-W3: addJavascriptInterface proibido');
  assert.equal(/addJavascriptInterface\s*\(/.test(bridgeKtLimpo), false, 'Sec-W3: addJavascriptInterface proibido');
  assert.match(bridgeKtLimpo, /allowFileAccess\s*=\s*false/);
  assert.match(bridgeKtLimpo, /allowContentAccess\s*=\s*false/);
  assert.match(bridgeKtLimpo, /allowFileAccessFromFileURLs\s*=\s*false/);
  assert.match(bridgeKtLimpo, /allowUniversalAccessFromFileURLs\s*=\s*false/);
  assert.match(bridgeKtLimpo, /setWebContentsDebuggingEnabled\(BuildConfig\.WEBVIEW_DEBUG\)/);

  // Achado #3 e R2-8: BridgeWebViewClient, https://localhost, Range case-insensitive, CSP exata, refresh 401 e catch(IOException) -> 502
  assert.match(bridgeKtLimpo, /object\s*:\s*BridgeWebViewClient\(b\)/);
  assert.match(bridgeKtLimpo, /super\.shouldInterceptRequest\(view,\s*request\)/);
  assert.match(bridgeKtLimpo, /url\.scheme == "https" && url\.host == "localhost"/);
  assert.match(bridgeKtLimpo, /it\.key\.equals\("Range",\s*ignoreCase\s*=\s*true\)/);
  assert.match(bridgeKtLimpo, /catch\s*\(_:\s*IOException\)\s*\{\s*respostaErroMidia\(502,\s*"Bad Gateway"\)/);
  assert.ok(bridgeKt.includes(`CSP_CONTEUDO = "${cspConteudoCanonica}"`), 'Android CSP_CONTEUDO deve espelhar seguranca.rs');
  assert.ok(bridgeKt.includes(`CSP_PREVIA = "${cspPreviaCanonica}"`), 'Android CSP_PREVIA deve espelhar seguranca.rs');
  assert.match(bridgeKt, /"Referrer-Policy" to "no-referrer"/);
  assert.match(bridgeKt, /"Cross-Origin-Resource-Policy" to "same-origin"/);
  assert.match(bridgeKt, /"X-DNS-Prefetch-Control" to "off"/);
  assert.match(bridgeKt, /tentarRotacionarRefreshToken/);
  assert.match(bridgeKt, /\/api\/v1\/aparelhos\/renovar/);

  // Achado #4, #5, #6, #7: DPoP ath + P1363, Idempotency-Key, visto_ate_evento_id/origem_entrada, executorRede
  assert.match(bridgeKt, /MessageDigest\.getInstance\("SHA-256"\)/);
  assert.match(bridgeKt, /\.put\("ath",\s*ath\)/);
  assert.match(bridgeKt, /fun derParaIeeeP1363/);
  assert.match(bridgeKt, /Idempotency-Key/);
  assert.match(bridgeKt, /METODOS_HTTP_PERMITIDOS/);
  assert.match(bridgeKt, /ORIGENS_ENTRADA_PERMITIDAS/);
  assert.match(bridgeKt, /obj\.put\("visto_ate_evento_id",\s*vistoBruto\)/);
  assert.match(bridgeKt, /obj\.put\("origem_entrada",\s*origemBruta\)/);
  assert.match(bridgeKt, /executorRede\.execute/);

  // Achados #9 / R2-5 (Android FCM: NotificationChannel, sem https://localhost, ações Abrir/Negar distintas)
  assert.match(fcmKtLimpo, /FirebaseMessagingService/);
  assert.match(fcmKtLimpo, /remoteMessage\.notification != null/);
  assert.match(fcmKtLimpo, /CATEGORIAS_PERMITIDAS\s*=\s*setOf\("duvida",\s*"permissao",\s*"aviso",\s*"entrega",\s*"leitura"\)/);
  assert.match(fcmKtLimpo, /NotificationChannel\(/);
  assert.match(fcmKtLimpo, /nm\.createNotificationChannel\(canal\)/);
  assert.equal(/https:\/\/localhost/.test(fcmKtLimpo), false, 'R2-5: FCM nunca pode gerar PendingIntent com https://localhost');
  assert.match(fcmKtLimpo, /obterHostPareadoSeguro\(this\)/);
  assert.match(fcmKtLimpo, /ACTION_ABRIR_NOTIFICACAO/);
  assert.match(fcmKtLimpo, /ACTION_NEGAR_PERMISSAO/);
  assert.match(fcmKtLimpo, /pendingNegar/);
  assert.match(fcmKtLimpo, /VISIBILITY_PRIVATE/);
  assert.match(fcmKtLimpo, /setAuthenticationRequired\(true\)/);

  // Achados #10, #11, #13 e R2-7 (retainUntilConsumed = true, deduplicação Intent, BiometricPrompt API 26+, Voltar + Toast)
  assert.match(mainActLimpo, /if\s*\(intent === ultimoIntentProcessado\)\s*return/);
  assert.match(mainActLimpo, /ACTION_ABRIR_NOTIFICACAO/);
  assert.match(mainActLimpo, /ACTION_NEGAR_PERMISSAO/);
  assert.match(mainActLimpo, /uri\.encodedQuery/);
  assert.match(mainActLimpo, /uri\.encodedFragment/);
  assert.match(mainActLimpo, /Toast\.makeText/);
  assert.match(bridgeKtLimpo, /notifyListeners\(evento,\s*JSObject\.fromJSONObject\(dados\),\s*reterAteConsumido\)/);
  assert.match(bridgeKtLimpo, /emitirEventoJs\("push:abrir",\s*payload,\s*reterAteConsumido\s*=\s*true\)/);
  assert.match(bridgeKtLimpo, /emitirEventoJs\("share:recebido",[\s\S]*?reterAteConsumido\s*=\s*true\)/);
  assert.equal(/notificarToastDuploToqueSair[\s\S]{0,200}app:retomou/.test(bridgeKt), false);
  assert.match(bridgeKt, /setUserAuthenticationParameters/);
  assert.equal(/BIOMETRIC_STRONG\s*or\s*BiometricManager\.Authenticators\.DEVICE_CREDENTIAL/.test(bridgeKt), false);
  assert.match(bridgeKt, /CustomTabsIntent/);
  assert.match(bridgeKt, /EXTRA_IS_SENSITIVE/);
  assert.match(bridgeKt, /MediaStore\.Downloads/);
  assert.match(mainAct, /FLAG_SECURE/);
  assert.match(mainAct, /WindowInsetsCompat/);
  assert.match(mainAct, /onBackPressedDispatcher/);
});

test('iOS (R1-MOB-01..20, R2-2..R2-9, R3-1, R3-2): SPM, Info.plist, AppDelegate, BridgePlugin e NSE', () => {
  const segRust = ler('crates/servico/src/seguranca.rs');
  const cspConteudoCanonica = extrairConstanteRust(segRust, 'CSP_CONTEUDO');
  const cspPreviaCanonica = extrairConstanteRust(segRust, 'CSP_PREVIA');

  const pkgSwift = ler('mobile/ios/App/Package.swift');
  const plist = ler('mobile/ios/App/App/Info.plist');
  const entitlements = ler('mobile/ios/App/App/Orquestrador.entitlements');
  const privacy = ler('mobile/ios/App/App/PrivacyInfo.xcprivacy');
  const appDelegate = ler('mobile/ios/App/App/AppDelegate.swift');
  const bridgeSwift = ler('mobile/ios/App/App/OrquestradorBridgePlugin.swift');
  const nseSwift = ler('mobile/ios/App/NotificationServiceExtension/NotificationServiceExtension.swift');

  const bridgeSwiftLimpo = semComentarios(bridgeSwift);

  assert.match(pkgSwift, /capacitor-swift-pm\.git",\s*exact:\s*"8\.6\.0"/);
  assert.match(plist, /<key>NSAllowsArbitraryLoads<\/key>\s*<false\/>/);
  assert.equal(/<key>CFBundleURLTypes<\/key>/.test(plist), false, 'Sec-W6: zero esquema próprio em Info.plist');
  assert.match(entitlements, /com\.apple\.developer\.associated-domains/);
  assert.match(entitlements, /applinks:/);
  assert.match(privacy, /<key>NSPrivacyTracking<\/key>\s*<false\/>/);

  // R2-2 / R3-1: esquema same-origin "capacitor" (ZERO orq-midia://), conjunto ativo tarefasMidiaPendentes (ZERO tarefasEncerradas/tarefasDelegadas) e url.port == nil
  assert.equal(/orq-midia/i.test(bridgeSwiftLimpo), false, 'R2-2: esquema cross-origin orq-midia:// deve ser removido');
  assert.equal(/\btarefasEncerradas\b/.test(bridgeSwiftLimpo), false, 'R3-1: tarefasEncerradas não pode reter ObjectIdentifier encerrado');
  assert.equal(/\btarefasDelegadas\b/.test(bridgeSwiftLimpo), false, 'R3-1: tarefasDelegadas não pode reter ObjectIdentifier delegado');
  assert.match(bridgeSwiftLimpo, /private var tarefasMidiaPendentes: Set<ObjectIdentifier> = \[\]/);
  assert.match(bridgeSwiftLimpo, /tarefasMidiaPendentes\.insert\(caixa\.id\)/);
  assert.match(bridgeSwiftLimpo, /if tarefasMidiaPendentes\.remove\(taskId\) != nil/);
  assert.match(bridgeSwiftLimpo, /self\.tarefasMidiaPendentes\.remove\(caixa\.id\) != nil/);
  assert.match(bridgeSwiftLimpo, /url\.port == nil/);
  assert.match(bridgeSwiftLimpo, /origin\.port == 0/);
  assert.match(bridgeSwiftLimpo, /public static let esquemaLocal = "capacitor"/);
  assert.match(bridgeSwiftLimpo, /configuration\.urlSchemeHandler\(forURLScheme:\s*esquema\)/);
  assert.match(bridgeSwiftLimpo, /configEndurecida\.setURLSchemeHandler\(handler,\s*forURLScheme:\s*esquema\)/);
  assert.match(bridgeSwiftLimpo, /fallbackAssetHandler\?\.webView\(webView,\s*start:\s*urlSchemeTask\)/);
  assert.match(bridgeSwiftLimpo, /fallbackAssetHandler\?\.webView\(webView,\s*stop:\s*urlSchemeTask\)/);
  assert.match(bridgeSwiftLimpo, /willPerformHTTPRedirection[\s\S]*?completionHandler\(nil\)/);
  assert.match(bridgeSwiftLimpo, /public func webView\(_ webView: WKWebView, stop urlSchemeTask:[\s\S]*?tarefa\?\.cancel\(\)/);
  assert.ok(bridgeSwift.includes(`cspConteudo = "${cspConteudoCanonica}"`), 'iOS cspConteudo deve espelhar seguranca.rs');
  assert.ok(bridgeSwift.includes(`cspPrevia = "${cspPreviaCanonica}"`), 'iOS cspPrevia deve espelhar seguranca.rs');
  assert.match(bridgeSwift, /"Referrer-Policy": "no-referrer"/);
  assert.match(bridgeSwift, /"Cross-Origin-Resource-Policy": "same-origin"/);
  assert.match(bridgeSwift, /"X-DNS-Prefetch-Control": "off"/);
  assert.match(bridgeSwift, /tentarRotacionarRefreshToken/);

  // R3-2: Swift 6 strict concurrency — OrquestradorBridgePlugin nonisolated (sem WKScriptMessageHandlerWithReply),
  // wrapper @MainActor OrquestradorCanalScriptHandler, @MainActor em mundoConteudoPonte e despacharMetodo com Data Sendable
  assert.match(bridgeSwiftLimpo, /public class OrquestradorBridgePlugin:\s*CAPPlugin,\s*CAPBridgedPlugin,\s*@unchecked Sendable/);
  assert.equal(/class OrquestradorBridgePlugin:[^{]*WKScriptMessageHandlerWithReply/.test(bridgeSwiftLimpo), false, 'R3-2: OrquestradorBridgePlugin não pode conformar diretamente a WKScriptMessageHandlerWithReply');
  assert.match(bridgeSwiftLimpo, /@MainActor\s*private final class OrquestradorCanalScriptHandler:\s*NSObject,\s*WKScriptMessageHandlerWithReply/);
  assert.match(bridgeSwiftLimpo, /@MainActor\s+public static let mundoConteudoPonte\s*=\s*WKContentWorld\.world/);
  assert.match(bridgeSwiftLimpo, /internal func despacharMetodo\(metodo:\s*String,\s*argsData:\s*Data\)\s*async\s*->\s*\(Data\?,\s*String\?\)/);
  assert.match(bridgeSwiftLimpo, /await ponte\.despacharMetodo\(metodo:\s*metodo,\s*argsData:\s*argsData\)/);
  assert.match(bridgeSwiftLimpo, /await self\.despacharMetodo\(metodo:\s*metodo,\s*argsData:\s*argsData\)/);

  // R4-1: todas as chamadas a JSONSerialization.data(withJSONObject: são precedidas por JSONSerialization.isValidJSONObject(
  const ocorrenciasJsonData = [...bridgeSwiftLimpo.matchAll(/JSONSerialization\.data\(withJSONObject:/g)];
  assert.ok(ocorrenciasJsonData.length >= 1, 'esperava serialização JSON via serializarJsonSeguro em OrquestradorBridgePlugin.swift');
  for (const m of ocorrenciasJsonData) {
    const janelaAnterior = bridgeSwiftLimpo.slice(Math.max(0, m.index - 200), m.index);
    assert.match(
      janelaAnterior,
      /JSONSerialization\.isValidJSONObject\(/,
      'R4-1: toda chamada a JSONSerialization.data(withJSONObject: deve ser precedida por JSONSerialization.isValidJSONObject('
    );
  }
  assert.match(bridgeSwiftLimpo, /guard JSONSerialization\.isValidJSONObject\(argsObj\)[\s\S]*?"payload_invalido"/);
  assert.match(bridgeSwiftLimpo, /guard JSONSerialization\.isValidJSONObject\(corpoSeguro\)[\s\S]*?"corpo_invalido"/);
  assert.match(bridgeSwiftLimpo, /guard JSONSerialization\.isValidJSONObject\(objetoJson\)[\s\S]*?"resposta_invalida"/);
  assert.match(bridgeSwiftLimpo, /guard let resp = HTTPURLResponse\(url: reqUrl,[\s\S]*?else\s*\{\s*self\.responderErroSeAtiva\(caixa:\s*caixa,\s*status:\s*502\)/);

  // R2-3 e R2-4: OrquestradorWebViewDelegateProxy (WKUIDelegate prompt + encaminhamento completo WKNavigationDelegate) + load() síncrono + ponte WKContentWorld
  assert.match(bridgeSwiftLimpo, /class OrquestradorWebViewDelegateProxy:\s*NSObject,\s*WKNavigationDelegate,\s*WKUIDelegate/);
  assert.match(bridgeSwiftLimpo, /runJavaScriptTextInputPanelWithPrompt[\s\S]*?promptTentaAcessarPluginBloqueado\(prompt\)/);
  assert.match(bridgeSwiftLimpo, /webView\.uiDelegate = proxy/);
  assert.match(bridgeSwiftLimpo, /webView\.navigationDelegate = proxy/);
  assert.match(bridgeSwiftLimpo, /navigationDelegateOriginal\?\.webView\?\(webView,\s*didStartProvisionalNavigation:\s*navigation\)/);
  assert.match(bridgeSwiftLimpo, /navigationDelegateOriginal\?\.webView\?\(webView,\s*didFinish:\s*navigation\)/);
  assert.match(bridgeSwiftLimpo, /navigationDelegateOriginal\?\.webViewWebContentProcessDidTerminate\?\(webView\)/);
  assert.match(bridgeSwiftLimpo, /requestMediaCapturePermissionFor/);
  assert.match(bridgeSwiftLimpo, /override func load\(\)[\s\S]*?MainActor\.assumeIsolated/);
  assert.match(bridgeSwiftLimpo, /pontePlugin\.garantirEndurecimentoSincrono\(\)/);
  assert.equal(/__orqCanalIsolado/.test(bridgeSwiftLimpo), false, 'R2-4: remover objeto órfão __orqCanalIsolado');
  assert.match(bridgeSwiftLimpo, /orq:ponte:req/);
  assert.match(bridgeSwiftLimpo, /orq:ponte:resp/);
  assert.match(bridgeSwiftLimpo, /evaluateJavaScript\(script,\s*in:\s*nil,\s*in:\s*Self\.mundoConteudoPonte/);

  // R2-7 (retainUntilConsumed: true), R2-8 (P1363 64B em confirmarNivel3), R2-9 (@preconcurrency + @MainActor)
  assert.match(bridgeSwiftLimpo, /@preconcurrency import Capacitor/);
  assert.match(semComentarios(appDelegate), /@preconcurrency import Capacitor/);
  assert.match(bridgeSwiftLimpo, /@MainActor\s*public final class OrquestradorMidiaSchemeHandler/);
  // R2-8 (Nível 3 em P1363) saiu do iOS: o Nível 3 do iPhone é só pela Passkey; o Android segue em P1363.
  assert.match(bridgeSwiftLimpo, /Nivel3Contrato\.respostaSoPasskey\(\)/);
  assert.match(bridgeSwiftLimpo, /notifyListeners\("push:abrir",\s*data:\s*\["rota_destino":\s*rotaSegura\],\s*retainUntilConsumed:\s*true\)/);
  assert.match(bridgeSwiftLimpo, /notifyListeners\("share:recebido",[\s\S]*?retainUntilConsumed:\s*true\)/);

  // Achados #4, #5, #6, #8, #10, #11, #13
  assert.match(bridgeSwift, /payloadObj\["ath"\] = b64url\(Data\(digest\)\)/);
  assert.match(bridgeSwift, /reqPush\.setValue\(assinarProvaDpop\(htm: "DELETE"/);
  assert.match(bridgeSwift, /reqSair\.setValue\(assinarProvaDpop\(htm: "POST"/);
  assert.match(bridgeSwift, /UrlGuardaIOS\.validarDesafioId\(desafioId\)/);
  assert.match(bridgeSwift, /UrlGuardaIOS\.validarSlugApp\(slug\)/);
  assert.match(bridgeSwift, /Idempotency-Key/);
  assert.match(bridgeSwift, /UrlGuardaIOS\.validarUrlPermitida\(urlLancadorStr,\s*hostsPermitidos:\s*\[host\]\)/);
  assert.match(bridgeSwift, /corpoDict\["visto_ate_evento_id"\] = vistoValidado/);
  assert.match(bridgeSwift, /corpoDict\["origem_entrada"\] = origemValidada/);
  assert.match(bridgeSwift, /guard let textoVisto = brutoVisto as\? String/);
  assert.match(appDelegate, /continue userActivity: NSUserActivity/);
  assert.match(appDelegate, /receberUniversalLink\(userActivity\)/);
  assert.match(bridgeSwift, /func processarUniversalLink\(_ userActivity: NSUserActivity\)/);
  assert.equal(/kSecUseAuthenticationContext|LAContext/.test(bridgeSwift), false, '#1626: sem biometria no Nível 3 do iOS');
  assert.match(bridgeSwift, /WKUserScript\(/);
  assert.match(bridgeSwift, /@objc public func invocar\(_ call: CAPPluginCall\)/);
  assert.match(bridgeSwift, /Task \{ @MainActor \[weak self\] in/);
  assert.match(bridgeSwift, /WKContentWorld\.world/);
  assert.match(bridgeSwift, /message\.frameInfo\.isMainFrame/);
  assert.match(bridgeSwift, /message\.frameInfo\.securityOrigin/);
  assert.match(bridgeSwift, /webView\.isInspectable\s*=\s*false/);
  assert.match(bridgeSwift, /allowFileAccessFromFileURLs/);
  assert.match(bridgeSwift, /allowUniversalAccessFromFileURLs/);
  assert.match(bridgeSwift, /kSecAttrAccessibleWhenUnlockedThisDeviceOnly/);
  assert.match(bridgeSwift, /SFSafariViewController/);
  assert.match(bridgeSwift, /UIScreen\.main\.isCaptured/);
  assert.match(bridgeSwift, /\.localOnly:\s*true/);
  assert.match(bridgeSwift, /\.expirationDate/);
  assert.match(bridgeSwift, /FileProtectionType\.complete/);
  assert.match(bridgeSwift, /isExcludedFromBackup\s*=\s*true/);
  assert.match(bridgeSwift, /\.authenticationRequired/);
  assert.match(bridgeSwift, /hiddenPreviewsBodyPlaceholder:\s*"Pendência nova no \\\(Self\.nomeProduto\)"/);
  assert.match(bridgeSwift, /kSecAttrService as String:\s*Self\.servicoKeychainAvisos/);
  assert.match(bridgeSwift, /kSecAttrAccessGroup as String:\s*Self\.accessGroupKeychain/);

  // Achado #9: NSE inclui "entrega", usa kSecAttrAccessGroup, valida rota_destino, define categoryIdentifier
  assert.match(nseSwift, /UNNotificationServiceExtension/);
  assert.match(nseSwift, /categoriasPermitidas: Set<String> = \[\s*"duvida",\s*"permissao",\s*"aviso",\s*"entrega"\s*\]/);
  assert.match(nseSwift, /kSecAttrAccessGroup as String:\s*accessGroupKeychain/);
  assert.match(nseSwift, /kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly/);
  assert.match(nseSwift, /copia\.categoryIdentifier = "ORQ_PENDENCIA"/);
  assert.match(nseSwift, /validarRotaDestinoSegura/);
  assert.match(nseSwift, /\/api\/v1\/avisos\/\\\(ref\)/);
  assert.match(nseSwift, /textoNeutroPadrao = "Pendência nova no \\\(nomeProduto\)"/);
});

test('Sec-W6 / CM-44 / CM-45 / achado #15: well-known e workflows CI com npm ci, cap sync e host_instalacao em entitlements', () => {
  const aasa = JSON.parse(ler('mobile/well-known/apple-app-site-association.exemplo.json'));
  const assetlinks = JSON.parse(ler('mobile/well-known/assetlinks.json.exemplo'));
  const ciIos = ler('mobile/ci/mobile-ios-testflight.yml');
  const ciAndroid = ler('mobile/ci/mobile-android-play.yml');

  const comps = aasa.applinks.details[0].components.map((c) => c['/']);
  assert.ok(comps.includes('/conversas/nova'), 'Sec-W6: AASA deve incluir /conversas/nova');
  assert.equal(assetlinks[0].target.package_name, 'com.orquestrador.mobile');

  assert.match(ciIos, /runs-on:\s*macos-26/);
  assert.match(ciIos, /cron:/);
  assert.match(ciIos, /TestFlight/i);
  assert.match(ciIos, /npm ci --ignore-scripts/);
  assert.match(ciIos, /npx cap sync ios/);
  assert.match(ciIos, /Orquestrador\.entitlements/);
  assert.match(ciIos, /applinks:\$\{HOST_INSTALACAO\}/);
  assert.match(ciIos, /exit 1/);
  assert.match(ciIos, /codesign --verify/);

  assert.match(ciAndroid, /platforms;android-36/);
  assert.match(ciAndroid, /npm ci --ignore-scripts/);
  assert.match(ciAndroid, /npx cap sync android/);
  assert.match(ciAndroid, /track:\s*internal/);
  assert.match(ciAndroid, /exit 1/);
  assert.match(ciAndroid, /jarsigner -verify/);
  assert.match(ciAndroid, /android:targetSdkVersion="36"/);

  // Artefatos nativos auxiliares e paridade X-Nucleo-Acao
  assert.equal(existsSync(resolve(RAIZ, 'mobile/ios/App/ExportOptions.plist')), true);
  assert.equal(existsSync(resolve(RAIZ, 'mobile/android/app/proguard-rules.pro')), true);
  assert.equal(existsSync(resolve(RAIZ, 'mobile/android/app/src/main/res/values/styles.xml')), true);
  const bridgeSwift = ler('mobile/ios/App/App/OrquestradorBridgePlugin.swift');
  const ocorrenciasAcaoSwift = [...bridgeSwift.matchAll(/forHTTPHeaderField:\s*"X-Nucleo-Acao"/g)];
  assert.ok(ocorrenciasAcaoSwift.length >= 4, 'iOS deve enviar X-Nucleo-Acao: 1 em api.chamar, abrirAppIsolado e sair');

  // Workflows raiz expostos em .github/workflows/
  const wfAndroid = ler('.github/workflows/mobile-android.yml');
  const wfIos = ler('.github/workflows/mobile-ios.yml');
  for (const modo of ['apk_debug', 'apk_release_unsigned', 'aab_play_internal']) {
    assert.ok(wfAndroid.includes(modo), `mobile-android.yml deve suportar modo ${modo}`);
  }
  assert.match(wfAndroid, /mobile-v\*/);
  assert.match(wfAndroid, /upload-artifact@/);
  assert.match(wfAndroid, /ORQ_ANDROID_ALLOW_UNSIGNED_APK/);
  assert.match(wfAndroid, /r0adkll\/upload-google-play@v1/);

  for (const modo of ['verificacao_sem_upload', 'ipa_assinado_sem_upload', 'testflight_internal']) {
    assert.ok(wfIos.includes(modo), `mobile-ios.yml deve suportar modo ${modo}`);
  }
  assert.match(wfIos, /mobile-v\*/);
  assert.match(wfIos, /upload-artifact@/);
  assert.match(wfIos, /CODE_SIGNING_ALLOWED=NO/);
  assert.match(wfIos, /xcrun altool --upload-app/);
});

test('P10 / P14 / higiene: zero violações de REGRAS_HIGIENE e zero domínios privados em mobile/ e mobile-testes/', () => {
  const todos = [...listarTodos('mobile'), ...listarTodos('mobile-testes')];
  assert.ok(todos.length >= 21, 'esperava todos os arquivos da casca mobile (incl. package-lock.json) e testes');

  const dominiosPrivados = /\b(?:dominio-interno-removido)\b/i;

  for (const rel of todos) {
    const conteudo = ler(rel);
    if (rel !== 'mobile-testes/auditoria-nativa-e-ci.test.mjs') {
      assert.equal(dominiosPrivados.test(conteudo), false, `domínio privado da casa em ${rel}`);
    }
    for (const regra of REGRAS_HIGIENE) {
      assert.equal(
        regra.re.test(conteudo),
        false,
        `violação ${regra.id} (${regra.descricao}) em ${rel}`
      );
    }
  }
});

test('#3613: nome visível CorpPane numa constante por plataforma (Android, iOS, Capacitor), igual ao PRODUTO da web', () => {
  const web = ler('crates/servico/web/ativos/js/util.js').match(/export const PRODUTO = '([^']+)';/);
  assert.ok(web, 'PRODUTO em util.js');
  const nome = web[1];
  assert.equal(nome, 'CorpPane');
  // Android: rótulo do app por @string/app_name, e NOME_PRODUTO no Kotlin com o mesmo valor
  const strings = ler('mobile/android/app/src/main/res/values/strings.xml');
  assert.match(strings, new RegExp(`<string name="app_name">${nome}</string>`));
  const manifest = ler('mobile/android/app/src/main/AndroidManifest.xml');
  assert.match(manifest, /android:label="@string\/app_name"/);
  const fcm = semComentarios(ler('mobile/android/app/src/main/java/com/orquestrador/mobile/OrquestradorFirebaseMessagingService.kt'));
  assert.match(fcm, new RegExp(`const val NOME_PRODUTO = "${nome}"`));
  const plugKt = semComentarios(ler('mobile/android/app/src/main/java/com/orquestrador/mobile/OrquestradorBridgePlugin.kt'));
  // iOS: CFBundleDisplayName, textos de permissão e as duas constantes (app e extensão de notificação)
  const plist = ler('mobile/ios/App/App/Info.plist');
  assert.match(plist, new RegExp(`<key>CFBundleDisplayName</key>\\s*<string>${nome}</string>`));
  for (const k of ['NSMicrophoneUsageDescription', 'NSCameraUsageDescription', 'NSFaceIDUsageDescription']) {
    assert.match(plist, new RegExp(`<key>${k}</key>\\s*<string>O ${nome} usa `), k);
  }
  const plugSwift = semComentarios(ler('mobile/ios/App/App/OrquestradorBridgePlugin.swift'));
  const nse = semComentarios(ler('mobile/ios/App/NotificationServiceExtension/NotificationServiceExtension.swift'));
  assert.match(plugSwift, new RegExp(`public static let nomeProduto = "${nome}"`));
  assert.match(nse, new RegExp(`private static let nomeProduto = "${nome}"`));
  assert.match(nse, /copia\.title = Self\.nomeProduto/);
  // Capacitor e página offline
  assert.equal(JSON.parse(ler('mobile/capacitor.config.json')).appName, nome);
  const offline = ler('mobile/ponte/offline.html');
  assert.match(offline, new RegExp(`<title>${nome} · Sem conexão</title>`));
  assert.match(offline, new RegExp(`<span class="marca-nome">${nome}</span>`));
  // Nenhum texto visível com o nome antigo; identificadores (OrquestradorBridge, com.orquestrador.*) seguem
  for (const [rel, src] of [['fcm', fcm], ['plugKt', plugKt], ['plugSwift', plugSwift], ['nse', nse]]) {
    assert.doesNotMatch(src, /"[^"\n]*\bOrquestrador\b[^"\n]*"/, `texto com Orquestrador em ${rel}`);
  }
  assert.doesNotMatch(plist + offline + manifest.replace(/com\.orquestrador\.mobile\.Orquestrador\w+/g, ''), /\bOrquestrador\b/);
  // Identificadores técnicos intactos
  assert.equal(JSON.parse(ler('mobile/capacitor.config.json')).appId, 'com.orquestrador.mobile');
  assert.match(plugSwift, /public let jsName = "OrquestradorBridge"/);
});
