# CorpPane Mobile — Casca Capacitor 8 (`mobile/`)

Casca nativa iOS e Android do **CorpPane** construída sobre **Capacitor 8 (`8.6.x`)** com ativos web empacotados localmente (`webDir: "www"`, zero `server.url`), ponte cliente canônica `window.orquestradorNativo` (`<= 3 KiB` gzip), endurecimento `Sec-W1..Sec-W10` e testes 100% em Node 22 padrão (`mobile-testes/`). Para uso diário no celular hoje, o **Portal Web / PWA** do CorpPane já entrega a interface completa no navegador.

## Estrutura

- `capacitor.config.json` e `package.json`: configuração Capacitor `8.6.0` com `webDir: "www"`, sem `server.url`, `CapacitorHttp`/`CapacitorCookies` desabilitados, `SystemBars` (`targetSdk 36`), iOS SPM + Xcode 26.
- `ponte/nativo-contrato.mjs`: ponte cliente canônica `window.orquestradorNativo` (`versao_ponte: 1`, `Object.freeze`, `<= 3 KiB` gzip, Trusted Types `nucleo`, zero token em JS, cursor `g1:<n>`, `visto_ate_evento_id` apenas repassado do renderizador, `confirmarNivel3({ desafio_id })` sem texto vindo do JS, allowlist `/api/v1/*` e `/api/orq/*`).
- `ponte/url-guarda.mjs`: validador estrutural `Sec-W2` / `CM-41.2` (parser `URL` + normalização IDN/Punycode, zero `startsWith`/`hasPrefix`, bloqueando todos os 13 vetores maliciosos e os 24 parâmetros proibidos `CM-18`).
- `ponte/fila-offline.mjs`: motor da fila offline `CM-31` (`F-1..F-8`) com trava FIFO por conversa (`F-6`), preservação de `Idempotency-Key` (`F-2`), vencimento pelo relógio do servidor (`F-3`/`F-8`) e `origem_entrada: 'fila_offline'` (`F-7`).
- `ponte/offline.html`: tela offline própria embarcada (`W-135`) respeitando `CSP_WEB` + Trusted Types `nucleo`.
- `scripts/empacotar-web.mjs`: empacotador determinístico que copia `crates/servico/web/` para `mobile/www/` (gitignorado), espelha `CSP_WEB` + Trusted Types `nucleo`, reprova qualquer sink proibido (`CM-49`) ou `server.url`, valida os orçamentos `C-33` (`<= 150 KiB` inicial, `<= 3 KiB` `nativo.js`, `<= 60 KiB` lazy — inclusive em `--checar`) e gera `versao_ativos.json` com SHA-256.
- `android/`: manifestos endurecidos (`AndroidManifest.xml`, `network_security_config.xml`, `data_extraction_rules.xml`, `build.gradle` `targetSdk 36`) + `MainActivity.kt`, `OrquestradorBridgePlugin.kt` (incluindo overrides fail-closed de `CapacitorHttp`/`CapacitorCookies`) e `OrquestradorFirebaseMessagingService.kt` (FCM *data-only*).
- `ios/`: `Package.swift` (SPM, Xcode 26), `Info.plist`, `Orquestrador.entitlements`, `PrivacyInfo.xcprivacy`, `AppDelegate.swift`, `OrquestradorBridgePlugin.swift` (`OrquestradorBridgeViewController`, overrides fail-closed de `CapacitorHttp`/`CapacitorCookies`, `OrquestradorMidiaSchemeHandler` na mesma origem `capacitor://localhost` envolvendo `WebViewAssetHandler`, `OrquestradorWebViewDelegateProxy` preservando `WebViewDelegationHandler` e fechando `CapacitorCookies` via `prompt`) e `NotificationServiceExtension.swift`.
- `well-known/`: modelos de `apple-app-site-association` e `assetlinks.json` incluindo `/conversas/nova` (`Sec-W6`).
- `ci/`: workflows `mobile-ios-testflight.yml` (`macos-26`, renovação `<= 75 dias`, TestFlight Internal) e `mobile-android-play.yml` (`targetSdk 36`, Google Play Internal Testing), ambos falhando automaticamente sem assinatura (`CM-44.2`).

## Mapa de rastreabilidade normativa (`W-120..W-135`, `Sec-W1..Sec-W10`, `CM-36..CM-46`)

| Requisito | Onde está garantido |
|---|---|
| `W-120`, `Sec-W4`, `CM-40.2` | `capacitor.config.json` (`webDir: "www"`, sem `server.url`), `scripts/empacotar-web.mjs` (`CSP_WEB` + `versao_ativos.json` + orçamentos `C-33`) |
| `W-121`, `Sec-W1`, `Sec-W2`, `CM-41`, `M-13` | `ponte/url-guarda.mjs`, `UrlGuardaAndroid` (`MainActivity.kt` / `OrquestradorBridgePlugin.kt`, Custom Tabs), `UrlGuardaIOS` (`OrquestradorBridgePlugin.swift`, `SFSafariViewController`) |
| `W-122`, `Sec-W3`, `Sec-W5`, `CM-40.4`, `CM-42`, `M-12` | `ponte/nativo-contrato.mjs` (`<= 3 KiB` gzip, `Object.freeze`, zero token, Trusted Types `nucleo`), `WebViewCompat.addWebMessageListener` + remoção de `CapacitorCookiesAndroidInterface` antes de `super.onCreate` (Android), `WKContentWorld` + `frameInfo.isMainFrame && securityOrigin` (iOS), allowlist recusando `CapacitorHttp`/`CapacitorCookies` |
| `W-125`, `M-16`, `CM-24`, `CM-25.2`, `CM-27` | `AndroidManifest.xml` (`firebase_messaging_auto_init_enabled=false`), `OrquestradorBridgePlugin.kt` (`VISIBILITY_PRIVATE`, `publicVersion` neutra, `setAuthenticationRequired(true)`), `NotificationServiceExtension.swift` (`{ref, cat}` neutro + token `avisos:ler` em `AfterFirstUnlockThisDeviceOnly`), `.authenticationRequired` nas categorias iOS |
| `W-126`, `W-127`, `CM-27` | `confirmarNivel3({ desafio_id })` buscando resumo oficial em `GET /api/v1/auth/nivel3/desafios/{id}` com `BiometricPrompt` StrongBox/Keystore (Android) e Secure Enclave `.userPresence` (iOS), sem texto do JS |
| `W-129`, `Sec-W6`, `CM-43.1` | `AndroidManifest.xml` (`autoVerify="true"` HTTPS + `ACTION_SEND`/`ACTION_SEND_MULTIPLE` sem auto-envio), `Info.plist` (zero `CFBundleURLTypes`), `Orquestrador.entitlements`, `well-known/` com `/conversas/nova` |
| `W-130.1`, `CM-36.2` | `shouldInterceptRequest` (Android) e `OrquestradorMidiaSchemeHandler` (`WKURLSchemeHandler`, iOS) aceitando apenas `GET`/`HEAD` na allowlist de mídia/PDF/prévia, preservando `Range`/`206`/`416`/ETag forte/`CSP_CONTEUDO`/`CSP_PREVIA` |
| `W-131`, `W-133`, `CM-46` | `capacitor.config.json` (`SystemBars`), `build.gradle` (`targetSdk 36`), `MainActivity.kt` (`WindowInsetsCompat` + `OnBackPressedDispatcher` 4 níveis) |
| `W-134`, `CM-37`, `M-23` | `Keystore`/`StrongBox` + `EncryptedSharedPreferences` + `allowBackup="false"` + `data_extraction_rules.xml` (Android); Keychain `WhenUnlockedThisDeviceOnly` + `NSFileProtectionComplete` + `isExcludedFromBackup = true` (iOS) |
| `W-135` | `ponte/offline.html`, `sincronizarDelta` com cursor versionado `g1:<n>` e `visto_ate_evento_id` exclusivamente vindo do renderizador |
| `Sec-W7`, `Sec-W8`, `Sec-W9`, `CM-43.2`, `CM-43.3`, `CM-44`, `CM-45`, `M-24` | `network_security_config.xml` (somente CA do sistema), `webContentsDebuggingEnabled=false` / `isInspectable=false`, `FLAG_SECURE` + `EXTRA_IS_SENSITIVE`, cobertura app switcher + `UIScreen.isCaptured` + `UIPasteboard localOnly <= 120s`, `allowFileAccess=false`/`allowContentAccess=false`/`allowFileAccessFromFileURLs=false`, workflows `ci/` falhando sem assinatura |

## Comandos locais (Node 22, zero dependência externa)

Empacotar a UI local em `mobile/www/` (ou em diretório temporário) e auditar CSP/orçamento:

```bash
node mobile/scripts/empacotar-web.mjs --destino /tmp/orq-mobile-www
```

Executar toda a suíte de testes da casca mobile e o portão P10/P14:

```bash
node --test mobile-testes/*.test.mjs
node scripts/gate-p10.mjs --json
```

> Nota: `mobile/www/` é artefato gerado e permanece em `mobile/.gitignore`. Para compilar o binário final em ambiente com SDK Android 36 / Xcode 26, instale as dependências de `mobile/package.json` no runner de build (nunca comite `node_modules/` nem segredos de assinatura).
