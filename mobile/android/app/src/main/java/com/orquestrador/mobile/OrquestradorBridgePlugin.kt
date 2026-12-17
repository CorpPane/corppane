package com.orquestrador.mobile

import android.app.Notification
import android.app.PendingIntent
import android.content.ClipData
import android.content.ClipDescription
import android.content.ClipboardManager
import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.PersistableBundle
import android.provider.MediaStore
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebSettings
import android.webkit.WebView
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.browser.customtabs.CustomTabsIntent
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey
import androidx.webkit.JavaScriptReplyProxy
import androidx.webkit.WebMessageCompat
import androidx.webkit.WebViewCompat
import androidx.webkit.WebViewFeature
import com.getcapacitor.BridgeWebViewClient
import com.getcapacitor.JSObject
import com.getcapacitor.Plugin
import com.getcapacitor.PluginCall
import com.getcapacitor.PluginMethod
import com.getcapacitor.annotation.CapacitorPlugin
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.net.CookieHandler
import java.net.HttpURLConnection
import java.net.IDN
import java.net.URI
import java.net.URL
import java.net.URLDecoder
import java.nio.charset.StandardCharsets
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.MessageDigest
import java.security.PrivateKey
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import java.util.Locale
import java.util.UUID
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Validador estrutural de URL e rotas para Android (Sec-W2 / CM-41.2 / CM-18).
 * Usa java.net.URI + IDN.toASCII + análise lexical de autoridade, sem uso de prefixos sobre strings cruas.
 */
object UrlGuardaAndroid {
    data class ResultadoUrl(
        val permitida: Boolean,
        val urlNormalizada: String? = null,
        val host: String? = null,
        val motivo: String? = null
    )

    private val ESQUEMAS_PERIGOSOS = setOf(
        "javascript", "data", "blob", "file", "intent", "vbscript", "about"
    )

    private val PARAMETROS_PROIBIDOS = setOf(
        "token", "access_token", "bearer", "auth", "authorization", "key", "secret",
        "senha", "password", "ticket", "bilhete", "refresh_token", "id_token", "jwt",
        "api_key", "apikey", "codigo_pareamento", "device_token", "orq_at", "orq_rt",
        "session", "motor_sessao", "motor_web", "__host-motor_web"
    )

    private val RE_ESQUEMA_AUTORIDADE = Regex("^([A-Za-z][A-Za-z0-9+.-]*):\\/\\/([^\\/?#]*)")
    private val RE_HOST_ASCII = Regex("^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*$")
    private val RE_PORTA_EXPLICITA = Regex(":([0-9]*)$")
    private val RE_ROTA_PERMITIDA = Regex("^\\/api\\/(?:v1|orq)\\/[\\x21-\\x7e]{1,2000}$")
    // CM-34.5 / CM-36.2 (Achado #17): mídia exige >= 128 bits (>= 22 chars base64url)
    private val RE_ROTA_MIDIA = Regex("^\\/api\\/v1\\/(?:areas\\/[A-Za-z0-9._-]{1,64}\\/arquivos\\/(?:conteudo|previa|miniatura|pdf\\/pagina\\/[1-9][0-9]{0,4})|midias\\/[A-Za-z0-9_-]{22,128}(?:\\/miniatura)?)$")
    private val RE_DEEP_LINK = Regex("^\\/(?:conversas\\/nova|orq\\/(?:caixa|por-ti|conversas|equipe|agenda|subir)|mesa|caixa|por-ti|conversas)(?:\\/[A-Za-z0-9._-]{1,128})?$")
    private val RE_DOT_SEGMENT = Regex("(^|\\/)(?:\\.{1,2}|%2e(?:\\.|%2e)?|\\.%2e)(\\/|$)", RegexOption.IGNORE_CASE)
    private val RE_CONTROLE = Regex("[\\x00-\\x20\\x7f\\\\]")
    private val RE_NAO_ASCII = Regex("[^\\x21-\\x7e]")
    private val RE_CURSOR = Regex("^g1:[0-9]+$")
    private val RE_IP_NUMERICO = Regex(".*\\.[0-9]+$")

    fun validarCursorVersionado(valor: String?): Boolean = valor != null && RE_CURSOR.matches(valor)

    fun validarUrlPermitida(cru: String, hostsPermitidos: Set<String>, portaEsperada: Int = -1): ResultadoUrl {
        if (cru.isEmpty() || cru.length > 2048 || RE_CONTROLE.containsMatchIn(cru)) {
            return ResultadoUrl(false, motivo = "url_invalida")
        }
        val uri = try {
            URI(cru)
        } catch (_: Exception) {
            return ResultadoUrl(false, motivo = "url_malformada")
        }
        val esquema = uri.scheme?.lowercase(Locale.ROOT) ?: return ResultadoUrl(false, motivo = "esquema_ausente")
        if (esquema == "http") return ResultadoUrl(false, motivo = "esquema_http_proibido")
        if (esquema in ESQUEMAS_PERIGOSOS) return ResultadoUrl(false, motivo = "esquema_perigoso")
        if (esquema != "https") return ResultadoUrl(false, motivo = "esquema_proprio_proibido")

        val match = RE_ESQUEMA_AUTORIDADE.find(cru) ?: return ResultadoUrl(false, motivo = "autoridade_ausente")
        val esquemaBruto = match.groupValues[1]
        val autoridadeBruta = match.groupValues[2]

        if (esquemaBruto != "https" || autoridadeBruta.any { it in 'A'..'Z' }) {
            return ResultadoUrl(false, motivo = "maiusculas_fora_normalizacao")
        }
        if (autoridadeBruta.contains('%')) return ResultadoUrl(false, motivo = "percent_encoding_autoridade")
        if (autoridadeBruta.contains('@') || uri.rawUserInfo != null) {
            return ResultadoUrl(false, motivo = "userinfo_proibido")
        }
        if (RE_NAO_ASCII.containsMatchIn(autoridadeBruta)) {
            return ResultadoUrl(false, motivo = "homografo_idn")
        }
        // Achado #14: rejeita dois-pontos com porta vazia (ex.: https://nucleo.exemplo:/) ou porta inesperada
        if (autoridadeBruta.contains(':')) {
            val mPorta = RE_PORTA_EXPLICITA.find(autoridadeBruta)
            if (mPorta == null || mPorta.groupValues[1].isEmpty() || portaEsperada == -1) {
                return ResultadoUrl(false, motivo = "porta_nao_permitida")
            }
        }
        if (uri.port != portaEsperada) {
            return ResultadoUrl(false, motivo = "porta_nao_permitida")
        }

        val hostBruto = autoridadeBruta.substringBefore(':')
        val hostAscii = try {
            IDN.toASCII(hostBruto, IDN.USE_STD3_ASCII_RULES)
        } catch (_: Exception) {
            return ResultadoUrl(false, motivo = "host_invalido")
        }
        if (hostAscii != hostBruto || !RE_HOST_ASCII.matches(hostAscii) || uri.host != hostAscii) {
            return ResultadoUrl(false, motivo = "host_invalido")
        }
        if (hostAscii !in hostsPermitidos) {
            val puny = hostAscii.split('.').any { it.regionMatches(0, "xn--", 0, 4, ignoreCase = true) }
            return ResultadoUrl(false, motivo = if (puny) "homografo_idn" else "host_nao_permitido")
        }
        return ResultadoUrl(true, urlNormalizada = uri.toASCIIString(), host = hostAscii)
    }

    fun validarUrlExterna(cru: String): ResultadoUrl {
        val base = validarUrlPermitida(cru, extrairHostParaExterno(cru))
        if (!base.permitida) return base
        val host = base.host ?: return ResultadoUrl(false, motivo = "host_invalido")
        val puny = host.split('.').any { it.regionMatches(0, "xn--", 0, 4, ignoreCase = true) }
        if (puny) return ResultadoUrl(false, motivo = "homografo_idn")
        // Achado #14: bloqueia localhost, *.localhost e literais IPv4 numéricos (ex.: 127.0.0.1)
        if (!host.contains('.') || host == "localhost" || host.endsWith(".localhost") || RE_IP_NUMERICO.matches(host)) {
            return ResultadoUrl(false, motivo = "host_local_proibido")
        }
        return base
    }

    private fun extrairHostParaExterno(cru: String): Set<String> {
        val m = RE_ESQUEMA_AUTORIDADE.find(cru) ?: return emptySet()
        val autoridade = m.groupValues[2]
        if (autoridade.contains(':')) return emptySet()
        return if (RE_HOST_ASCII.matches(autoridade)) setOf(autoridade) else emptySet()
    }

    fun contemParametroProibido(queryBruta: String?): Boolean {
        if (queryBruta.isNullOrEmpty()) return false
        for (par in queryBruta.split('&')) {
            if (par.isEmpty()) continue
            val chaveBruta = par.substringBefore('=')
            val decodificada = try {
                URLDecoder.decode(chaveBruta, StandardCharsets.UTF_8.name())
            } catch (_: Exception) {
                chaveBruta
            }.trim().lowercase(Locale.ROOT)
            if (decodificada in PARAMETROS_PROIBIDOS) return true
        }
        return false
    }

    fun validarRotaNativa(rota: String): Boolean {
        if (!RE_ROTA_PERMITIDA.matches(rota)) return false
        if (rota.contains('#') || rota.contains('@') || rota.contains("://") || rota.contains('\\')) return false
        if (rota.contains("%5c", ignoreCase = true) || rota.contains("%2f", ignoreCase = true)) return false
        val caminho = rota.substringBefore('?')
        val query = if (rota.contains('?')) rota.substringAfter('?') else ""
        if (caminho.contains("//") || RE_DOT_SEGMENT.containsMatchIn(caminho)) return false
        return !contemParametroProibido(query)
    }

    fun validarRotaMidiaLocal(rota: String): Boolean {
        if (!validarRotaNativa(rota)) return false
        return RE_ROTA_MIDIA.matches(rota.substringBefore('?'))
    }

    /**
     * Sec-W6 / W-92 (Achado #10): valida caminho relativo de deep link preservando query legítima
     * e fragmento (ex.: /conversas/nova#rascunho=<id>, /orq/por-ti?tipo=duvida&id=42),
     * recusando parâmetros proibidos CM-18 tanto na query quanto no fragmento.
     */
    fun validarCaminhoDeepLink(caminhoCompleto: String): String? {
        if (caminhoCompleto.isEmpty() || caminhoCompleto.length > 512) return null
        if (RE_CONTROLE.containsMatchIn(caminhoCompleto) || caminhoCompleto.contains('@') || caminhoCompleto.contains("://")) {
            return null
        }
        val semFragmento = caminhoCompleto.substringBefore('#')
        val fragmento = if (caminhoCompleto.contains('#')) caminhoCompleto.substringAfter('#') else ""
        val path = semFragmento.substringBefore('?')
        val query = if (semFragmento.contains('?')) semFragmento.substringAfter('?') else ""

        if (!RE_DEEP_LINK.matches(path) || RE_DOT_SEGMENT.containsMatchIn(path)) return null
        if (contemParametroProibido(query) || contemParametroProibido(fragmento)) return null

        return buildString {
            append(path)
            if (query.isNotEmpty()) append('?').append(query)
            if (fragmento.isNotEmpty()) append('#').append(fragmento)
        }
    }
}

/**
 * CM-40.4 / R1-MOB-04 (Achado #2): sobrescreve o plugin nativo CapacitorHttp no próprio Bridge do
 * Capacitor, recusando toda chamada direta via Capacitor.nativePromise("CapacitorHttp", ...).
 */
@CapacitorPlugin(name = "CapacitorHttp")
class CapacitorHttpBloqueadoPlugin : Plugin() {
    private fun recusar(call: PluginCall) =
        call.reject("CM-40.4: CapacitorHttp bloqueado pela allowlist nativa", "permissao_negada")

    @PluginMethod fun request(call: PluginCall) = recusar(call)
    @PluginMethod fun get(call: PluginCall) = recusar(call)
    @PluginMethod fun post(call: PluginCall) = recusar(call)
    @PluginMethod fun put(call: PluginCall) = recusar(call)
    @PluginMethod fun patch(call: PluginCall) = recusar(call)
    @PluginMethod fun delete(call: PluginCall) = recusar(call)
}

/**
 * CM-40.4 / R1-MOB-04 (Achado #2): sobrescreve o plugin nativo CapacitorCookies no próprio Bridge do
 * Capacitor, recusando toda chamada direta via Capacitor.nativePromise("CapacitorCookies", ...).
 */
@CapacitorPlugin(name = "CapacitorCookies")
class CapacitorCookiesBloqueadoPlugin : Plugin() {
    private fun recusar(call: PluginCall) =
        call.reject("CM-40.4: CapacitorCookies bloqueado pela allowlist nativa", "permissao_negada")

    @PluginMethod fun getCookies(call: PluginCall) = recusar(call)
    @PluginMethod fun setCookie(call: PluginCall) = recusar(call)
    @PluginMethod fun deleteCookie(call: PluginCall) = recusar(call)
    @PluginMethod fun clearCookies(call: PluginCall) = recusar(call)
    @PluginMethod fun clearAllCookies(call: PluginCall) = recusar(call)
}

/**
 * Plugin nativo canônico da casca Android (W-122 / CM-40.4 / CM-42 / Sec-W1..Sec-W10).
 *
 * - load() roda dentro de Bridge.load() ANTES do 1º loadUrl (Achado #1): remove
 *   CapacitorCookiesAndroidInterface, aplica Sec-W9/Sec-W7, instala BridgeWebViewClient endurecido
 *   delegando www/ ao super.shouldInterceptRequest e registra WebViewCompat.addWebMessageListener.
 * - Toda chamada HTTP roda em executorRede (fora da UI Thread, Achado #7).
 * - DPoP ES256 inclui claim `ath` e converte ASN.1 DER -> IEEE P1363 64 bytes (Achado #4).
 * - Preserva `visto_ate_evento_id` e `origem_entrada` no corpo HTTP sem fabricar/inflar (Achado #6).
 * - Rotaciona `refresh_token` em 401 antes de revogar cofre local (Achado #3).
 */
@CapacitorPlugin(name = "OrquestradorBridge")
class OrquestradorBridgePlugin : Plugin() {

    companion object {
        private const val ORIGEM_PACOTE_LOCAL = "https://localhost"
        private const val PREFIXO_MIDIA_LOCAL = "/_nucleo_midia"
        private const val ALIAS_CHAVE_DPOP = "orq_dpop_es256_v1"
        private const val ALIAS_CHAVE_NIVEL3 = "orq_nivel3_es256_v1"
        private const val PREFS_COFRE = "orq_cofre_cifrado_v1"
        private const val CHAVE_ACCESS_TOKEN = "access_token"
        private const val CHAVE_REFRESH_TOKEN = "refresh_token"
        private const val CHAVE_HOST_BASE = "host_base"
        private const val CHAVE_APARELHO_ID = "aparelho_id"
        private const val CHAVE_ESCOPO = "escopo"
        private const val CHAVE_PUSH_INSCRICAO_ID = "push_inscricao_id"
        // : chave pública (SEC1 Base64URL) aceita pelo servidor na última atestação e até quando vale.
        private const val CHAVE_N3_ATESTADA = "nivel3_atestada_chave"
        private const val CHAVE_N3_ATESTADA_ATE = "nivel3_atestada_ate"
        private const val TTL_CLIPBOARD_MAX_SEGUNDOS = 120

        // CM-21 / crates/servico/src/seguranca.rs:89-90 (Achado #3)
        const val CSP_CONTEUDO = "sandbox; default-src 'none'; frame-ancestors 'none'"
        const val CSP_PREVIA = "sandbox; default-src 'none'; img-src data:; style-src 'unsafe-inline'; font-src data:; form-action 'none'; base-uri 'none'; frame-ancestors 'self'"

        val ALLOWLIST_PLUGINS = setOf("OrquestradorBridge", "SystemBars")
        val PLUGINS_BLOQUEADOS = setOf("CapacitorHttp", "CapacitorCookies")
        val METODOS_HTTP_PERMITIDOS = setOf("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE")
        val ORIGENS_ENTRADA_PERMITIDAS = setOf("app", "notificacao", "fila_offline", "ditado", "compartilhar")
        private val ORIGENS_PERMITIDAS_PONTE = setOf(ORIGEM_PACOTE_LOCAL)

        /** R2-5: permite ao serviço FCM ler o host pareado real do cofre cifrado sem depender da Activity. */
        fun obterHostPareadoSeguro(context: Context): String? {
            return try {
                val prefs = EncryptedSharedPreferences.create(
                    context,
                    PREFS_COFRE,
                    MasterKey.Builder(context)
                        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
                        .build(),
                    EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
                    EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
                )
                prefs.getString(CHAVE_HOST_BASE, null)?.takeIf { it.isNotBlank() }
            } catch (_: Exception) {
                null
            }
        }

        /**
         * Converte assinatura ECDSA ASN.1 DER (SEQUENCE { INTEGER r, INTEGER s }) em IEEE P1363
         * de tamanho fixo (64 bytes para ES256 / P-256), exigido por RFC 7515 / RFC 9449 (Achado #4), com `s` baixo (R1-2).
         */
        fun derParaIeeeP1363(der: ByteArray, tamanhoComponente: Int = 32): ByteArray {
            require(der.size >= 8 && der[0] == 0x30.toByte()) { "Assinatura DER inválida" }
            var offset = 2
            if ((der[1].toInt() and 0x80) != 0) {
                offset = 2 + (der[1].toInt() and 0x7f)
            }
            require(der[offset] == 0x02.toByte()) { "Esperado INTEGER r em DER" }
            val rLen = der[offset + 1].toInt() and 0xff
            val rStart = offset + 2
            val sTag = rStart + rLen
            require(der[sTag] == 0x02.toByte()) { "Esperado INTEGER s em DER" }
            val sLen = der[sTag + 1].toInt() and 0xff
            val sStart = sTag + 2

            val saida = ByteArray(tamanhoComponente * 2)
            copiarComponenteInteiro(der, rStart, rLen, saida, 0, tamanhoComponente)
            copiarComponenteInteiro(der, sStart, sLen, saida, tamanhoComponente, tamanhoComponente)
            // R1-2: o servidor recusa `s` alto (DPoP, Nível 3 e prova de posse); o Keystore não normaliza.
            return if (tamanhoComponente == 32) AssinaturaP256.sBaixo(saida) else saida
        }

        private fun copiarComponenteInteiro(
            origem: ByteArray,
            inicio: Int,
            tamanho: Int,
            destino: ByteArray,
            destInicio: Int,
            tamanhoAlvo: Int
        ) {
            var srcOff = inicio
            var srcLen = tamanho
            while (srcLen > tamanhoAlvo && srcOff < inicio + tamanho && origem[srcOff] == 0.toByte()) {
                srcOff++
                srcLen--
            }
            require(srcLen <= tamanhoAlvo) { "Componente ECDSA excede $tamanhoAlvo bytes" }
            System.arraycopy(origem, srcOff, destino, destInicio + (tamanhoAlvo - srcLen), srcLen)
        }
    }

    private val handlerPrincipal = Handler(Looper.getMainLooper())
    // Achado #7: toda rede roda fora da UI Thread para evitar NetworkOnMainThreadException
    private val executorRede: ExecutorService = Executors.newFixedThreadPool(4)
    // R4: prazo em toda HttpURLConnection. Sem ele, servidor que aceita e não responde prende a thread
    // do pool e a chamada da ponte fica sem resposta.
    private val PRAZO_CONEXAO_MS = 10_000
    private val PRAZO_LEITURA_MS = 30_000
    // R4: id que o JS manda em cada mensagem do canal e volta como `ponte_id` na resposta.
    private val RE_ID_CHAMADA = Regex("^[A-Za-z0-9_-]{1,64}$")
    // R4b: o JS desiste do Nível 3 no prazo (120 s) e manda auth.cancelarNivel3; a casca não assina nem
    // confirma depois. Prompt aberto é fechado.
    // R5-3: os três registros são por tentativa (Nivel3Contrato.chaveTentativa: desafio_id + tentativa, que o JS
    // manda nos dois métodos), não por desafio: tentativa nova do mesmo desafio não desarma o cancelamento da anterior,
    // e o fim de uma não apaga o prompt da outra. Cancelamento de tentativa que já acabou não deixa marca.
    private val nivel3Ativas: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val nivel3Cancelados: MutableSet<String> = ConcurrentHashMap.newKeySet()
    private val nivel3Prompts = ConcurrentHashMap<String, BiometricPrompt>()

    fun cancelarNivel3(desafioId: String, tentativa: String): Boolean {
        if (!Nivel3Contrato.desafioValido(desafioId) || !Nivel3Contrato.tentativaValida(tentativa)) return false
        val chave = Nivel3Contrato.chaveTentativa(desafioId, tentativa)
        if (!nivel3Ativas.contains(chave)) return false
        nivel3Cancelados.add(chave)
        // Cruzou com o fim da tentativa (callback já limpou): tira a marca para não sobrar.
        if (!nivel3Ativas.contains(chave)) nivel3Cancelados.remove(chave)
        nivel3Prompts.remove(chave)?.let { prompt -> activity?.runOnUiThread { prompt.cancelAuthentication() } }
        return true
    }

    /** R4: tarefa do executorRede que sempre responde: exceção no bloco vira `recusar`, e o shutdownNow também. */
    private class TarefaRede(val recusar: (String) -> Unit, val bloco: () -> Unit) : Runnable {
        override fun run() {
            try {
                bloco()
            } catch (_: Exception) {
                recusar("erro_interno")
            }
        }
    }

    /** R4: roda `bloco` no executorRede; casca encerrando (shutdownNow) ou pool recusando respondem com erro. */
    private fun naRede(recusar: (String) -> Unit, bloco: () -> Unit) {
        if (executorRede.isShutdown) {
            recusar("casca_encerrada")
            return
        }
        try {
            executorRede.execute(TarefaRede(recusar, bloco))
        } catch (_: RejectedExecutionException) {
            recusar("casca_encerrada")
        }
    }
    private val travaRefresh = Any()
    private var limparClipboardRunnable: Runnable? = null

    /**
     * Sec-W3 / R1-MOB-03 / Sec-W9 / R1-MOB-16 (Achados #1 e #3):
     * Executado pelo Capacitor dentro de Bridge.load() ANTES do primeiro loadUrl("https://localhost").
     */
    override fun load() {
        super.load()
        val b = bridge ?: return
        val webView = b.webView ?: return

        // Sec-W7 / CM-44.1: webContentsDebuggingEnabled estritamente false em release
        WebView.setWebContentsDebuggingEnabled(BuildConfig.WEBVIEW_DEBUG)

        // Sec-W3 / R1-MOB-03 / R2-1: remove interfaces nativas e limpa CookieHandler global instalado por CapacitorCookies
        webView.removeJavascriptInterface("CapacitorCookiesAndroidInterface")
        webView.removeJavascriptInterface("CapacitorHttpAndroidInterface")
        CookieHandler.setDefault(null)

        // Sec-W9 / CM-43.3: desabilita acesso a file:// e content:// antes do 1º loadUrl
        val settings = webView.settings
        settings.allowFileAccess = false
        settings.allowContentAccess = false
        @Suppress("DEPRECATION")
        settings.allowFileAccessFromFileURLs = false
        @Suppress("DEPRECATION")
        settings.allowUniversalAccessFromFileURLs = false
        settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW

        // R1-MOB-16 / R2-1: registra via b.setWebViewClient(...) para que Bridge.loadWebView() NÃO sobrescreva nosso cliente
        val clienteEndurecido = object : BridgeWebViewClient(b) {
            override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean {
                val urlStr = request.url?.toString() ?: return true
                val decisaoLocal = UrlGuardaAndroid.validarUrlPermitida(urlStr, setOf("localhost"))
                if (decisaoLocal.permitida) {
                    return false
                }
                val decisaoExterna = UrlGuardaAndroid.validarUrlExterna(urlStr)
                if (decisaoExterna.permitida) {
                    abrirUrlEmCustomTabs(decisaoExterna.urlNormalizada!!)
                }
                return true
            }

            override fun shouldInterceptRequest(
                view: WebView,
                request: WebResourceRequest
            ): WebResourceResponse? {
                val url = request.url ?: return super.shouldInterceptRequest(view, request)
                val caminho = url.encodedPath ?: return super.shouldInterceptRequest(view, request)

                // Achado #3: só intercepta /_nucleo_midia/* na origem exata https://localhost
                val origemLocal = url.scheme == "https" && url.host == "localhost" && url.port == -1
                if (!origemLocal || (caminho != PREFIXO_MIDIA_LOCAL && caminho.indexOf("$PREFIXO_MIDIA_LOCAL/") != 0)) {
                    return super.shouldInterceptRequest(view, request)
                }

                val metodo = request.method?.uppercase(Locale.ROOT) ?: return respostaErroMidia(405, "Method Not Allowed")
                if (metodo != "GET" && metodo != "HEAD") {
                    return respostaErroMidia(405, "Method Not Allowed")
                }

                val rotaInterna = caminho.substring(PREFIXO_MIDIA_LOCAL.length) +
                    (url.encodedQuery?.let { "?$it" } ?: "")
                if (!UrlGuardaAndroid.validarRotaMidiaLocal(rotaInterna)) {
                    return respostaErroMidia(403, "Forbidden")
                }

                return servirMidiaLocalAutenticada(
                    metodo = metodo,
                    rota = rotaInterna,
                    cabecalhosRequisicao = request.requestHeaders ?: emptyMap()
                )
            }
        }
        b.setWebViewClient(clienteEndurecido)

        // Sec-W3 / CM-42.1: canal nativo exclusivamente por WebViewCompat.addWebMessageListener na origem exata
        if (!WebViewFeature.isFeatureSupported(WebViewFeature.WEB_MESSAGE_LISTENER)) {
            throw IllegalStateException("Sec-W3: WebView sem suporte a WEB_MESSAGE_LISTENER")
        }
        WebViewCompat.addWebMessageListener(
            webView,
            "orquestradorNativoCanal",
            ORIGENS_PERMITIDAS_PONTE
        ) { _: WebView, message: WebMessageCompat, sourceOrigin: Uri, isMainFrame: Boolean, replyProxy: JavaScriptReplyProxy ->
            if (!isMainFrame || sourceOrigin.toString() != ORIGEM_PACOTE_LOCAL) {
                return@addWebMessageListener
            }
            val payloadJson = message.data ?: return@addWebMessageListener
            processarMensagemCanalPrincipal(payloadJson) { respostaJson ->
                handlerPrincipal.post { replyProxy.postMessage(respostaJson) }
            }
        }
    }

    override fun handleOnDestroy() {
        // R4: o que ainda estava na fila do pool é recusado com resposta, não some calado.
        for (pendente in executorRede.shutdownNow()) (pendente as? TarefaRede)?.recusar?.invoke("casca_encerrada")
        super.handleOnDestroy()
    }

    fun validarPluginAutorizado(nomePlugin: String) {
        if (nomePlugin in PLUGINS_BLOQUEADOS || nomePlugin !in ALLOWLIST_PLUGINS) {
            throw SecurityException("CM-40.4: plugin bloqueado pela allowlist nativa: $nomePlugin")
        }
    }

    private fun contextoSeguro(): Context = activity ?: context

    private fun abrirCofreCifrado() = EncryptedSharedPreferences.create(
        contextoSeguro(),
        PREFS_COFRE,
        MasterKey.Builder(contextoSeguro())
            .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
            .build(),
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )

    fun obterHostPareado(): String? = abrirCofreCifrado().getString(CHAVE_HOST_BASE, null)

    /**
     * Garante par de chaves EC P-256 em Keystore/StrongBox (Achado #11: compatível com minSdk 26 e API 30+).
     */
    fun garantirChaveHardware(alias: String, exigirBiometria: Boolean) {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (ks.containsAlias(alias)) return

        fun construirSpec(usarStrongBox: Boolean): KeyGenParameterSpec {
            val builder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
            )
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(exigirBiometria)
            if (exigirBiometria) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    // API 30+: autenticação por uso com BIOMETRIC_STRONG compatível com CryptoObject
                    builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                } else {
                    @Suppress("DEPRECATION")
                    builder.setUserAuthenticationValidityDurationSeconds(-1)
                }
            }
            if (usarStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }
            return builder.build()
        }

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        try {
            kpg.initialize(construirSpec(usarStrongBox = true))
            kpg.generateKeyPair()
        } catch (_: Exception) {
            kpg.initialize(construirSpec(usarStrongBox = false))
            kpg.generateKeyPair()
        }
    }

    /**
     * W-122 / CM-27 (Achados #7 e #11): Nível 3 recebe APENAS desafio_id (e a tentativa, R5-3) do JS.
     * Busca o resumo canônico fora da Main Thread, exibe BiometricPrompt com BIOMETRIC_STRONG + CryptoObject
     * (compatível com API 26–36) e confirma POST .../confirmar fora da Main Thread.
     *
     * R5-1 (contrato com o servidor, Nivel3Contrato): lê `resumo_canonico` e `acao_hash_sha256`; assina
     * `montar_mensagem_nivel3_aparelho(desafio_id, acao_hash_sha256)` (SHA256withECDSA, r||s com `s` baixo, Base64URL) com
     * a chave do Nível 3, que o servidor só aceita depois de atestada ([atestarChaveNivel3]); POST
     * `{"metodo":"aparelho","assinatura_aparelho":…}`. Recusa do servidor volta ao JS em `motivo` (código sem o
     * prefixo `auth.`, ex.: `atestacao_ausente`), nunca a assinatura.
     */
    fun confirmarNivel3(desafioId: String, tentativa: String, callbackJs: (JSONObject) -> Unit) {
        if (!Nivel3Contrato.desafioValido(desafioId) || !Nivel3Contrato.tentativaValida(tentativa)) {
            callbackJs(JSONObject().put("ok", false).put("cancelado", false))
            return
        }
        val chave = Nivel3Contrato.chaveTentativa(desafioId, tentativa)
        // R5-3: tentativa nova começa limpa só na sua chave; ao terminar, limpa só o que é dela.
        nivel3Cancelados.remove(chave)
        nivel3Ativas.add(chave)
        val callback: (JSONObject) -> Unit = { res ->
            nivel3Ativas.remove(chave)
            nivel3Prompts.remove(chave)
            nivel3Cancelados.remove(chave)
            callbackJs(res)
        }
        val cancelado = { nivel3Cancelados.contains(chave) }
        val desistiu: () -> Unit = { callback(JSONObject().put("ok", false).put("cancelado", true).put("motivo", "desistencia_js")) }
        val act = activity as? FragmentActivity ?: run {
            callback(JSONObject().put("ok", false).put("cancelado", false))
            return
        }
        val host = obterHostPareado() ?: run {
            callback(JSONObject().put("ok", false).put("cancelado", false))
            return
        }

        // R4: todo ramo responde. Exceção (initSign com KeyPermanentlyInvalidatedException depois de digital
        // nova, getKey, prompt, assinatura) e casca encerrando viram {ok:false, cancelado:false, motivo}.
        val falhar: (String) -> Unit = { motivo ->
            callback(JSONObject().put("ok", false).put("cancelado", false).put("motivo", motivo))
        }
        naRede(falhar) {
            val rotaConsulta = "/api/v1/auth/nivel3/desafios/$desafioId"
            val desafio = executarHttpAutenticado("GET", host, rotaConsulta, null)
            if (desafio.optInt("status") != 200) {
                falhar(motivoServidor(desafio, "desafio_indisponivel"))
                return@naRede
            }
            val dados = desafio.optJSONObject("dados") ?: JSONObject()
            val resumoServidor = dados.optString("resumo_canonico", "").trim()
            val hashAcao = dados.optString("acao_hash_sha256", "")
            if (resumoServidor.isEmpty() || !Nivel3Contrato.hashValido(hashAcao)) {
                falhar("desafio_invalido")
                return@naRede
            }
            // R1-1: o servidor anuncia no GET se aceita o método `aparelho`; sem ele, nem gera chave nem abre o
            // prompt, e a tela segue pela Passkey.
            val metodos = dados.optJSONArray("metodos_aceitos")
            if (!Nivel3Contrato.aceitaAparelho(metodos?.let { a -> List(a.length()) { a.optString(it, "") } })) {
                falhar("metodo_aparelho_desligado")
                return@naRede
            }
            val mensagem = Nivel3Contrato.montarMensagem(desafioId, hashAcao)

            //  (Android com a atestação do Google): o método `aparelho` só com a chave atestada. Sem atestação
            // vigente desta chave (primeiro uso, chave recriada pelo R4-3, prazo vencido ou `atestacao_ausente` do
            // servidor), atesta antes do prompt; a chave do Nível 3 só nasce ali, com o desafio de atestação.
            // Não deu: a tela segue pela Passkey.
            // N2: a lista do Google fora do ar volta como `atestacao_indisponivel`, não como `atestacao_ausente`.
            // B3: uma atestação por vez (duas tentativas juntas trocariam o desafio e a chave uma da outra).
            val falhaAtestacao = synchronized(travaAtestacaoNivel3) {
                if (chaveNivel3Atestada()) null else atestarChaveNivel3(host)
            }
            if (falhaAtestacao != null) {
                falhar(Nivel3Contrato.motivoFalhaAtestacao(falhaAtestacao))
                return@naRede
            }
            val signature = try {
                val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
                val chavePrivada = ks.getKey(ALIAS_CHAVE_NIVEL3, null) as PrivateKey
                Signature.getInstance("SHA256withECDSA").apply { initSign(chavePrivada) }
            } catch (_: KeyPermanentlyInvalidatedException) {
                limparAtestacaoNivel3()
                // R4-3: digital nova invalidou a chave; apaga para o próximo Nível 3 gerar e atestar outra.
                try {
                    KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry(ALIAS_CHAVE_NIVEL3)
                } catch (_: Exception) {
                    // sem chave para apagar: a próxima atestação gera outra
                }
                falhar("chave_invalidada")
                return@naRede
            }

            if (cancelado()) {
                desistiu()
                return@naRede
            }

            // Achado #11: usa BIOMETRIC_STRONG + NegativeButtonText (não combina DEVICE_CREDENTIAL com CryptoObject)
            val promptInfo = BiometricPrompt.PromptInfo.Builder()
                .setTitle("Confirmar ação crítica (Nível 3)")
                .setSubtitle(resumoServidor)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButtonText("Cancelar")
                .build()

            act.runOnUiThread {
                try {
                    val executorUi = ContextCompat.getMainExecutor(act)
                    val prompt = BiometricPrompt(act, executorUi, object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            if (cancelado()) {
                                desistiu()
                                return
                            }
                            val assinaturaB64 = try {
                                val sig = result.cryptoObject?.signature ?: signature
                                sig.update(mensagem)
                                val der = sig.sign()
                                val assinaturaP1363 = derParaIeeeP1363(der, 32)
                                Base64.getUrlEncoder().withoutPadding().encodeToString(assinaturaP1363)
                            } catch (_: Exception) {
                                falhar("erro_interno")
                                return
                            }

                            naRede(falhar) {
                                if (cancelado()) {
                                    desistiu()
                                    return@naRede
                                }
                                val corpoConfirmacao = JSONObject(Nivel3Contrato.corpoConfirmar(assinaturaB64))
                                val res = executarHttpAutenticado(
                                    metodo = "POST",
                                    host = host,
                                    rota = "/api/v1/auth/nivel3/desafios/$desafioId/confirmar",
                                    corpo = corpoConfirmacao,
                                    idempotencyKey = UUID.randomUUID().toString()
                                )
                                if (res.optInt("status") in 200..299) {
                                    callback(JSONObject().put("ok", true).put("cancelado", false))
                                } else {
                                    val motivo = motivoServidor(res, "confirmacao_recusada")
                                    // A atestação do servidor sumiu ou venceu: o próximo Nível 3 atesta de novo.
                                    if (motivo == "atestacao_ausente") limparAtestacaoNivel3()
                                    falhar(Nivel3Contrato.motivoParaATela(motivo))
                                }
                            }
                        }

                        override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                            callback(JSONObject().put("ok", false).put("cancelado", true))
                        }
                    })
                    if (cancelado()) {
                        desistiu()
                        return@runOnUiThread
                    }
                    nivel3Prompts[chave] = prompt
                    prompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(signature))
                } catch (_: Exception) {
                    falhar("erro_interno")
                }
            }
        }
    }

    /** : chave pública da chave do Nível 3 em SEC1 (65 bytes) Base64URL, ou null se não houver chave. */
    private fun chavePublicaNivel3B64(): String? {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val pub = ks.getCertificate(ALIAS_CHAVE_NIVEL3)?.publicKey as? ECPublicKey ?: return null
        return Base64.getUrlEncoder().withoutPadding()
            .encodeToString(Nivel3Contrato.sec1NaoComprimido(pub.w.affineX, pub.w.affineY))
    }

    /** : a chave do Nível 3 que existe agora é a que o servidor aceitou, e a atestação está no prazo. */
    private fun chaveNivel3Atestada(): Boolean {
        val cofre = abrirCofreCifrado()
        return Nivel3Contrato.atestacaoVigente(
            cofre.getString(CHAVE_N3_ATESTADA, null),
            chavePublicaNivel3B64(),
            cofre.getLong(CHAVE_N3_ATESTADA_ATE, 0L),
            System.currentTimeMillis() / 1000L
        )
    }

    private fun limparAtestacaoNivel3() {
        abrirCofreCifrado().edit().remove(CHAVE_N3_ATESTADA).remove(CHAVE_N3_ATESTADA_ATE).apply()
    }

    /**
     * : apaga e gera de novo a chave do Nível 3 com `setAttestationChallenge(desafio)` (a cadeia do Keystore é
     * fixa por chave: atestar de novo é sempre chave nova). Mesma política de antes: P-256, SIGN, SHA-256, biometria
     * forte a cada uso (sem janela), StrongBox quando houver. Devolve a cadeia DER, folha primeiro.
     */
    private fun gerarChaveNivel3Atestada(desafio: ByteArray): List<ByteArray> {
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (ks.containsAlias(ALIAS_CHAVE_NIVEL3)) ks.deleteEntry(ALIAS_CHAVE_NIVEL3)

        fun construirSpec(usarStrongBox: Boolean): KeyGenParameterSpec {
            val builder = KeyGenParameterSpec.Builder(ALIAS_CHAVE_NIVEL3, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setUserAuthenticationRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
                .setAttestationChallenge(desafio)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                builder.setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
            } else {
                @Suppress("DEPRECATION")
                builder.setUserAuthenticationValidityDurationSeconds(-1)
            }
            if (usarStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                builder.setIsStrongBoxBacked(true)
            }
            return builder.build()
        }

        val kpg = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")
        try {
            kpg.initialize(construirSpec(usarStrongBox = true))
            kpg.generateKeyPair()
        } catch (_: Exception) {
            kpg.initialize(construirSpec(usarStrongBox = false))
            kpg.generateKeyPair()
        }
        val cadeia = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            .getCertificateChain(ALIAS_CHAVE_NIVEL3)
        if (cadeia == null || cadeia.size < 2) throw IllegalStateException("cadeia de atestação ausente")
        return cadeia.map { it.encoded }
    }

    /**
     *  (Android com a atestação do Google): atesta a chave do Nível 3. Roda no executorRede. Ordem: limpa a
     * marca local → `POST /api/v1/aparelhos/atestacao/desafio` → chave nova gerada com o vínculo v2
     * ([Nivel3Contrato.vinculoV2Android]) → cadeia do Keystore no `POST /api/v1/aparelhos/atestacao` → grava a chave
     * aceita e o `valida_ate`. Devolve null se o servidor aceitou, senão o motivo (o Nível 3 segue pela Passkey).
     */
    /** B3 (parecer R1 da atestação): a geração da chave e a gravação da marca não se cruzam entre tentativas. */
    private val travaAtestacaoNivel3 = Any()

    private fun atestarChaveNivel3(host: String): String? {
        limparAtestacaoNivel3()
        val aparelhoId = abrirCofreCifrado().getString(CHAVE_APARELHO_ID, null) ?: return "aparelho_sem_id"
        val desafio = executarHttpAutenticado("POST", host, "/api/v1/aparelhos/atestacao/desafio", null)
        if (desafio.optInt("status") !in 200..299) return motivoServidor(desafio, "atestacao_desafio_indisponivel")
        val dados = desafio.optJSONObject("dados") ?: return "atestacao_desafio_invalido"
        val desafioId = dados.optString("desafio_id", "")
        val nonce = dados.optString("nonce", "")
        if (!Nivel3Contrato.desafioValido(desafioId) || !Nivel3Contrato.nonceValido(nonce)) {
            return "atestacao_desafio_invalido"
        }
        val cadeia = try {
            gerarChaveNivel3Atestada(Nivel3Contrato.vinculoV2Android(aparelhoId, desafioId, nonce))
        } catch (_: Exception) {
            return "atestacao_indisponivel_no_aparelho"
        }
        val chave = chavePublicaNivel3B64() ?: return "atestacao_indisponivel_no_aparelho"
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val corpo = JSONObject(
            Nivel3Contrato.corpoAtestacao(desafioId, nonce, chave, b64.encodeToString(Nivel3Contrato.codificarCadeia(cadeia)))
        )
        val res = executarHttpAutenticado("POST", host, "/api/v1/aparelhos/atestacao", corpo)
        if (res.optInt("status") !in 200..299) return motivoServidor(res, "atestacao_recusada")
        val validaAte = res.optJSONObject("dados")?.optLong("valida_ate", 0L) ?: 0L
        abrirCofreCifrado().edit()
            .putString(CHAVE_N3_ATESTADA, chave)
            .putLong(CHAVE_N3_ATESTADA_ATE, validaAte)
            .apply()
        return null
    }

    /** R5-1: código de erro do servidor (`{"erro":{"codigo":"auth.x"}}`) sem o prefixo `auth.`, só [a-z0-9_]. */
    private fun motivoServidor(res: JSONObject, padrao: String): String {
        val codigo = res.optJSONObject("dados")?.optJSONObject("erro")?.optString("codigo", "") ?: ""
        val limpo = codigo.removePrefix("auth.")
        return if (Regex("^[a-z0-9_]{1,64}$").matches(limpo)) limpo else padrao
    }

    /** Sec-W1: abre URL externa ou lançador de app isolado exclusivamente em Chrome Custom Tabs. */
    fun abrirUrlEmCustomTabs(urlSegura: String) {
        val act = activity ?: return
        val decisao = UrlGuardaAndroid.validarUrlExterna(urlSegura)
        if (!decisao.permitida) return
        val customTabs = CustomTabsIntent.Builder().setShowTitle(true).build()
        act.runOnUiThread {
            customTabs.launchUrl(act, Uri.parse(decisao.urlNormalizada))
        }
    }

    /** W-130.2 / CM-19.1 / CM-19.2 (Achados #5 e #7): envia Idempotency-Key e roda fora da Main Thread. */
    fun abrirAppIsolado(slug: String, callback: (Boolean) -> Unit) {
        if (!Regex("^[a-z0-9][a-z0-9-]{0,63}$").matches(slug)) {
            callback(false)
            return
        }
        val host = obterHostPareado() ?: run {
            callback(false)
            return
        }
        naRede({ _ -> callback(false) }) {
            val res = executarHttpAutenticado(
                metodo = "POST",
                host = host,
                rota = "/api/v1/apps/$slug/bilhete",
                corpo = JSONObject(),
                idempotencyKey = UUID.randomUUID().toString()
            )
            if (res.optInt("status") !in 200..299) {
                callback(false)
                return@naRede
            }
            val bilhete = res.optJSONObject("dados")?.optString("bilhete", "") ?: ""
            if (bilhete.isEmpty()) {
                callback(false)
                return@naRede
            }
            val urlLancador = "https://$host/apps/$slug/abrir#b=$bilhete"
            val decisao = UrlGuardaAndroid.validarUrlPermitida(urlLancador, setOf(host))
            if (!decisao.permitida) {
                callback(false)
                return@naRede
            }
            abrirUrlEmCustomTabs(decisao.urlNormalizada!!)
            callback(true)
        }
    }

    /** Sec-W8: copia texto sensível marcando EXTRA_IS_SENSITIVE e agenda limpeza <= 120s. */
    fun copiarSensivel(texto: String, ttlSegundos: Int) {
        val ttlSeguro = ttlSegundos.coerceIn(1, TTL_CLIPBOARD_MAX_SEGUNDOS)
        val cm = contextoSeguro().getSystemService(Context.CLIPBOARD_SERVICE) as ClipboardManager
        val clip = ClipData.newPlainText("orquestrador_sensivel", texto)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            clip.description.extras = PersistableBundle().apply {
                putBoolean(ClipDescription.EXTRA_IS_SENSITIVE, true)
            }
        }
        cm.setPrimaryClip(clip)
        limparClipboardRunnable?.let { handlerPrincipal.removeCallbacks(it) }
        val tarefa = Runnable {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                cm.clearPrimaryClip()
            } else {
                cm.setPrimaryClip(ClipData.newPlainText("", ""))
            }
        }
        limparClipboardRunnable = tarefa
        handlerPrincipal.postDelayed(tarefa, ttlSeguro * 1000L)
    }

    /** W-130: salva download via MediaStore removendo ;charset= do MIME. */
    fun criarEntradaMediaStore(nomeArquivo: String, mimeBruto: String): Uri? {
        val mimeLimpo = mimeBruto.substringBefore(';').trim().lowercase(Locale.ROOT)
            .ifEmpty { "application/octet-stream" }
        val valores = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, nomeArquivo)
            put(MediaStore.Downloads.MIME_TYPE, mimeLimpo)
        }
        return contextoSeguro().contentResolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, valores)
    }

    /**
     * W-130.1 / CM-36.2 / CM-21 (Achado #3): serve mídia/PDF/prévia localmente com Bearer + DPoP,
     * lookup case-insensitive de Range/If-Range, CSP exata (CSP_CONTEUDO/CSP_PREVIA),
     * Referrer-Policy/CORP/X-DNS-Prefetch-Control e rotação de refresh em 401 antes de revogar.
     */
    fun servirMidiaLocalAutenticada(
        metodo: String,
        rota: String,
        cabecalhosRequisicao: Map<String, String>,
        jaTentouRenovar: Boolean = false
    ): WebResourceResponse {
        val host = obterHostPareado() ?: return respostaErroMidia(401, "Unauthorized")
        val urlCompleta = "https://$host$rota"
        val rangeVal = cabecalhosRequisicao.entries
            .firstOrNull { it.key.equals("Range", ignoreCase = true) }?.value
        val ifRangeVal = cabecalhosRequisicao.entries
            .firstOrNull { it.key.equals("If-Range", ignoreCase = true) }?.value

        // R2-8: trata IOException de rede/offline devolvendo 502 controlado em vez de exceção não capturada
        return try {
            val conn = (URL(urlCompleta).openConnection() as HttpURLConnection).apply {
                requestMethod = metodo
                connectTimeout = PRAZO_CONEXAO_MS
                readTimeout = PRAZO_LEITURA_MS
                instanceFollowRedirects = false
                useCaches = false
                anexarAutenticacaoNativa(this, metodo, urlCompleta)
                if (rangeVal != null) setRequestProperty("Range", rangeVal)
                if (ifRangeVal != null) setRequestProperty("If-Range", ifRangeVal)
            }

            val status = conn.responseCode
            if (status == 401) {
                val corpoErro = try {
                    conn.errorStream?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() } ?: ""
                } catch (_: Exception) {
                    ""
                }
                if (corpoErro.contains("aparelho_revogado")) {
                    tratarAparelhoRevogado("aparelho_revogado")
                    return respostaErroMidia(401, "Unauthorized")
                }
                if (!jaTentouRenovar && tentarRotacionarRefreshToken(host)) {
                    return servirMidiaLocalAutenticada(metodo, rota, cabecalhosRequisicao, jaTentouRenovar = true)
                }
                return respostaErroMidia(401, "Unauthorized")
            }

            val mime = (conn.contentType ?: "application/octet-stream").substringBefore(';').trim()
            val ehPrevia = rota.substringBefore('?').endsWith("/previa")
            val headersResposta = mutableMapOf(
                "X-Content-Type-Options" to "nosniff",
                "Cache-Control" to "no-store",
                "Referrer-Policy" to "no-referrer",
                "Cross-Origin-Resource-Policy" to "same-origin",
                "X-DNS-Prefetch-Control" to "off",
                "Content-Security-Policy" to if (ehPrevia) CSP_PREVIA else CSP_CONTEUDO
            )
            conn.getHeaderField("Content-Range")?.let { headersResposta["Content-Range"] = it }
            conn.getHeaderField("Accept-Ranges")?.let { headersResposta["Accept-Ranges"] = it }
            conn.getHeaderField("ETag")?.let { etag ->
                // PS-A11: repassa exclusivamente ETag forte (sem W/)
                if (!etag.regionMatches(0, "W/", 0, 2, ignoreCase = true)) {
                    headersResposta["ETag"] = etag
                }
            }
            val stream = if (metodo == "HEAD") {
                ByteArrayInputStream(ByteArray(0))
            } else {
                try { conn.inputStream } catch (_: Exception) { ByteArrayInputStream(ByteArray(0)) }
            }
            WebResourceResponse(
                mime,
                null,
                status,
                conn.responseMessage ?: "OK",
                headersResposta,
                stream
            )
        } catch (_: IOException) {
            respostaErroMidia(502, "Bad Gateway")
        }
    }

    /** W-125 / M-16 / CM-24: monta notificação local a partir de payload FCM data-only {ref, cat, n}. */
    fun montarNotificacaoNeutra(
        canalId: String,
        tituloPrivado: String,
        textoPrivado: String,
        acaoNivel1Intent: PendingIntent?,
        conteudoIntent: PendingIntent? = null
    ): Notification {
        val versaoPublicaNeutra = NotificationCompat.Builder(contextoSeguro(), canalId)
            .setContentTitle(OrquestradorFirebaseMessagingService.NOME_PRODUTO)
            .setContentText("Pendência nova no ${OrquestradorFirebaseMessagingService.NOME_PRODUTO}")
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .build()

        val builder = NotificationCompat.Builder(contextoSeguro(), canalId)
            .setContentTitle(tituloPrivado)
            .setContentText(textoPrivado)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(versaoPublicaNeutra)
            .setAutoCancel(true)

        if (conteudoIntent != null) {
            builder.setContentIntent(conteudoIntent)
        }
        if (acaoNivel1Intent != null) {
            val acao = NotificationCompat.Action.Builder(0, "Negar", acaoNivel1Intent)
                .setAuthenticationRequired(true)
                .build()
            builder.addAction(acao)
        }
        return builder.build()
    }

    /** W-122 / W-134 (Achado #7): encerra sessão fora da Main Thread, revoga push e limpa cofre. */
    fun sair(aoFalhar: (String) -> Unit = {}, callback: (() -> Unit)? = null) {
        // R4: exceção (cofre, KeyStore) ou casca encerrando respondem por aoFalhar em vez de sumir.
        naRede(aoFalhar) {
            val cofre = abrirCofreCifrado()
            val host = cofre.getString(CHAVE_HOST_BASE, null)
            val pushId = cofre.getString(CHAVE_PUSH_INSCRICAO_ID, null)
            if (host != null) {
                if (!pushId.isNullOrEmpty()) {
                    executarHttpAutenticado(
                        "DELETE",
                        host,
                        "/api/v1/push/inscricoes/$pushId",
                        null,
                        idempotencyKey = UUID.randomUUID().toString()
                    )
                }
                executarHttpAutenticado("POST", host, "/api/v1/aparelhos/sair", JSONObject())
            }
            limparEstadoSensivelLocal()
            callback?.invoke()
        }
    }

    fun tratarAparelhoRevogado(motivo: String) {
        limparEstadoSensivelLocal()
        emitirEventoJs("app:sessao_revogada", JSONObject().put("motivo", motivo), reterAteConsumido = true)
    }

    private fun limparEstadoSensivelLocal() {
        abrirCofreCifrado().edit().clear().apply()
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (ks.containsAlias(ALIAS_CHAVE_DPOP)) ks.deleteEntry(ALIAS_CHAVE_DPOP)
        if (ks.containsAlias(ALIAS_CHAVE_NIVEL3)) ks.deleteEntry(ALIAS_CHAVE_NIVEL3)
        (activity as? MainActivity)?.limparDiretorioTemporarioShare()
        File(contextoSeguro().filesDir, "cache_cifrado").deleteRecursively()
    }

    /**
     * Rotação silenciosa de refresh_token via POST /api/v1/aparelhos/renovar (CM-11 / Achado #3).
     * Sincronizada por travaRefresh para evitar corrida de reuso RFC 9700.
     */
    private fun tentarRotacionarRefreshToken(host: String): Boolean = synchronized(travaRefresh) {
        val cofre = abrirCofreCifrado()
        val refreshToken = cofre.getString(CHAVE_REFRESH_TOKEN, null) ?: return false
        val urlRenovar = "https://$host/api/v1/aparelhos/renovar"
        return try {
            val conn = (URL(urlRenovar).openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                connectTimeout = PRAZO_CONEXAO_MS
                readTimeout = PRAZO_LEITURA_MS
                instanceFollowRedirects = false
                useCaches = false
                doOutput = true
                setRequestProperty("Accept", "application/json")
                setRequestProperty("Content-Type", "application/json")
                setRequestProperty("DPoP", assinarProvaDpop("POST", urlRenovar, refreshToken))
                outputStream.use {
                    it.write(
                        JSONObject().put("refresh_token", refreshToken).toString()
                            .toByteArray(StandardCharsets.UTF_8)
                    )
                }
            }
            val status = conn.responseCode
            val texto = try {
                (if (status in 200..299) conn.inputStream else conn.errorStream)
                    ?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() } ?: ""
            } catch (_: Exception) {
                ""
            }
            if (status in 200..299) {
                val json = JSONObject(texto)
                val novoAt = json.optString("access_token", "")
                val novoRt = json.optString("refresh_token", "")
                if (novoAt.isNotEmpty() && novoRt.isNotEmpty()) {
                    cofre.edit()
                        .putString(CHAVE_ACCESS_TOKEN, novoAt)
                        .putString(CHAVE_REFRESH_TOKEN, novoRt)
                        .apply()
                    return true
                }
            } else if (status == 401 && texto.contains("aparelho_revogado")) {
                tratarAparelhoRevogado("aparelho_revogado")
            }
            false
        } catch (_: Exception) {
            false
        }
    }

    /**
     * R4: toda resposta do canal leva `ponte_id` igual ao `id` que o JS mandou (o iOS já casa por id).
     * O executorRede tem 4 threads e os métodos síncronos respondem na hora, então as respostas chegam fora
     * de ordem; o JS casa por id e aceita várias chamadas em voo. Responde sempre e uma vez só: exceção
     * no despacho também vira resposta.
     */
    fun processarMensagemCanalPrincipal(payloadJson: String, responderCanal: (String) -> Unit) {
        val req = try {
            JSONObject(payloadJson)
        } catch (_: Exception) {
            responderCanal(JSONObject().put("ok", false).put("erro", "json_invalido").toString())
            return
        }
        val idChamada = req.optString("id", "").takeIf { RE_ID_CHAMADA.matches(it) }
        val respondeu = AtomicBoolean(false)
        val responder: (String) -> Unit = { json ->
            if (respondeu.compareAndSet(false, true)) {
                responderCanal(
                    if (idChamada == null) {
                        json
                    } else {
                        try {
                            JSONObject(json).put("ponte_id", idChamada).toString()
                        } catch (_: Exception) {
                            JSONObject().put("ok", false).put("erro", "resposta_invalida").put("ponte_id", idChamada).toString()
                        }
                    }
                )
            }
        }
        try {
            despacharCanal(req, responder)
        } catch (_: Exception) {
            responder(JSONObject().put("ok", false).put("erro", "erro_interno").toString())
        }
    }

    private fun despacharCanal(req: JSONObject, responder: (String) -> Unit) {
        val pluginAlvo = req.optString("plugin", "OrquestradorBridge")
        try {
            validarPluginAutorizado(pluginAlvo)
        } catch (_: SecurityException) {
            responder(JSONObject().put("ok", false).put("erro", "permissao_negada").toString())
            return
        }
        val metodo = req.optString("metodo", "")
        val args = req.optJSONObject("args") ?: JSONObject()
        when (metodo) {
            "auth.estadoSessao" -> {
                val cofre = abrirCofreCifrado()
                responder(
                    JSONObject()
                        .put("autenticado", !cofre.getString(CHAVE_ACCESS_TOKEN, null).isNullOrEmpty())
                        .put("aparelho_id", cofre.getString(CHAVE_APARELHO_ID, null))
                        .put("escopo", cofre.getString(CHAVE_ESCOPO, null))
                        .put("host_base", cofre.getString(CHAVE_HOST_BASE, null))
                        .toString()
                )
            }
            "auth.confirmarNivel3" -> {
                confirmarNivel3(args.optString("desafio_id", ""), args.optString("tentativa", "")) { res -> responder(res.toString()) }
            }
            "auth.cancelarNivel3" -> {
                val ok = cancelarNivel3(args.optString("desafio_id", ""), args.optString("tentativa", ""))
                responder(JSONObject().put("ok", ok).toString())
            }
            "auth.sair" -> {
                sair(aoFalhar = { erro -> responder(JSONObject().put("ok", false).put("erro", erro).toString()) }) {
                    responder(JSONObject().put("ok", true).toString())
                }
            }
            "privacidade.definirTelaSegura" -> {
                val ativa = args.optBoolean("ativa", false)
                (activity as? MainActivity)?.aplicarFlagSecure(ativa)
                responder(JSONObject().put("ok", true).put("ativa", ativa).toString())
            }
            "privacidade.copiarSensivel" -> {
                copiarSensivel(args.optString("texto", ""), args.optInt("ttl_s", 60))
                responder(JSONObject().put("ok", true).toString())
            }
            "navegacao.abrirExterno" -> {
                val url = args.optString("url", "")
                val d = UrlGuardaAndroid.validarUrlExterna(url)
                if (d.permitida) {
                    abrirUrlEmCustomTabs(d.urlNormalizada!!)
                    responder(JSONObject().put("ok", true).toString())
                } else {
                    responder(JSONObject().put("ok", false).put("erro", "url_bloqueada").toString())
                }
            }
            "navegacao.abrirAppIsolado" -> {
                abrirAppIsolado(args.optString("slug", "")) { ok ->
                    responder(JSONObject().put("ok", ok).toString())
                }
            }
            "api.chamar" -> {
                val metodoHttp = args.optString("metodo", "GET").uppercase(Locale.ROOT)
                if (metodoHttp !in METODOS_HTTP_PERMITIDOS) {
                    responder(JSONObject().put("ok", false).put("erro", "metodo_invalido").toString())
                    return
                }
                val rota = args.optString("rota", "")
                if (!UrlGuardaAndroid.validarRotaNativa(rota)) {
                    responder(JSONObject().put("ok", false).put("erro", "rota_proibida").toString())
                    return
                }
                // Achado #6 (R1-MOB-17): valida estritamente tipo String de visto_ate_evento_id e origem_entrada
                val vistoBruto = if (args.has("visto_ate_evento_id") && !args.isNull("visto_ate_evento_id")) {
                    val v = args.get("visto_ate_evento_id")
                    if (v !is String || !UrlGuardaAndroid.validarCursorVersionado(v)) {
                        responder(JSONObject().put("ok", false).put("erro", "cursor_invalido").toString())
                        return
                    }
                    v
                } else null

                val origemBruta = if (args.has("origem_entrada") && !args.isNull("origem_entrada")) {
                    val o = args.get("origem_entrada")
                    if (o !is String || o !in ORIGENS_ENTRADA_PERMITIDAS) {
                        responder(JSONObject().put("ok", false).put("erro", "origem_invalida").toString())
                        return
                    }
                    o
                } else null

                val host = obterHostPareado() ?: run {
                    responder(JSONObject().put("ok", false).put("erro", "nao_autenticado").toString())
                    return
                }

                // Achado #6: inclui visto_ate_evento_id e origem_entrada no corpo HTTP sem fabricar/inflar nem promover a "app"
                val corpoFinal = if (metodoHttp != "GET" && metodoHttp != "HEAD") {
                    val base = args.optJSONObject("corpo")?.let { JSONObject(it.toString()) }
                    if (base != null || vistoBruto != null || origemBruta != null) {
                        val obj = base ?: JSONObject()
                        if (vistoBruto != null) obj.put("visto_ate_evento_id", vistoBruto)
                        if (origemBruta != null) obj.put("origem_entrada", origemBruta)
                        obj
                    } else null
                } else null

                val ik = args.optString("idempotency_key", "").ifEmpty { null }
                naRede({ erro -> responder(JSONObject().put("ok", false).put("erro", erro).toString()) }) {
                    val res = executarHttpAutenticado(metodoHttp, host, rota, corpoFinal, ik)
                    responder(res.toString())
                }
            }
            else -> responder(JSONObject().put("ok", false).put("erro", "metodo_desconhecido").toString())
        }
    }

    private fun executarHttpAutenticado(
        metodo: String,
        host: String,
        rota: String,
        corpo: JSONObject?,
        idempotencyKey: String? = null,
        jaTentouRenovar: Boolean = false
    ): JSONObject {
        val metodoNorm = metodo.uppercase(Locale.ROOT)
        if (metodoNorm !in METODOS_HTTP_PERMITIDOS || !UrlGuardaAndroid.validarRotaNativa(rota)) {
            return JSONObject().put("ok", false).put("status", 400)
        }
        val urlCompleta = "https://$host$rota"
        return try {
            val conn = (URL(urlCompleta).openConnection() as HttpURLConnection).apply {
                requestMethod = metodoNorm
                connectTimeout = PRAZO_CONEXAO_MS
                readTimeout = PRAZO_LEITURA_MS
                instanceFollowRedirects = false
                useCaches = false
                setRequestProperty("Accept", "application/json")
                if (!idempotencyKey.isNullOrBlank()) {
                    setRequestProperty("Idempotency-Key", idempotencyKey)
                }
                // Anti-CSRF em camada (Onda 3): toda mutação manda `X-Nucleo-Acao: 1`, como o portal (api.js).
                if (metodoNorm != "GET" && metodoNorm != "HEAD") {
                    setRequestProperty("X-Nucleo-Acao", "1")
                }
                anexarAutenticacaoNativa(this, metodoNorm, urlCompleta)
                if (corpo != null && metodoNorm != "GET" && metodoNorm != "HEAD") {
                    doOutput = true
                    setRequestProperty("Content-Type", "application/json")
                    outputStream.use { it.write(corpo.toString().toByteArray(StandardCharsets.UTF_8)) }
                }
            }
            val status = conn.responseCode
            val texto = try {
                (if (status in 200..299) conn.inputStream else conn.errorStream)
                    ?.bufferedReader(StandardCharsets.UTF_8)?.use { it.readText() } ?: ""
            } catch (_: Exception) {
                ""
            }
            if (status == 401) {
                if (texto.contains("aparelho_revogado")) {
                    tratarAparelhoRevogado("aparelho_revogado")
                    return JSONObject().put("ok", false).put("status", 401).put("erro", "aparelho_revogado")
                }
                if (!jaTentouRenovar && tentarRotacionarRefreshToken(host)) {
                    return executarHttpAutenticado(metodoNorm, host, rota, corpo, idempotencyKey, jaTentouRenovar = true)
                }
            }
            JSONObject()
                .put("ok", status in 200..299)
                .put("status", status)
                .put("dados", try { JSONObject(texto) } catch (_: Exception) { JSONObject.NULL })
        } catch (_: Exception) {
            JSONObject().put("ok", false).put("status", 0)
        }
    }

    private fun anexarAutenticacaoNativa(conn: HttpURLConnection, metodo: String, url: String) {
        val token = abrirCofreCifrado().getString(CHAVE_ACCESS_TOKEN, null) ?: return
        conn.setRequestProperty("Authorization", "Bearer $token")
        conn.setRequestProperty("DPoP", assinarProvaDpop(metodo.uppercase(Locale.ROOT), url, token))
    }

    /**
     * CM-11.2 / M-05 (Achado #4): gera prova DPoP ES256 válida com claim `ath = base64url(SHA-256(token))`
     * e assinatura convertida de ASN.1 DER para IEEE P1363 64 bytes (r || s).
     */
    private fun assinarProvaDpop(htm: String, htu: String, tokenVinculado: String): String {
        garantirChaveHardware(ALIAS_CHAVE_DPOP, exigirBiometria = false)
        val ks = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        val chavePrivada = ks.getKey(ALIAS_CHAVE_DPOP, null) as PrivateKey
        val b64 = Base64.getUrlEncoder().withoutPadding()
        val ath = b64.encodeToString(
            MessageDigest.getInstance("SHA-256").digest(tokenVinculado.toByteArray(StandardCharsets.UTF_8))
        )
        val header = b64.encodeToString(
            JSONObject().put("typ", "dpop+jwt").put("alg", "ES256").toString().toByteArray(StandardCharsets.UTF_8)
        )
        val payload = b64.encodeToString(
            JSONObject()
                .put("jti", UUID.randomUUID().toString())
                .put("htm", htm)
                .put("htu", htu.substringBefore('?'))
                .put("iat", System.currentTimeMillis() / 1000L)
                .put("ath", ath)
                .toString()
                .toByteArray(StandardCharsets.UTF_8)
        )
        val entrada = "$header.$payload"
        val der = Signature.getInstance("SHA256withECDSA").apply {
            initSign(chavePrivada)
            update(entrada.toByteArray(StandardCharsets.UTF_8))
        }.sign()
        val p1363 = derParaIeeeP1363(der, 32)
        return "$entrada.${b64.encodeToString(p1363)}"
    }

    /** W-133 (Achado #13): consulta a pilha JS de 4 níveis antes de acionar duplo toque para sair. */
    fun despacharBotaoVoltar(callback: (Boolean) -> Unit) {
        val wv = bridge?.webView
        if (wv == null) {
            callback(false)
            return
        }
        handlerPrincipal.post {
            wv.evaluateJavascript(
                "(function(){try{return !!(window.__orqVoltar&&window.__orqVoltar().consumido);}catch(e){return false;}})()"
            ) { resultado ->
                callback(resultado == "true")
            }
        }
    }

    /** R2-7 / R2-5: retém push:abrir até ser consumido pelo JS (cold start seguro). */
    fun emitirNavegacaoDeepLink(caminhoValidado: String, acao: String? = null, ref: String? = null) {
        val payload = JSONObject().put("rota_destino", caminhoValidado)
        if (!acao.isNullOrBlank()) payload.put("acao", acao)
        if (!ref.isNullOrBlank()) payload.put("ref", ref)
        emitirEventoJs("push:abrir", payload, reterAteConsumido = true)
    }

    fun registrarCompartilhamentoPendente(texto: String?, uris: List<Uri>, limiteBytesPorArquivo: Long) {
        executorRede.execute {
            val dir = File(contextoSeguro().cacheDir, "share_pendente").apply { mkdirs() }
            var aceitos = 0
            val buf = ByteArray(64 * 1024)
            for ((idx, uri) in uris.withIndex()) {
                val destino = File(dir, "item_$idx.bin")
                var total = 0L
                var estourou = false
                contextoSeguro().contentResolver.openInputStream(uri)?.use { entrada ->
                    destino.outputStream().use { saida ->
                        while (true) {
                            val lidos = entrada.read(buf)
                            if (lidos <= 0) break
                            total += lidos
                            if (total > limiteBytesPorArquivo) {
                                estourou = true
                                break
                            }
                            saida.write(buf, 0, lidos)
                        }
                    }
                } ?: continue
                if (estourou || total == 0L) {
                    destino.delete()
                } else {
                    aceitos++
                }
            }
            if (aceitos > 0 || !texto.isNullOrBlank()) {
                // R2-7: retainUntilConsumed = true para não perder share em partida a frio
                emitirEventoJs("share:recebido", JSONObject().put("quantidade", aceitos), reterAteConsumido = true)
            }
        }
    }

    private fun emitirEventoJs(evento: String, dados: JSONObject, reterAteConsumido: Boolean = false) {
        if (bridge == null) return
        notifyListeners(evento, JSObject.fromJSONObject(dados), reterAteConsumido)
    }

    private fun respostaErroMidia(status: Int, motivo: String): WebResourceResponse {
        return WebResourceResponse(
            "text/plain",
            "utf-8",
            status,
            motivo,
            mapOf(
                "X-Content-Type-Options" to "nosniff",
                "Cache-Control" to "no-store",
                "Referrer-Policy" to "no-referrer",
                "Cross-Origin-Resource-Policy" to "same-origin",
                "X-DNS-Prefetch-Control" to "off"
            ),
            ByteArrayInputStream(ByteArray(0))
        )
    }
}
