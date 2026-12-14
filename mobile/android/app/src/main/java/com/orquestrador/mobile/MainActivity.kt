package com.orquestrador.mobile

import android.content.Intent
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import android.widget.Toast
import androidx.activity.OnBackPressedCallback
import androidx.core.view.ViewCompat
import androidx.core.view.WindowInsetsCompat
import com.getcapacitor.BridgeActivity
import java.io.File

/**
 * Activity principal da casca Capacitor 8 Android (W-120..W-135 / CM-40..CM-46).
 *
 * - Sec-W3 / CM-42.1 (Achado #1 / R2-1): registra OrquestradorBridgePlugin e os bloqueios fail-closed
 *   de CapacitorHttp/CapacitorCookies ANTES de super.onCreate(savedInstanceState), para que
 *   OrquestradorBridgePlugin.load() remova CapacitorCookiesAndroidInterface, limpe CookieHandler,
 *   aplique flags Sec-W9, registre o BridgeWebViewClient endurecido via b.setWebViewClient(...) e
 *   o canal WebMessageListener ANTES do 1º loadUrl.
 * - Utiliza exclusivamente a instância real do plugin gerenciada pelo Bridge (zero segunda instância).
 * - W-131 / W-133 / CM-46: WindowInsetsCompat (targetSdk 36) e OnBackPressedDispatcher de 4 níveis.
 * - Sec-W6 / W-129 / R2-5 / R2-7: evita processamento duplicado do Intent de partida a frio
 *   (já despachado por BridgeActivity.load() -> onNewIntent) e preserva encodedPath + encodedQuery + encodedFragment.
 */
class MainActivity : BridgeActivity() {

    companion object {
        private const val MAX_ARQUIVOS_SHARE = 10
        private const val MAX_BYTES_ARQUIVO_SHARE = 100L * 1024L * 1024L
        private const val JANELA_SAIDA_DUPLO_TOQUE_MS = 2000L
    }

    private var ultimoToqueVoltarRaizMs: Long = 0L
    // R2-7: deduplicação defensiva contra reprocessamento do mesmo Intent
    private var ultimoIntentProcessado: Intent? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        // Sec-W3 / CM-40.4 (Achados #1 e #2): registra a ponte e sobrescreve CapacitorHttp/CapacitorCookies
        // com implementações fail-closed ANTES de super.onCreate (antes de Bridge.load() / 1º loadUrl).
        registerPlugin(OrquestradorBridgePlugin::class.java)
        registerPlugin(CapacitorHttpBloqueadoPlugin::class.java)
        registerPlugin(CapacitorCookiesBloqueadoPlugin::class.java)
        super.onCreate(savedInstanceState)

        val webView = bridge?.webView ?: return
        configurarInsetsEdgeToEdge(webView)
        configurarPilhaVoltarQuatroNiveis()

        // R2-7: BridgeActivity.load() já chama onNewIntent(getIntent()) durante super.onCreate().
        // Chamada de reserva somente se o Intent inicial ainda não tiver sido processado.
        intent?.let { processarIntentEntrada(it) }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        processarIntentEntrada(intent)
    }

    /** Obtém a instância única real gerenciada pelo Bridge (com notifyListeners ativo). */
    fun obterPonteAtiva(): OrquestradorBridgePlugin? {
        return bridge?.getPlugin("OrquestradorBridge")?.instance as? OrquestradorBridgePlugin
    }

    private fun configurarInsetsEdgeToEdge(webView: android.webkit.WebView) {
        // W-131 / CM-46.2: insets de sistema, recorte e IME geridos na casca nativa (targetSdk 36)
        ViewCompat.setOnApplyWindowInsetsListener(webView) { view, windowInsets ->
            val barras = windowInsets.getInsets(
                WindowInsetsCompat.Type.systemBars() or
                    WindowInsetsCompat.Type.displayCutout() or
                    WindowInsetsCompat.Type.ime()
            )
            view.setPadding(barras.left, barras.top, barras.right, barras.bottom)
            WindowInsetsCompat.CONSUMED
        }
    }

    private fun configurarPilhaVoltarQuatroNiveis() {
        // W-133 / CM-46.3 (Achado #13): consulta pilha JS de 4 níveis e exibe Toast próprio no duplo toque
        onBackPressedDispatcher.addCallback(this, object : OnBackPressedCallback(true) {
            override fun handleOnBackPressed() {
                val ponte = obterPonteAtiva()
                if (ponte == null) {
                    tratarDuploToqueSair()
                    return
                }
                ponte.despacharBotaoVoltar { consumido ->
                    if (!consumido) {
                        tratarDuploToqueSair()
                    }
                }
            }
        })
    }

    private fun tratarDuploToqueSair() {
        val agora = System.currentTimeMillis()
        if (agora - ultimoToqueVoltarRaizMs <= JANELA_SAIDA_DUPLO_TOQUE_MS) {
            moveTaskToBack(true)
        } else {
            ultimoToqueVoltarRaizMs = agora
            runOnUiThread {
                Toast.makeText(this, "Toque novamente para sair", Toast.LENGTH_SHORT).show()
            }
        }
    }

    private fun processarIntentEntrada(intent: Intent) {
        // R2-7: evita processamento duplo quando BridgeActivity.load() dispara onNewIntent(getIntent())
        if (intent === ultimoIntentProcessado) return
        val ponte = obterPonteAtiva() ?: return
        ultimoIntentProcessado = intent

        when (intent.action) {
            Intent.ACTION_VIEW -> {
                // Sec-W6 / CM-43.1 (Achado #10): preserva path + query + fragment (ex.: /conversas/nova#rascunho=<id>)
                val uri = intent.data ?: return
                val hostPareado = ponte.obterHostPareado() ?: return
                val decisao = UrlGuardaAndroid.validarUrlPermitida(uri.toString(), setOf(hostPareado))
                if (!decisao.permitida) return

                val caminhoBruto = buildString {
                    append(uri.encodedPath ?: "")
                    uri.encodedQuery?.takeIf { it.isNotEmpty() }?.let { append('?').append(it) }
                    uri.encodedFragment?.takeIf { it.isNotEmpty() }?.let { append('#').append(it) }
                }
                val destinoValidado = UrlGuardaAndroid.validarCaminhoDeepLink(caminhoBruto) ?: return
                val acaoPush = intent.getStringExtra(OrquestradorFirebaseMessagingService.EXTRA_ACAO_PUSH)
                    ?.takeIf { it == OrquestradorFirebaseMessagingService.ACAO_ABRIR || it == OrquestradorFirebaseMessagingService.ACAO_NEGAR }
                val refPush = intent.getStringExtra(OrquestradorFirebaseMessagingService.EXTRA_REF_PUSH)
                    ?.takeIf { OrquestradorFirebaseMessagingService.validarRefPush(it) }
                ponte.emitirNavegacaoDeepLink(destinoValidado, acao = acaoPush, ref = refPush)
            }
            OrquestradorFirebaseMessagingService.ACTION_ABRIR_NOTIFICACAO,
            OrquestradorFirebaseMessagingService.ACTION_NEGAR_PERMISSAO -> {
                // R2-5: Intent explícito de notificação local (diferencia "Abrir" vs "Negar", nunca usa https://localhost)
                val rotaBruta = intent.getStringExtra(OrquestradorFirebaseMessagingService.EXTRA_ROTA_DESTINO_PUSH)
                    ?: return
                val destinoValidado = UrlGuardaAndroid.validarCaminhoDeepLink(rotaBruta) ?: return
                val acao = if (intent.action == OrquestradorFirebaseMessagingService.ACTION_NEGAR_PERMISSAO) {
                    OrquestradorFirebaseMessagingService.ACAO_NEGAR
                } else {
                    OrquestradorFirebaseMessagingService.ACAO_ABRIR
                }
                val ref = intent.getStringExtra(OrquestradorFirebaseMessagingService.EXTRA_REF_PUSH)
                    ?.takeIf { OrquestradorFirebaseMessagingService.validarRefPush(it) }
                ponte.emitirNavegacaoDeepLink(destinoValidado, acao = acao, ref = ref)
            }
            Intent.ACTION_SEND, Intent.ACTION_SEND_MULTIPLE -> {
                // W-129: Share Target grava em pasta privada temporária (<= 10 arquivos, <= 100 MiB) sem auto-envio
                val uris = coletarUrisCompartilhadas(intent).take(MAX_ARQUIVOS_SHARE)
                val texto = intent.getStringExtra(Intent.EXTRA_TEXT)
                ponte.registrarCompartilhamentoPendente(
                    texto = texto,
                    uris = uris,
                    limiteBytesPorArquivo = MAX_BYTES_ARQUIVO_SHARE
                )
            }
        }
    }

    private fun coletarUrisCompartilhadas(intent: Intent): List<Uri> {
        return if (intent.action == Intent.ACTION_SEND) {
            val unico = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableExtra(Intent.EXTRA_STREAM)
            }
            listOfNotNull(unico)
        } else {
            val varios = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM, Uri::class.java)
            } else {
                @Suppress("DEPRECATION")
                intent.getParcelableArrayListExtra(Intent.EXTRA_STREAM)
            }
            varios ?: emptyList()
        }
    }

    fun aplicarFlagSecure(ativa: Boolean) {
        // Sec-W8 / CM-43.2: protege QR, código curto, SAS, recuperação e segredos de cofre
        runOnUiThread {
            if (ativa) {
                window.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
            } else {
                window.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }

    fun limparDiretorioTemporarioShare() {
        val dir = File(cacheDir, "share_pendente")
        if (dir.exists()) dir.deleteRecursively()
    }
}
