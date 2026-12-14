package com.orquestrador.mobile

import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.net.Uri
import androidx.core.app.NotificationCompat
import com.google.firebase.messaging.FirebaseMessagingService
import com.google.firebase.messaging.RemoteMessage

/**
 * Serviço FCM Android estritamente data-only (W-125 / CM-24 / M-16 — Achados #9 e R2-5).
 *
 * - Recusa qualquer mensagem que contenha bloco `notification` (envelope deve ser 100% data-only).
 * - Valida esquema fechado `{ ref, cat, n }` com `cat` em `duvida | permissao | aviso | entrega | leitura`.
 * - Cria explicitamente o `NotificationChannel("orq_pendencias_v1", ...)` (idempotente, `minSdk 26`).
 * - Monta `PendingIntent` com o host pareado real (ou intent interno explícito validado), jamais `https://localhost`,
 *   e diferencia o `PendingIntent` de "Abrir" do botão "Negar" (ação Nível 1 com `setAuthenticationRequired(true)`).
 */
class OrquestradorFirebaseMessagingService : FirebaseMessagingService() {

    companion object {
        const val CANAL_PENDENCIAS = "orq_pendencias_v1"
        const val ACTION_ABRIR_NOTIFICACAO = "com.orquestrador.mobile.ACTION_ABRIR_NOTIFICACAO"
        const val ACTION_NEGAR_PERMISSAO = "com.orquestrador.mobile.ACTION_NEGAR_PERMISSAO"
        const val EXTRA_ROTA_DESTINO_PUSH = "orq_rota_destino_push"
        const val EXTRA_ACAO_PUSH = "orq_acao_push"
        const val EXTRA_REF_PUSH = "orq_ref_push"
        const val ACAO_ABRIR = "abrir"
        const val ACAO_NEGAR = "negar"

        /** Nome do produto que a pessoa vê; o rótulo do app vem de `@string/app_name`, com o mesmo valor. */
        const val NOME_PRODUTO = "CorpPane"
        private const val TEXTO_NEUTRO = "Pendência nova no $NOME_PRODUTO"
        private val RE_REF_VALIDA = Regex("^[A-Za-z0-9_-]{8,128}$")
        // CM-24.1 / M-16: lista fechada de categorias de alerta + leitura silenciosa
        val CATEGORIAS_PERMITIDAS = setOf("duvida", "permissao", "aviso", "entrega", "leitura")

        fun validarRefPush(ref: String?): Boolean = ref != null && RE_REF_VALIDA.matches(ref)

        /** R2-5: garante o NotificationChannel obrigatório em Android 8–16 (`minSdk 26`). */
        fun garantirCanalNotificacao(nm: NotificationManager) {
            val canal = NotificationChannel(
                CANAL_PENDENCIAS,
                "Pendências do $NOME_PRODUTO",
                NotificationManager.IMPORTANCE_HIGH
            ).apply {
                description = "Avisos de dúvidas, permissões e entregas do $NOME_PRODUTO"
                lockscreenVisibility = NotificationCompat.VISIBILITY_PRIVATE
            }
            nm.createNotificationChannel(canal)
        }
    }

    override fun onCreate() {
        super.onCreate()
        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        garantirCanalNotificacao(nm)
    }

    override fun onMessageReceived(remoteMessage: RemoteMessage) {
        // CM-24.1 / M-16: rejeita payload que contenha bloco `notification`
        if (remoteMessage.notification != null) return

        val dados = remoteMessage.data
        val ref = dados["ref"] ?: return
        val cat = dados["cat"] ?: return
        val contagem = dados["n"]?.toIntOrNull() ?: return

        if (!RE_REF_VALIDA.matches(ref) || cat !in CATEGORIAS_PERMITIDAS || contagem < 0) return

        val nm = getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        garantirCanalNotificacao(nm)

        if (cat == "leitura") {
            if (contagem == 0) nm.cancelAll()
            return
        }

        // Rota padrão por categoria (validada contra Open Redirect W-92)
        val rotaPadrao = when (cat) {
            "duvida" -> "/orq/por-ti?tipo=duvida&ref=$ref"
            "permissao" -> "/orq/por-ti?tipo=permissao&ref=$ref"
            "entrega" -> "/orq/por-ti?tipo=subir&ref=$ref"
            else -> "/orq/por-ti?ref=$ref"
        }
        val rotaSegura = UrlGuardaAndroid.validarCaminhoDeepLink(rotaPadrao) ?: "/orq/por-ti"

        val hostPareado = OrquestradorBridgePlugin.obterHostPareadoSeguro(this)
        val intentAbrir = criarIntentNotificacao(
            hostPareado = hostPareado,
            rotaSegura = rotaSegura,
            acaoInterna = ACTION_ABRIR_NOTIFICACAO,
            acaoLogica = ACAO_ABRIR,
            ref = ref
        )
        val pendingAbrir = PendingIntent.getActivity(
            this,
            "$ref:abrir".hashCode(),
            intentAbrir,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val versaoPublicaNeutra = NotificationCompat.Builder(this, CANAL_PENDENCIAS)
            .setContentTitle(NOME_PRODUTO)
            .setContentText(TEXTO_NEUTRO)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .build()

        val builder = NotificationCompat.Builder(this, CANAL_PENDENCIAS)
            .setContentTitle(NOME_PRODUTO)
            .setContentText(TEXTO_NEUTRO)
            .setSmallIcon(android.R.drawable.ic_dialog_info)
            .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
            .setPublicVersion(versaoPublicaNeutra)
            .setContentIntent(pendingAbrir)
            .setNumber(contagem)
            .setAutoCancel(true)

        if (cat == "permissao") {
            // CM-24 / CM-27 / R2-5: ação Nível 1 com PendingIntent próprio e distinto de "Abrir", exigindo aparelho desbloqueado
            val rotaNegar = UrlGuardaAndroid.validarCaminhoDeepLink("/orq/por-ti?tipo=permissao&acao=negar&ref=$ref")
                ?: "/orq/por-ti"
            val intentNegar = criarIntentNotificacao(
                hostPareado = hostPareado,
                rotaSegura = rotaNegar,
                acaoInterna = ACTION_NEGAR_PERMISSAO,
                acaoLogica = ACAO_NEGAR,
                ref = ref
            )
            val pendingNegar = PendingIntent.getActivity(
                this,
                "$ref:negar".hashCode(),
                intentNegar,
                PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
            )
            val acaoNegar = NotificationCompat.Action.Builder(0, "Negar", pendingNegar)
                .setAuthenticationRequired(true)
                .build()
            builder.addAction(acaoNegar)
        }

        nm.notify(ref.hashCode(), builder.build())
    }

    /**
     * R2-5: nunca gera URI `https://localhost`; usa o host pareado real em HTTPS (quando disponível
     * e validado por `UrlGuardaAndroid`) ou `Intent` explícito interno validado por `MainActivity`.
     */
    private fun criarIntentNotificacao(
        hostPareado: String?,
        rotaSegura: String,
        acaoInterna: String,
        acaoLogica: String,
        ref: String
    ): Intent {
        val intent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra(EXTRA_ROTA_DESTINO_PUSH, rotaSegura)
            putExtra(EXTRA_ACAO_PUSH, acaoLogica)
            putExtra(EXTRA_REF_PUSH, ref)
        }
        if (acaoInterna == ACTION_ABRIR_NOTIFICACAO && hostPareado != null) {
            val candidato = "https://$hostPareado$rotaSegura"
            val decisao = UrlGuardaAndroid.validarUrlPermitida(candidato, setOf(hostPareado))
            if (decisao.permitida && decisao.urlNormalizada != null) {
                intent.action = Intent.ACTION_VIEW
                intent.data = Uri.parse(decisao.urlNormalizada)
                return intent
            }
        }
        intent.action = acaoInterna
        return intent
    }

    override fun onNewToken(token: String) {
        // CM-25.1: nunca gravar token de push em logs nem expor ao JS
    }
}
