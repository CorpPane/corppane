package com.orquestrador.mobile

import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

/**
 * R5-1: contrato do Nível 3 nativo com o servidor, sem dependência do Android (teste em JVM pura).
 *
 * - GET `/api/v1/auth/nivel3/desafios/{id}` devolve `resumo_canonico` e `acao_hash_sha256`
 *   (`crates/servico/src/c3_pessoas.rs`), nunca `resumo_oficial`/`hash_acao`.
 * - A casca assina [montarMensagem]: os mesmos bytes de `montar_mensagem_nivel3_aparelho`
 *   (`crates/clientes-nativos/src/verificadores.rs`): `"nivel3/biometria-aparelho/v1\0"` seguido de
 *   `desafio_id` e `acao_hash_sha256`, cada um com o comprimento em u32 big-endian na frente.
 * - POST `.../confirmar` leva só `{"metodo":"aparelho","assinatura_aparelho":"<Base64URL r||s>"}`
 *   (`CorpoConfirmar` tem `deny_unknown_fields`).
 * - R5-3: o registro de cancelamento é por tentativa (`desafio_id` + `tentativa`), não por desafio.
 * - Atestação (Android com a atestação do Google): [vinculoV2Android] é o desafio da geração da chave,
 *   [codificarCadeia] monta a `atestacao` e [corpoAtestacao] o POST; [atestacaoVigente] diz se dá para usar a chave.
 */
object Nivel3Contrato {
    const val DOMINIO_MENSAGEM = "nivel3/biometria-aparelho/v1\u0000"
    private val RE_DESAFIO = Regex("^[A-Za-z0-9_-]{8,128}$")
    private val RE_TENTATIVA = Regex("^[A-Za-z0-9_-]{0,64}$")
    private val RE_HASH = Regex("^[0-9a-f]{64}$")

    fun desafioValido(id: String): Boolean = RE_DESAFIO.matches(id)

    fun tentativaValida(t: String): Boolean = RE_TENTATIVA.matches(t)

    /** `acao_hash_sha256` do servidor: 64 hex minúsculos (o que entra na mensagem, byte a byte). */
    fun hashValido(h: String): Boolean = RE_HASH.matches(h)

    /** R1-1: o GET anuncia `metodos_aceitos`; sem `aparelho` (flag do servidor desligada) a casca não abre o prompt. */
    fun aceitaAparelho(metodosAceitos: List<String>?): Boolean = metodosAceitos?.contains("aparelho") == true

    /** Chave do registro de cancelamento: uma por tentativa; casca sem `tentativa` (JS antigo) cai em "". */
    fun chaveTentativa(desafioId: String, tentativa: String): String = "$desafioId|$tentativa"

    private fun anexarCampo(buf: ByteBuffer, dados: ByteArray) {
        buf.putInt(dados.size)
        buf.put(dados)
    }

    /** `montar_mensagem_nivel3_aparelho(desafio_id, acao_hash_sha256)` do servidor. */
    fun montarMensagem(desafioId: String, acaoHashSha256: String): ByteArray {
        val dominio = DOMINIO_MENSAGEM.toByteArray(StandardCharsets.UTF_8)
        val id = desafioId.toByteArray(StandardCharsets.UTF_8)
        val hash = acaoHashSha256.toByteArray(StandardCharsets.UTF_8)
        val buf = ByteBuffer.allocate(dominio.size + 4 + id.size + 4 + hash.size) // big-endian por padrão
        buf.put(dominio)
        anexarCampo(buf, id)
        anexarCampo(buf, hash)
        return buf.array()
    }

    /** Corpo do POST `.../confirmar` pelo método `aparelho`. */
    fun corpoConfirmar(assinaturaB64Url: String): Map<String, String> =
        linkedMapOf("metodo" to "aparelho", "assinatura_aparelho" to assinaturaB64Url)

    // ---------------------------------------------------------------- atestação

    const val DOMINIO_VINCULO_V2 = "aparelho/atestacao/v2/android\u0000"
    const val FORMATO_ATESTACAO = "android_key_attestation"
    const val ALGORITMO = "p256"
    private val RE_NONCE = Regex("^[A-Za-z0-9_-]{16,128}$")

    /** `nonce` do `POST /api/v1/aparelhos/atestacao/desafio`: Base64URL de 32 bytes (43 caracteres). */
    fun nonceValido(n: String): Boolean = RE_NONCE.matches(n)

    /**
     * `montar_vinculo_atestacao_v2_android` do servidor (`crates/clientes-nativos/src/atestacao.rs`):
     * SHA-256 de `"aparelho/atestacao/v2/android\0"` + `aparelho_id`, `desafio_id`, `nonce` e `algoritmo`, cada um
     * com o comprimento em u32 big-endian na frente. É o `setAttestationChallenge` da chave do Nível 3: entra na
     * geração, quando a chave pública ainda não existe (por isso o v2 não leva a chave; o servidor confere a chave
     * pelo certificado folha).
     */
    fun vinculoV2Android(aparelhoId: String, desafioId: String, nonce: String): ByteArray {
        val dominio = DOMINIO_VINCULO_V2.toByteArray(StandardCharsets.UTF_8)
        val campos = listOf(aparelhoId, desafioId, nonce, ALGORITMO).map { it.toByteArray(StandardCharsets.UTF_8) }
        val buf = ByteBuffer.allocate(dominio.size + campos.sumOf { 4 + it.size })
        buf.put(dominio)
        campos.forEach { anexarCampo(buf, it) }
        return MessageDigest.getInstance("SHA-256").digest(buf.array())
    }

    /** A `atestacao`: cada certificado DER (folha primeiro) com o comprimento em u32 big-endian na frente. */
    fun codificarCadeia(cadeia: List<ByteArray>): ByteArray {
        val buf = ByteBuffer.allocate(cadeia.sumOf { 4 + it.size })
        cadeia.forEach { anexarCampo(buf, it) }
        return buf.array()
    }

    /** Corpo do `POST /api/v1/aparelhos/atestacao` (`CorpoAtestacao` tem `deny_unknown_fields`). */
    fun corpoAtestacao(
        desafioId: String,
        nonce: String,
        chavePublicaB64Url: String,
        atestacaoB64Url: String
    ): Map<String, String> = linkedMapOf(
        "desafio_id" to desafioId,
        "nonce" to nonce,
        "formato" to FORMATO_ATESTACAO,
        "algoritmo" to ALGORITMO,
        "chave_publica" to chavePublicaB64Url,
        "atestacao" to atestacaoB64Url
    )

    /** Chave pública P-256 em SEC1 não comprimido (65 bytes: `04 || x || y`, cada coordenada com 32 bytes). */
    fun sec1NaoComprimido(x: BigInteger, y: BigInteger): ByteArray {
        fun coordenada(v: BigInteger): ByteArray {
            val b = v.toByteArray()
            return when {
                b.size == 32 -> b
                b.size > 32 -> b.copyOfRange(b.size - 32, b.size)
                else -> ByteArray(32 - b.size) + b
            }
        }
        return byteArrayOf(0x04) + coordenada(x) + coordenada(y)
    }

    /**
     * A chave do Nível 3 só vale para o método `aparelho` se a atestação aceita pelo servidor for desta chave e
     * estiver no prazo (`valida_ate` da resposta, com 5 min de folga). Sem isso, atesta de novo antes do prompt.
     */
    fun atestacaoVigente(chaveAtestada: String?, chaveAtual: String?, validaAteS: Long, agoraS: Long): Boolean =
        chaveAtestada != null && chaveAtestada == chaveAtual && agoraS + 300 < validaAteS

    /**
     * N2 (parecer R1 da atestação): o motivo que volta ao JS quando a atestação não deu. A lista de revogação do
     * Google fora do ar (`503 atestacao_revogacao_indisponivel`) vira `atestacao_indisponivel` (tentar depois);
     * qualquer outra falha, `atestacao_ausente`. Os dois levam a tela à Passkey.
     */
    fun motivoFalhaAtestacao(falha: String): String =
        if (falha == "atestacao_revogacao_indisponivel") "atestacao_indisponivel" else "atestacao_ausente"

    /**
     * M1(b): o `/confirmar` também confere a lista de revogação a cada uso; sem ela o servidor responde `503
     * atestacao_revogacao_indisponivel`, que vai à tela como `atestacao_indisponivel` (Passkey). Os demais
     * motivos seguem como vieram.
     */
    fun motivoParaATela(motivo: String): String =
        if (motivo == "atestacao_revogacao_indisponivel") "atestacao_indisponivel" else motivo
}
