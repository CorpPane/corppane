package com.orquestrador.mobile

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Test
import java.math.BigInteger
import java.security.KeyFactory
import java.security.Signature
import java.security.spec.ECPoint
import java.security.spec.ECPublicKeySpec
import java.security.AlgorithmParameters
import java.security.spec.ECGenParameterSpec
import java.security.spec.ECParameterSpec

/**
 * R1-2: vetor de `s` alto comum com `crates/clientes-nativos/tests/verificadores.rs`
 * (`r1_2_s_alto_recusado_s_baixo_aceito`) e `Nivel3ContratoTests.swift`; o
 * `portal-testes/nivel3-contrato.test.mjs` confere que os três trazem os mesmos valores.
 * Mensagem: a do vetor do Nível 3 (`Nivel3ContratoTest`).
 */
class AssinaturaP256Test {
    private val pubSec1 = "BGD-1LolWp0xyWHrdMY1bWjASbiSO2H6bOZpYi5g8p-2eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk"
    private val alto = "453f57337cdca35c3b2ff46c714a8461be254479337625de92750c319a5a58acba07e916ec03eadba29e7c70adb2bef57d95448ecb1c0ce23c726397ba36dd57"
    private val baixo = "453f57337cdca35c3b2ff46c714a8461be254479337625de92750c319a5a58ac45f816e813fc15255d61838f524d410a3f51b61edbfb91a2b747672b422c47fa"

    private fun bytes(h: String) = ByteArray(h.length / 2) { h.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

    @Test
    fun sAltoViraBaixo() {
        assertArrayEquals(bytes(baixo), AssinaturaP256.sBaixo(bytes(alto)))
    }

    @Test
    fun sBaixoFicaComoEsta() {
        assertArrayEquals(bytes(baixo), AssinaturaP256.sBaixo(bytes(baixo)))
    }

    @Test
    fun asDuasFormasValemParaAMesmaChave() {
        val sec1 = java.util.Base64.getUrlDecoder().decode(pubSec1)
        val params = AlgorithmParameters.getInstance("EC").apply { init(ECGenParameterSpec("secp256r1")) }
            .getParameterSpec(ECParameterSpec::class.java)
        val ponto = ECPoint(BigInteger(1, sec1.copyOfRange(1, 33)), BigInteger(1, sec1.copyOfRange(33, 65)))
        val chave = KeyFactory.getInstance("EC").generatePublic(ECPublicKeySpec(ponto, params))
        val msg = Nivel3Contrato.montarMensagem(
            "0f1e2d3c4b5a69788796a5b4c3d2e1f0",
            "635dacb2c06975d048f75251a5f7b035b1a70cd6bfbb1c9b788095d55a68a61f"
        )
        for (rs in listOf(alto, baixo)) {
            val ok = Signature.getInstance("SHA256withECDSAinP1363Format").run {
                initVerify(chave); update(msg); verify(bytes(rs))
            }
            assertEquals(true, ok)
        }
    }
}
