package com.orquestrador.mobile

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger
import java.security.MessageDigest

/**
 * R5-1: vetor comum com `crates/clientes-nativos/tests/verificadores.rs`
 * (`r5_1_vetor_comum_mensagem_nivel3_aparelho`) e `ios/App/Tests/.../Nivel3ContratoTests.swift`.
 * O `portal-testes/nivel3-contrato.test.mjs` confere que os três trazem os mesmos valores.
 */
class Nivel3ContratoTest {
    private val desafio = "0f1e2d3c4b5a69788796a5b4c3d2e1f0"
    private val hash = "635dacb2c06975d048f75251a5f7b035b1a70cd6bfbb1c9b788095d55a68a61f"
    private val sha256Esperado = "216bff42560251a6bc4e3ba3536c997428cea54f36dfab798f6c3527ccc7cbbd"

    private fun hex(b: ByteArray) = b.joinToString("") { "%02x".format(it) }

    @Test
    fun mensagemIgualAoServidor() {
        val m = Nivel3Contrato.montarMensagem(desafio, hash)
        assertEquals(133, m.size)
        assertEquals(sha256Esperado, hex(MessageDigest.getInstance("SHA-256").digest(m)))
    }

    @Test
    fun comprimentoNaFrenteSeparaOsCampos() {
        assertNotEquals(
            hex(Nivel3Contrato.montarMensagem("ab", "c")),
            hex(Nivel3Contrato.montarMensagem("a", "bc"))
        )
    }

    @Test
    fun corpoSoComOsCamposDoServidor() {
        assertEquals(
            linkedMapOf("metodo" to "aparelho", "assinatura_aparelho" to "AAA"),
            Nivel3Contrato.corpoConfirmar("AAA")
        )
    }

    @Test
    fun soAbreOPromptComOMetodoAparelho() {
        assertTrue(Nivel3Contrato.aceitaAparelho(listOf("passkey", "aparelho")))
        assertFalse(Nivel3Contrato.aceitaAparelho(listOf("passkey")))
        assertFalse(Nivel3Contrato.aceitaAparelho(null))
    }

    @Test
    fun validacoes() {
        assertTrue(Nivel3Contrato.hashValido(hash))
        assertFalse(Nivel3Contrato.hashValido(hash.uppercase()))
        assertFalse(Nivel3Contrato.hashValido(hash.dropLast(1)))
        assertTrue(Nivel3Contrato.tentativaValida(""))
        assertTrue(Nivel3Contrato.tentativaValida("3f2a9c1e-7b4d-4e8a-9f00-112233445566"))
        assertFalse(Nivel3Contrato.tentativaValida("a|b"))
        assertNotEquals(Nivel3Contrato.chaveTentativa(desafio, "t1"), Nivel3Contrato.chaveTentativa(desafio, "t2"))
    }

    /** : mesmo vetor de `crates/clientes-nativos/tests/atestacao_android.rs` (`vinculo_v2_vetor_comum_com_a_casca`). */
    @Test
    fun vinculoV2Android() {
        val v = Nivel3Contrato.vinculoV2Android("ap-vetor", desafio, "bm9uY2UtdmV0b3I")
        assertEquals("1b74ebaed1984246a3a4c31d5eb928e83ca10edb22dea06ce8435636d5f292e1", hex(v))
        assertNotEquals(hex(v), hex(Nivel3Contrato.vinculoV2Android("ap-vetor", desafio, "bm9uY2UtdmV0b3J")))
    }

    @Test
    fun cadeiaComComprimentoNaFrente() {
        val c = Nivel3Contrato.codificarCadeia(listOf(byteArrayOf(0x30, 0x01), byteArrayOf(0x30)))
        assertEquals("00000002300100000001" + "30", hex(c))
    }

    @Test
    fun corpoDaAtestacaoSoComOsCamposDoServidor() {
        assertEquals(
            listOf("desafio_id", "nonce", "formato", "algoritmo", "chave_publica", "atestacao"),
            Nivel3Contrato.corpoAtestacao("d", "n", "k", "a").keys.toList()
        )
        assertEquals("android_key_attestation", Nivel3Contrato.corpoAtestacao("d", "n", "k", "a")["formato"])
        assertEquals("p256", Nivel3Contrato.corpoAtestacao("d", "n", "k", "a")["algoritmo"])
    }

    @Test
    fun sec1ComCoordenadasDe32Bytes() {
        val x = BigInteger("ff" + "00".repeat(31), 16) // toByteArray() traz 33 bytes (sinal)
        val y = BigInteger.ONE // toByteArray() traz 1 byte
        val p = Nivel3Contrato.sec1NaoComprimido(x, y)
        assertEquals(65, p.size)
        assertEquals("04" + "ff" + "00".repeat(31) + "00".repeat(31) + "01", hex(p))
    }

    @Test
    fun atestacaoSoValeParaAChaveAtualENoPrazo() {
        assertTrue(Nivel3Contrato.atestacaoVigente("K", "K", 10_000, 1_000))
        assertFalse(Nivel3Contrato.atestacaoVigente("K", "K2", 10_000, 1_000))
        assertFalse(Nivel3Contrato.atestacaoVigente(null, "K", 10_000, 1_000))
        assertFalse(Nivel3Contrato.atestacaoVigente("K", null, 10_000, 1_000))
        assertFalse(Nivel3Contrato.atestacaoVigente("K", "K", 10_000, 9_800))
        assertTrue(Nivel3Contrato.nonceValido("AbCdEfGhIjKlMnOpQrStUvWxYz0123456789-_AbCde"))
        assertFalse(Nivel3Contrato.nonceValido("curto"))
        assertFalse(Nivel3Contrato.nonceValido("com espaço e mais coisa aqui"))
    }

    @Test
    fun listaDoGoogleForaDoArNaoViraAtestacaoAusente() {
        assertEquals("atestacao_indisponivel", Nivel3Contrato.motivoFalhaAtestacao("atestacao_revogacao_indisponivel"))
        assertEquals("atestacao_ausente", Nivel3Contrato.motivoFalhaAtestacao("atestacao_recusada"))
        assertEquals("atestacao_ausente", Nivel3Contrato.motivoFalhaAtestacao("atestacao_indisponivel_no_aparelho"))
        assertEquals("atestacao_indisponivel", Nivel3Contrato.motivoParaATela("atestacao_revogacao_indisponivel"))
        assertEquals("atestacao_ausente", Nivel3Contrato.motivoParaATela("atestacao_ausente"))
        assertEquals("confirmacao_recusada", Nivel3Contrato.motivoParaATela("confirmacao_recusada"))
    }
}
