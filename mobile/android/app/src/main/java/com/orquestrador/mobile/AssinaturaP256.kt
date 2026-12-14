package com.orquestrador.mobile

import java.math.BigInteger

/**
 * R1-2: assinatura ECDSA P-256 em `r||s` (64 bytes) com `s` baixo. O verificador do servidor
 * (`verificar_com_chave`, `crates/clientes-nativos/src/verificadores.rs`) recusa `s > n/2`
 * (maleabilidade), e isso vale para o Nível 3, para o DPoP e para a prova de posse. O AndroidKeyStore
 * não normaliza: cerca de metade das assinaturas sai com `s` alto. Sem dependência do Android.
 */
object AssinaturaP256 {
    /** Ordem `n` da curva P-256. */
    val ORDEM: BigInteger = BigInteger("FFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551", 16)
    private val METADE: BigInteger = ORDEM.shiftRight(1)

    /** Se `s > n/2`, troca por `n − s` (a assinatura continua válida para a mesma chave e mensagem). */
    fun sBaixo(rs: ByteArray): ByteArray {
        require(rs.size == 64) { "r||s deve ter 64 bytes" }
        val s = BigInteger(1, rs.copyOfRange(32, 64))
        if (s <= METADE) return rs
        val novo = ORDEM.subtract(s).toByteArray() // big-endian; pode vir com zero de sinal na frente
        val saida = rs.copyOf()
        java.util.Arrays.fill(saida, 32, 64, 0)
        val util = if (novo.size > 32) novo.copyOfRange(novo.size - 32, novo.size) else novo
        System.arraycopy(util, 0, saida, 64 - util.size, util.size)
        return saida
    }
}
