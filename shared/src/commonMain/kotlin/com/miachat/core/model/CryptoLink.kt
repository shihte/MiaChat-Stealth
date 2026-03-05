package com.miachat.core.model

/**
 * Represents the parsed content of a offline-distributed .cryptlink file.
 * The file is a purely binary container of randomized security material.
 * Contains 256-bit initial entropy and a 256-bit salt for the Key Derivation Function.
 *
 * Privacy & Speed Priority:
 * - Avoids string conversions.
 * - Provides immediate explicit wipe method (best effort on JVM/Kotlin tier).
 */
class CryptoLink private constructor(
    val entropy: ByteArray, // 32 bytes (256 bits)
    val salt: ByteArray     // 32 bytes (256 bits)
) {
    companion object {
        const val ENTROPY_SIZE = 32
        const val SALT_SIZE = 32
        const val FILE_SIZE = ENTROPY_SIZE + SALT_SIZE

        /**
         * Parses the raw binary data of the .cryptlink file.
         */
        fun parse(data: ByteArray): CryptoLink {
            require(data.size == FILE_SIZE) { 
                "Invalid .cryptlink file size. Expected $FILE_SIZE bytes, got ${data.size}." 
            }
            val entropy = data.copyOfRange(0, ENTROPY_SIZE)
            val salt = data.copyOfRange(ENTROPY_SIZE, FILE_SIZE)
            return CryptoLink(entropy, salt)
        }
    }

    /**
     * Explicitly zeroes out the memory of the entropy and salt 
     * in the local heap (as much as we can from Kotlin side).
     * True OS-level secure zeroing is delegated to the Native layer's HardwareCryptoProvider.
     */
    fun destroy() {
        entropy.fill(0)
        salt.fill(0)
    }
}
