package com.miachat.core.crypto

/**
 * Delegated hardware cryptography interface.
 * Ensures that all underlying heavy lifting, key derivations, and memory-secure operations
 * are performed natively (Secure Enclave on iOS, Android Keystore on Android).
 * 
 * Prioritizing PRIVACY & SPEED:
 * - Keys are kept in native memory layers where possible.
 * - AES-GCM provides AEAD (Authenticated Encryption with Associated Data) for tamper resistance.
 * - Explicit `secureWipe` enforces mlock-aware zeroing at the OS level to avoid memory swaps.
 */
interface HardwareCryptoProvider {
    fun hkdf(salt: ByteArray, ikm: ByteArray, info: ByteArray, outputLength: Int): ByteArray
    fun encryptAesGcm(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray?): ByteArray
    fun decryptAesGcm(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray?): ByteArray
    fun secureWipe(data: ByteArray)
    fun generateX25519KeyPair(): Pair<ByteArray, ByteArray>
    fun performECDH(privateKey: ByteArray, publicKey: ByteArray): ByteArray
}
