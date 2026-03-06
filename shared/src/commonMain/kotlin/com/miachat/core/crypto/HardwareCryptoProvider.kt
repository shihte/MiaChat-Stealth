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
expect class HardwareCryptoProvider() {
    
    /**
     * Performs HMAC-based Extract-and-Expand Key Derivation Function (HKDF).
     * @param salt The salt value
     * @param ikm Initial Keying Material (Entropy / Root Key)
     * @param info Context and application specific information
     * @param outputLength Expected length of the derived key in bytes
     * @return The derived key
     */
    fun hkdf(salt: ByteArray, ikm: ByteArray, info: ByteArray, outputLength: Int): ByteArray

    /**
     * Encrypts plaintext using AES-GCM directly via hardware-backed crypto APIs.
     * Guaranteed to include sequence number authentication via AAD.
     */
    fun encryptAesGcm(key: ByteArray, nonce: ByteArray, plaintext: ByteArray, aad: ByteArray?): ByteArray

    /**
     * Decrypts ciphertext using AES-GCM directly via hardware-backed crypto.
     * Rejects tampered payloads instantaneously.
     */
    fun decryptAesGcm(key: ByteArray, nonce: ByteArray, ciphertext: ByteArray, aad: ByteArray?): ByteArray

    /**
     * Request OS-level memory wipe of the given byte array. 
     * iOS: translates to memset_s or bzero on locked pages.
     * Android: translates to JNI explicit memory clearing.
     */
    fun secureWipe(data: ByteArray)

    /**
     * Generates an X25519 KeyPair for DH Ratchet.
     * Returns a Pair of (PrivateKey, PublicKey).
     */
    fun generateX25519KeyPair(): Pair<ByteArray, ByteArray>

    /**
     * Performs ECDH Key Agreement using Curve25519.
     */
    fun performECDH(privateKey: ByteArray, publicKey: ByteArray): ByteArray
}
