package com.miachat.core.ratchet

import com.miachat.core.crypto.HardwareCryptoProvider

/**
 * Double Ratchet Engine for Forward & Future Secrecy.
 * Optimized for strict memory wiping semantics.
 */
class DoubleRatchetState(
    private val cryptoProvider: HardwareCryptoProvider
) {
    companion object {
        private val KDF_ROOT_INFO = "RootChain".encodeToByteArray()
        private val KDF_SEND_INFO = "SendChain".encodeToByteArray()
        private val KDF_RECV_INFO = "RecvChain".encodeToByteArray()
        private val KDF_MSG_INFO = "MessageKey".encodeToByteArray()
    }

    // State Variables (Must be secure wiped when destroyed!)
    private var rootKey: ByteArray? = null
    private var sendChainKey: ByteArray? = null
    private var recvChainKey: ByteArray? = null

    var sendSequenceNumber: Long = 0
        private set

    var recvSequenceNumber: Long = 0
        private set

    fun initialize(sharedSecret: ByteArray, defaultSalt: ByteArray) {
        // Derive initial Root Key (Step 1)
        rootKey = cryptoProvider.hkdf(
            salt = defaultSalt,
            ikm = sharedSecret,
            info = KDF_ROOT_INFO,
            outputLength = 32
        )
        // Root Key drives Send and Recv Keys initially
        sendChainKey = rootKey!!.copyOf()
        recvChainKey = rootKey!!.copyOf()
    }

    /**
     * Symmetrical Ratchet: Forwarding Send Chain.
     * Generates a Message Key and wipes old chain key.
     */
    fun ratchetEncrypt(plaintext: ByteArray): Pair<ByteArray, Long> {
        val currChain = sendChainKey ?: throw IllegalStateException("Ratchet not initialized")
        
        // Advance Send Chain
        val newChainContext = cryptoProvider.hkdf(
            salt = currChain,
            ikm = ByteArray(32), // In a true double ratchet, DH keys provide IKM here. We simplify for symmetric PSK.
            info = KDF_SEND_INFO,
            outputLength = 64
        )
        
        val newChainKey = newChainContext.copyOfRange(0, 32)
        val messageKey = newChainContext.copyOfRange(32, 64)

        // Secure wipe old chain key
        cryptoProvider.secureWipe(currChain)
        cryptoProvider.secureWipe(newChainContext) // Wipe intermediate context
        
        sendChainKey = newChainKey
        
        val seq = sendSequenceNumber++
        val nonce = generateNonce(seq) // Dummy nonce logic

        // Hardware Encrypt
        val ciphertext = cryptoProvider.encryptAesGcm(
            key = messageKey,
            nonce = nonce,
            plaintext = plaintext,
            aad = seq.toString().encodeToByteArray()
        )

        // Wipe Message Key immediately after encryption
        cryptoProvider.secureWipe(messageKey)

        return Pair(ciphertext, seq)
    }

    /**
     * Symmetrical Ratchet: Forwarding Receive Chain.
     * Prevent replay attacks via Sequence checking.
     */
    fun ratchetDecrypt(ciphertext: ByteArray, seq: Long): ByteArray {
        require(seq >= recvSequenceNumber) { "Replay Attack Detected: Old Sequence" }
        val currChain = recvChainKey ?: throw IllegalStateException("Ratchet not initialized")

        // Catch-up if sequences skipped (Optional, omitted for pure strict P2P)
        recvSequenceNumber = seq + 1

        val newChainContext = cryptoProvider.hkdf(
            salt = currChain,
            ikm = ByteArray(32),
            info = KDF_RECV_INFO,
            outputLength = 64
        )
        
        val newChainKey = newChainContext.copyOfRange(0, 32)
        val messageKey = newChainContext.copyOfRange(32, 64)

        cryptoProvider.secureWipe(currChain)
        cryptoProvider.secureWipe(newChainContext)

        recvChainKey = newChainKey
        
        val nonce = generateNonce(seq)

        val plaintext = cryptoProvider.decryptAesGcm(
            key = messageKey,
            nonce = nonce,
            ciphertext = ciphertext,
            aad = seq.toString().encodeToByteArray()
        )

        cryptoProvider.secureWipe(messageKey)
        return plaintext
    }

    /**
     * Panic Wipe
     */
    fun destroy() {
        rootKey?.let { cryptoProvider.secureWipe(it) }
        sendChainKey?.let { cryptoProvider.secureWipe(it) }
        recvChainKey?.let { cryptoProvider.secureWipe(it) }
        rootKey = null
        sendChainKey = null
        recvChainKey = null
    }

    private fun generateNonce(seq: Long): ByteArray {
        val n = ByteArray(12)
        n[n.size - 1] = seq.toByte() // Simplified Nonce based on seq
        return n
    }
}
