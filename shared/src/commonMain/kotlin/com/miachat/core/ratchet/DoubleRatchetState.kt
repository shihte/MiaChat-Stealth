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
    }

    // Double Ratchet State Variables
    private var dhKeyPair: Pair<ByteArray, ByteArray>? = null // (Private, Public)
    private var dhRemotePublicKey: ByteArray? = null
    private var rootKey: ByteArray? = null
    private var sendChainKey: ByteArray? = null
    private var recvChainKey: ByteArray? = null

    var sendSequenceNumber: Long = 0
        private set

    var recvSequenceNumber: Long = 0
        private set

    /**
     * Initialize with a shared secret (e.g., from .cryptlink)
     */
    fun initialize(sharedSecret: ByteArray, defaultSalt: ByteArray, isInitiator: Boolean) {
        rootKey = cryptoProvider.hkdf(
            salt = defaultSalt,
            ikm = sharedSecret,
            info = KDF_ROOT_INFO,
            outputLength = 32
        )
        
        if (isInitiator) {
            // Initiator generates first DH key and sends it out (in a real handshake)
            dhKeyPair = cryptoProvider.generateX25519KeyPair()
        }
    }

    /**
     * Perform DH Ratchet Step: Rotates Root Key and Chain Keys.
     * This provides Post-Compromise Security (PCS).
     */
    fun dhRatchetStep(remotePublicKey: ByteArray) {
        if (remotePublicKey.contentEquals(dhRemotePublicKey)) return // Already processed
        
        dhRemotePublicKey = remotePublicKey
        
        // 1. Recv Chain Ratchet
        val recvSharedSecret = cryptoProvider.performECDH(dhKeyPair!!.first, remotePublicKey)
        val recvRootContext = cryptoProvider.hkdf(
            salt = rootKey!!,
            ikm = recvSharedSecret,
            info = KDF_ROOT_INFO,
            outputLength = 64
        )
        rootKey = recvRootContext.copyOfRange(0, 32)
        recvChainKey = recvRootContext.copyOfRange(32, 64)
        recvSequenceNumber = 0
        
        // 2. Generate new DH Key and Send Chain Ratchet
        dhKeyPair = cryptoProvider.generateX25519KeyPair()
        val sendSharedSecret = cryptoProvider.performECDH(dhKeyPair!!.first, remotePublicKey)
        val sendRootContext = cryptoProvider.hkdf(
            salt = rootKey!!,
            ikm = sendSharedSecret,
            info = KDF_ROOT_INFO,
            outputLength = 64
        )
        rootKey = sendRootContext.copyOfRange(0, 32)
        sendChainKey = sendRootContext.copyOfRange(32, 64)
        sendSequenceNumber = 0

        cryptoProvider.secureWipe(recvSharedSecret)
        cryptoProvider.secureWipe(sendSharedSecret)
        cryptoProvider.secureWipe(recvRootContext)
        cryptoProvider.secureWipe(sendRootContext)
    }

    fun getLocalPublicKey(): ByteArray? = dhKeyPair?.second

    /**
     * Symmetrical Ratchet: Forwarding Send Chain.
     */
    fun ratchetEncrypt(plaintext: ByteArray): Triple<ByteArray, Long, ByteArray?> {
        val currChain = sendChainKey ?: throw IllegalStateException("Ratchet not initialized")
        
        val newChainContext = cryptoProvider.hkdf(
            salt = currChain,
            ikm = ByteArray(32), // Padding for symmetric step
            info = KDF_SEND_INFO,
            outputLength = 64
        )
        
        sendChainKey = newChainContext.copyOfRange(0, 32)
        val messageKey = newChainContext.copyOfRange(32, 64)

        cryptoProvider.secureWipe(currChain)
        cryptoProvider.secureWipe(newChainContext)
        
        val seq = sendSequenceNumber++
        val nonce = generateNonce(seq)

        val ciphertext = cryptoProvider.encryptAesGcm(
            key = messageKey,
            nonce = nonce,
            plaintext = plaintext,
            aad = seq.toString().encodeToByteArray()
        )

        cryptoProvider.secureWipe(messageKey)
        // We include our current DH Public Key in the packet for the receiver's DH ratchet
        return Triple(ciphertext, seq, dhKeyPair?.second)
    }

    /**
     * Symmetrical Ratchet: Forwarding Receive Chain.
     */
    fun ratchetDecrypt(ciphertext: ByteArray, seq: Long, remoteDHKey: ByteArray?): ByteArray {
        // If we received a new DH key, perform DH Ratchet step first (PCS recovery)
        if (remoteDHKey != null && !remoteDHKey.contentEquals(dhRemotePublicKey)) {
            dhRatchetStep(remoteDHKey)
        }

        require(seq >= recvSequenceNumber) { "Replay Attack Detected" }
        val currChain = recvChainKey ?: throw IllegalStateException("Ratchet not initialized")

        recvSequenceNumber = seq + 1

        val newChainContext = cryptoProvider.hkdf(
            salt = currChain,
            ikm = ByteArray(32),
            info = KDF_RECV_INFO,
            outputLength = 64
        )
        
        recvChainKey = newChainContext.copyOfRange(0, 32)
        val messageKey = newChainContext.copyOfRange(32, 64)

        cryptoProvider.secureWipe(currChain)
        cryptoProvider.secureWipe(newChainContext)
        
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

    fun destroy() {
        dhKeyPair?.first?.let { cryptoProvider.secureWipe(it) }
        dhKeyPair?.second?.let { cryptoProvider.secureWipe(it) }
        rootKey?.let { cryptoProvider.secureWipe(it) }
        sendChainKey?.let { cryptoProvider.secureWipe(it) }
        recvChainKey?.let { cryptoProvider.secureWipe(it) }
        dhKeyPair = null
        dhRemotePublicKey = null
        rootKey = null
        sendChainKey = null
        recvChainKey = null
    }

    private fun generateNonce(seq: Long): ByteArray {
        val n = ByteArray(12)
        n[n.size - 1] = seq.toByte()
        return n
    }
}
