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
        private val KDF_CHAIN_INFO = "ChainRatchet".encodeToByteArray()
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

    private var isInitiator: Boolean = false
    private var ratchetStepCount: Int = 0

    /**
     * Initialize with a shared secret (e.g., from .cryptlink)
     */
    fun initialize(sharedSecret: ByteArray, defaultSalt: ByteArray, isInitiator: Boolean) {
        this.isInitiator = isInitiator
        this.ratchetStepCount = 0

        val rootContext = cryptoProvider.hkdf(
            salt = defaultSalt,
            ikm = sharedSecret,
            info = KDF_ROOT_INFO,
            outputLength = 96
        )
        rootKey = rootContext.copyOfRange(0, 32)
        val chainA = rootContext.copyOfRange(32, 64)
        val chainB = rootContext.copyOfRange(64, 96)
        
        dhKeyPair = cryptoProvider.generateX25519KeyPair()

        if (isInitiator) {
            sendChainKey = chainA
            recvChainKey = chainB
        } else {
            sendChainKey = chainB
            recvChainKey = chainA
        }

        cryptoProvider.secureWipe(rootContext)
    }

    /**
     * Perform DH Ratchet Step: Rotates Root Key and Chain Keys.
     * This provides Post-Compromise Security (PCS).
     */
    fun dhRatchetStep(remotePublicKey: ByteArray) {
        if (remotePublicKey.contentEquals(dhRemotePublicKey)) return // Already processed
        
        dhRemotePublicKey = remotePublicKey
        val isFirstStep = (ratchetStepCount == 0)
        ratchetStepCount++
        
        if (isFirstStep && !isInitiator) {
            // As Receiver, receiving Initiator's first key.
            // DO NOT update recvChainKey (it's PSK-derived and matches the message).
            // Just initialize our sendChainKey with DH(ourKey, remoteKey).
            val sharedSecret = cryptoProvider.performECDH(dhKeyPair!!.first, remotePublicKey)
            val rootContext = cryptoProvider.hkdf(
                salt = rootKey!!,
                ikm = sharedSecret,
                info = KDF_ROOT_INFO,
                outputLength = 64
            )
            rootKey = rootContext.copyOfRange(0, 32)
            sendChainKey = rootContext.copyOfRange(32, 64)
            sendSequenceNumber = 0
            
            cryptoProvider.secureWipe(sharedSecret)
            cryptoProvider.secureWipe(rootContext)
        } else {
            // Standard Ratchet Step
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
            cryptoProvider.secureWipe(recvRootContext)
            cryptoProvider.secureWipe(sendSharedSecret)
            cryptoProvider.secureWipe(sendRootContext)
        }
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
            info = KDF_CHAIN_INFO,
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
        var currentChain = recvChainKey ?: throw IllegalStateException("Ratchet not initialized")

        var derivedMessageKey: ByteArray? = null

        // Fast-forward the chain if messages were skipped or just advance once for the current
        while (recvSequenceNumber <= seq) {
            val newChainContext = cryptoProvider.hkdf(
                salt = currentChain,
                ikm = ByteArray(32),
                info = KDF_CHAIN_INFO,
                outputLength = 64
            )
            
            val nextChain = newChainContext.copyOfRange(0, 32)
            val msgKey = newChainContext.copyOfRange(32, 64)

            cryptoProvider.secureWipe(currentChain)
            currentChain = nextChain

            if (recvSequenceNumber == seq) {
                derivedMessageKey = msgKey
            } else {
                // If we skip a sequence, its message key goes unused (could be cached in a real implementation)
                cryptoProvider.secureWipe(msgKey)
            }

            cryptoProvider.secureWipe(newChainContext)
            recvSequenceNumber++
        }

        recvChainKey = currentChain
        
        val messageKey = derivedMessageKey ?: throw IllegalStateException("Message key derivation failed")
        
        val nonce = generateNonce(seq)
        val plaintext = cryptoProvider.decryptAesGcm(
            key = messageKey,
            nonce = nonce,
            ciphertext = ciphertext,
            aad = seq.toString().encodeToByteArray()
        )

        cryptoProvider.secureWipe(messageKey)
        
        
        // Return plaintext (it will be empty if AES-GCM authentication failed)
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
