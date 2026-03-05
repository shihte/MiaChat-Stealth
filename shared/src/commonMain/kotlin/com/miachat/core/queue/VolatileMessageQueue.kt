package com.miachat.core.queue

import com.miachat.core.crypto.HardwareCryptoProvider

/**
 * Represents volatile plaintext content residing briefly in memory.
 */
class MessageContent(val content: ByteArray) {
    fun wipe(cryptoProvider: HardwareCryptoProvider) {
        cryptoProvider.secureWipe(content)
        // Kotlin layer best-effort fill
        content.fill(0)
    }
}

/**
 * A strictly bound rolling queue that holds a maximum of 3 messages in memory.
 * When a 4th message arrives, the oldest message is explicitly overwritten (zero-filled).
 * Pre-allocates slots to avoid GC overhead and memory fragmentation.
 */
class VolatileMessageQueue(
    private val cryptoProvider: HardwareCryptoProvider,
    private val maxCapacity: Int = 3
) {
    // Array backing to prevent dynamic LinkedList allocation which obscures GC behavior.
    private val slots = arrayOfNulls<MessageContent>(maxCapacity)
    private var head = 0
    private var count = 0

    fun enqueue(message: MessageContent) {
        if (count == maxCapacity) {
            // Queue is full. Explicitly secure-wipe and overwrite the oldest message!
            slots[head]?.wipe(cryptoProvider)
            slots[head] = message
            head = (head + 1) % maxCapacity
        } else {
            // Queue has space. Insert linearly.
            val insertIndex = (head + count) % maxCapacity
            slots[insertIndex] = message
            count++
        }
    }

    fun getMessages(): List<MessageContent> {
        val result = mutableListOf<MessageContent>()
        for (i in 0 until count) {
            val index = (head + i) % maxCapacity
            slots[index]?.let { result.add(it) }
        }
        return result
    }

    /**
     * Instantly nullifies and zero-fills all stored messages.
     * Trigger invoked strictly upon OS background events or Screenshot detection.
     */
    fun destroyAll() {
        for (i in slots.indices) {
            slots[i]?.wipe(cryptoProvider)
            slots[i] = null
        }
        head = 0
        count = 0
    }
}
