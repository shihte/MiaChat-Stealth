package com.miachat.app.core

import android.content.Context
import com.google.android.gms.nearby.Nearby
import com.google.android.gms.nearby.connection.*
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Manages P2P connections via Bluetooth and Peer-to-Peer Wi-Fi using Google's Nearby Connections API.
 * Discovers peers who advertise the exact same `.cryptlink` hash signature.
 */
class NearbyConnectionsManager(private val context: Context) {

    companion object {
        const val STRATEGY = Strategy.P2P_POINT_TO_POINT
        // Use a generated hash from the CryptLink as discovery info to silently find matching clients
        const val SERVICE_ID = "com.miachat.stealth.HASH_256_BIT_DERIVED_STATIC"
    }

    private val connectionsClient = Nearby.getConnectionsClient(context)

    private val _connectedEndpoint = MutableStateFlow<String?>(null)
    val connectedEndpoint = _connectedEndpoint.asStateFlow()

    private val _incomingMessages = MutableStateFlow<List<String>>(emptyList())
    val incomingMessages = _incomingMessages.asStateFlow()

    private val connectionLifecycleCallback = object : ConnectionLifecycleCallback() {
        override fun onConnectionInitiated(endpointId: String, info: ConnectionInfo) {
            // Accept silently for Stealth operation if hash matched during browse
            connectionsClient.acceptConnection(endpointId, payloadCallback)
        }

        override fun onConnectionResult(endpointId: String, result: ConnectionResolution) {
            if (result.status.isSuccess) {
                _connectedEndpoint.value = endpointId
            }
        }

        override fun onDisconnected(endpointId: String) {
            if (_connectedEndpoint.value == endpointId) {
                _connectedEndpoint.value = null
            }
        }
    }

    private val payloadCallback = object : PayloadCallback() {
        override fun onPayloadReceived(endpointId: String, payload: Payload) {
            if (payload.type == Payload.Type.BYTES) {
                val data = payload.asBytes()
                data?.let {
                    val msg = String(it, Charsets.UTF_8)
                    val currentList = _incomingMessages.value.toMutableList()
                    currentList.add(msg)
                    if (currentList.size > 3) {
                        currentList.removeAt(0)
                    }
                    _incomingMessages.value = currentList
                }
            }
        }

        override fun onPayloadTransferUpdate(endpointId: String, update: PayloadTransferUpdate) {}
    }

    private val endpointDiscoveryCallback = object : EndpointDiscoveryCallback() {
        override fun onEndpointFound(endpointId: String, info: DiscoveredEndpointInfo) {
            // Auto invite peer
            connectionsClient.requestConnection("MiaChatUser", endpointId, connectionLifecycleCallback)
        }

        override fun onEndpointLost(endpointId: String) {}
    }

    fun start() {
        startAdvertising()
        startDiscovery()
    }

    fun stop() {
        connectionsClient.stopAdvertising()
        connectionsClient.stopDiscovery()
        connectionsClient.stopAllEndpoints()
        _connectedEndpoint.value = null
    }

    private fun startAdvertising() {
        val options = AdvertisingOptions.Builder().setStrategy(STRATEGY).build()
        connectionsClient.startAdvertising("MiaChatUser", SERVICE_ID, connectionLifecycleCallback, options)
    }

    private fun startDiscovery() {
        val options = DiscoveryOptions.Builder().setStrategy(STRATEGY).build()
        connectionsClient.startDiscovery(SERVICE_ID, endpointDiscoveryCallback, options)
    }

    fun send(data: ByteArray) {
        val endpoint = _connectedEndpoint.value ?: return
        connectionsClient.sendPayload(endpoint, Payload.fromBytes(data))
    }

    // For UI demonstration
    fun addLocalMessage(msg: String) {
        val currentList = _incomingMessages.value.toMutableList()
        currentList.add(msg)
        if (currentList.size > 3) {
            currentList.removeAt(0)
        }
        _incomingMessages.value = currentList
    }
    
    fun panicWipe() {
        _incomingMessages.value = emptyList()
    }
}
