package com.miachat.app

import android.os.Bundle
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Brush
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.unit.dp
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.miachat.app.core.NearbyConnectionsManager

class MainActivity : ComponentActivity() {
    private lateinit var nearbyManager: NearbyConnectionsManager

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        
        // Anti-Screenshot: FLAG_SECURE prevents screenshots and screen recording at the OS Window level
        window.setFlags(WindowManager.LayoutParams.FLAG_SECURE, WindowManager.LayoutParams.FLAG_SECURE)
        
        nearbyManager = NearbyConnectionsManager(this)

        setContent {
            val lifecycleOwner = LocalLifecycleOwner.current
            DisposableEffect(lifecycleOwner) {
                val observer = LifecycleEventObserver { _, event ->
                    when (event) {
                        Lifecycle.Event.ON_START -> nearbyManager.start()
                        Lifecycle.Event.ON_STOP -> {
                            // Panic Wipe on Background
                            nearbyManager.panicWipe()
                            nearbyManager.stop()
                        }
                        else -> {}
                    }
                }
                lifecycleOwner.lifecycle.addObserver(observer)
                onDispose { lifecycleOwner.lifecycle.removeObserver(observer) }
            }

            StealthTheme {
                ChatScreen(nearbyManager)
            }
        }
    }
}

@Composable
fun StealthTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = darkColorScheme(
            background = Color.Black,
            surface = Color(0xFF1E1E24)
        ),
        content = content
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun ChatScreen(nearbyManager: NearbyConnectionsManager) {
    val messages by nearbyManager.incomingMessages.collectAsState()
    val connected by nearbyManager.connectedEndpoint.collectAsState()
    var inputText by remember { mutableStateOf("") }

    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(Color.Black)
    ) {
        // Subtle background gradient orb equivalent to Liquid Glass base
        Box(
            modifier = Modifier
                .align(Alignment.TopStart)
                .size(300.dp)
                .offset(x = (-50).dp, y = (-50).dp)
                .background(
                    brush = Brush.radialGradient(
                        colors = listOf(Color(0xFF8A2BE2).copy(alpha = 0.3f), Color.Transparent)
                    )
                )
        )

        Column(modifier = Modifier.fillMaxSize().padding(16.dp)) {
            // Header
            Row(
                modifier = Modifier
                    .fillMaxWidth()
                    .clip(RoundedCornerShape(50))
                    .background(Color.White.copy(alpha = 0.1f))
                    .padding(12.dp),
                verticalAlignment = Alignment.CenterVertically
            ) {
                Text(
                    text = if (connected != null) "Secure Link Active" else "Searching Peers...",
                    color = if (connected != null) Color.Green else Color.Red,
                    style = MaterialTheme.typography.titleMedium
                )
            }

            Spacer(modifier = Modifier.weight(1f))

            // Messages (Strict max 3)
            Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                messages.forEachIndexed { index, msg ->
                    Box(
                        modifier = Modifier
                            .fillMaxWidth()
                            .wrapContentWidth(if (index % 2 == 0) Alignment.Start else Alignment.End)
                            .clip(RoundedCornerShape(16.dp))
                            .background(Color.White.copy(alpha = 0.15f)) // Glassmorphism raw simulate
                            .padding(16.dp)
                    ) {
                        Text(text = msg, color = Color.White)
                    }
                }
            }

            Spacer(modifier = Modifier.weight(1f))

            // Input
            Row(verticalAlignment = Alignment.CenterVertically) {
                TextField(
                    value = inputText,
                    onValueChange = { inputText = it },
                    modifier = Modifier
                        .weight(1f)
                        .clip(RoundedCornerShape(20.dp)),
                    colors = TextFieldDefaults.colors(
                        focusedContainerColor = Color.White.copy(alpha = 0.1f),
                        unfocusedContainerColor = Color.White.copy(alpha = 0.1f),
                        focusedTextColor = Color.White,
                        unfocusedTextColor = Color.White,
                        focusedIndicatorColor = Color.Transparent,
                        unfocusedIndicatorColor = Color.Transparent
                    ),
                    placeholder = { Text("Encrypt message...", color = Color.Gray) }
                )
                Spacer(modifier = Modifier.width(8.dp))
                Button(
                    onClick = {
                        if (inputText.isNotEmpty()) {
                            nearbyManager.send(inputText.toByteArray(Charsets.UTF_8))
                            nearbyManager.addLocalMessage(inputText)
                            inputText = ""
                        }
                    },
                    shape = RoundedCornerShape(50),
                    colors = ButtonDefaults.buttonColors(containerColor = Color(0xFF8A2BE2))
                ) {
                    Text("Send")
                }
            }
        }
    }
}
