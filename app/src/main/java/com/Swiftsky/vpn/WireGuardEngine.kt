package com.swiftsky.vpn

import android.content.Context
import com.wireguard.android.backend.GoBackend
import com.wireguard.android.backend.Tunnel
import com.wireguard.config.Config
import org.json.JSONObject
import java.io.ByteArrayInputStream
import java.util.concurrent.Executors

/**
 * Native WireGuard client. It only connects to endpoints supplied in a user's own .swift file.
 * No server inventory or credentials are bundled with the application.
 */
object WireGuardEngine {
    private val executor = Executors.newSingleThreadExecutor()
    @Volatile private var backend: GoBackend? = null
    private val tunnel = object : Tunnel {
        override fun getName(): String = "SwiftSky"
        override fun onStateChange(newState: Tunnel.State) = Unit
    }

    fun connect(
        context: Context,
        document: JSONObject,
        credentials: JSONObject,
        callback: (Boolean, String) -> Unit
    ) {
        executor.execute {
            try {
                val server = document.optJSONObject("server")
                    ?: throw IllegalArgumentException("Adresse du serveur absente.")
                val settings = document.optJSONObject("settings") ?: JSONObject()
                val host = server.optString("host").trim()
                val port = server.optInt("port", 0)
                val privateKey = credentials.optString("privateKey").trim()
                val peerPublicKey = settings.optString("peerPublicKey").trim()
                val address = settings.optString("address").trim()
                if (host.isBlank() || port !in 1..65535)
                    throw IllegalArgumentException("Adresse ou port du serveur invalide.")
                if (privateKey.isBlank() || peerPublicKey.isBlank() || address.isBlank())
                    throw IllegalArgumentException("La clé privée, la clé publique du pair et l'adresse locale sont obligatoires.")

                val endpointHost = if (host.contains(":") && !host.startsWith("[")) "[$host]" else host
                val allowedIps = settings.optString("allowedIPs", "0.0.0.0/0, ::/0").ifBlank { "0.0.0.0/0, ::/0" }
                val keepalive = settings.optString("persistentKeepalive", "25").ifBlank { "25" }
                val configText = buildString {
                    appendLine("[Interface]")
                    appendLine("PrivateKey = $privateKey")
                    appendLine("Address = $address")
                    settings.optString("dns").takeIf { it.isNotBlank() }?.let { appendLine("DNS = $it") }
                    appendLine()
                    appendLine("[Peer]")
                    appendLine("PublicKey = $peerPublicKey")
                    appendLine("Endpoint = $endpointHost:$port")
                    appendLine("AllowedIPs = $allowedIps")
                    appendLine("PersistentKeepalive = $keepalive")
                }
                val parsed = Config.parse(ByteArrayInputStream(configText.toByteArray(Charsets.UTF_8)))
                val activeBackend = backend ?: synchronized(this) {
                    backend ?: GoBackend(context.applicationContext).also { backend = it }
                }
                activeBackend.setState(tunnel, Tunnel.State.UP, parsed)
                callback(true, "Tunnel WireGuard démarré.")
            } catch (error: Exception) {
                callback(false, error.message?.take(180) ?: "Échec du démarrage WireGuard.")
            }
        }
    }

    fun disconnect(callback: (Boolean, String) -> Unit) {
        executor.execute {
            try {
                val activeBackend = backend
                    ?: throw IllegalStateException("Aucun tunnel WireGuard actif.")
                activeBackend.setState(tunnel, Tunnel.State.DOWN, null)
                callback(true, "Tunnel déconnecté.")
            } catch (error: Exception) {
                callback(false, error.message?.take(180) ?: "Échec de la déconnexion.")
            }
        }
    }
}
