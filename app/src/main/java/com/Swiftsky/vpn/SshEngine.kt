package com.swiftsky.vpn

import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import java.security.MessageDigest
import android.util.Base64
import java.util.concurrent.Executors

/**
 * SSH dynamic-forwarding client. It exposes a loopback-only SOCKS5 proxy.
 * This is an SSH proxy tunnel, not a device-wide Android VPN/TUN.
 */
object SshEngine {
    private val executor = Executors.newSingleThreadExecutor()
    @Volatile private var session: Session? = null
    @Volatile private var localPort: Int? = null

    fun connect(
        document: org.json.JSONObject,
        credentials: org.json.JSONObject,
        callback: (Boolean, String) -> Unit
    ) {
        executor.execute {
            try {
                disconnectSession()
                val server = document.optJSONObject("server")
                    ?: throw IllegalArgumentException("Adresse SSH absente.")
                val settings = document.optJSONObject("settings")
                    ?: throw IllegalArgumentException("Paramètres SSH absents.")
                fun required(value: String, label: String): String {
                    val result = value.trim()
                    if (result.isBlank() || result.contains('\n') || result.contains('\r'))
                        throw IllegalArgumentException("$label invalide.")
                    return result
                }

                val host = required(server.optString("host"), "Hôte")
                val port = server.optInt("port", 22)
                val username = required(settings.optString("username"), "Nom d’utilisateur")
                val fingerprint = required(settings.optString("hostKeyFingerprint"), "Empreinte de clé hôte")
                if (port !in 1..65535) throw IllegalArgumentException("Port SSH invalide.")
                if (!fingerprint.matches(Regex("SHA256:[A-Za-z0-9+/]{20,}={0,2}")))
                    throw IllegalArgumentException("Empreinte SSH SHA256 invalide. Vérifie-la auprès de l’administrateur du serveur.")

                val authMethod = settings.optString("authMethod", "password").lowercase()
                val password = credentials.optString("password")
                val privateKey = credentials.optString("privateKey")
                val jsch = JSch()
                jsch.hostKeyRepository = PinnedHostKeyRepository(fingerprint)
                val newSession = jsch.getSession(username, host, port)
                newSession.setConfig("StrictHostKeyChecking", "yes")
                newSession.setConfig("PreferredAuthentications", if (authMethod == "private_key") "publickey" else "password")
                newSession.setServerAliveInterval(15000)
                newSession.setServerAliveCountMax(3)

                when (authMethod) {
                    "password" -> {
                        if (password.isBlank()) throw IllegalArgumentException("Mot de passe SSH absent.")
                        newSession.setPassword(password)
                    }
                    "private_key" -> {
                        if (privateKey.isBlank()) throw IllegalArgumentException("Clé privée SSH absente.")
                        jsch.addIdentity("swiftsky-user-key", privateKey.toByteArray(Charsets.UTF_8), null, null)
                    }
                    else -> throw IllegalArgumentException("Méthode SSH inconnue. Choisis password ou private_key.")
                }

                newSession.connect(15000)
                val assignedPort = newSession.setPortForwardingD(0)
                session = newSession
                localPort = assignedPort
                callback(true, "Tunnel SSH établi. Proxy SOCKS5 local : 127.0.0.1:$assignedPort (ce n’est pas un VPN système).")
            } catch (error: Exception) {
                disconnectSession()
                callback(false, error.message?.take(180) ?: "Échec de la connexion SSH.")
            }
        }
    }

    fun disconnect(callback: (Boolean, String) -> Unit) {
        executor.execute {
            disconnectSession()
            callback(false, "Tunnel SSH déconnecté.")
        }
    }

    private fun disconnectSession() {
        try { session?.disconnect() } catch (_: Exception) { }
        session = null
        localPort = null
    }

    private class PinnedHostKeyRepository(private val expected: String) : HostKeyRepository {
        override fun check(host: String?, key: ByteArray?): Int {
            if (key == null) return HostKeyRepository.NOT_VERIFIABLE
            val digest = MessageDigest.getInstance("SHA-256").digest(key)
            val actual = "SHA256:" + Base64.encodeToString(digest, Base64.NO_WRAP or Base64.NO_PADDING)
            return if (actual == expected.trimEnd('=')) HostKeyRepository.OK else HostKeyRepository.CHANGED
        }

        override fun add(hostkey: com.jcraft.jsch.HostKey?, passphrase: com.jcraft.jsch.UserInfo?) = Unit
        override fun remove(host: String?, type: String?) = Unit
        override fun remove(host: String?, type: String?, key: ByteArray?) = Unit
        override fun getHostKey(): Array<com.jcraft.jsch.HostKey>? = null
        override fun getHostKey(host: String?, type: String?): Array<com.jcraft.jsch.HostKey>? = null
        override fun getKnownHostsRepositoryID(): String = "SwiftSky pinned SSH host key"
    }
}
