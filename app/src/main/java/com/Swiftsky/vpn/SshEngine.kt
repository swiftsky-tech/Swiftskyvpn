package com.swiftsky.vpn

import android.util.Base64
import com.jcraft.jsch.ChannelDirectTCPIP
import com.jcraft.jsch.HostKeyRepository
import com.jcraft.jsch.JSch
import com.jcraft.jsch.Session
import java.net.InetAddress
import java.net.InetSocketAddress
import java.io.InputStream
import java.io.OutputStream
import com.jcraft.jsch.SocketFactory
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.util.Collections
import java.util.WeakHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors

/**
 * SSH client exposing a loopback-only SOCKS5 proxy.
 * This is not a device-wide Android VPN/TUN.
 */
object SshEngine {
    private val lifecycleExecutor = Executors.newSingleThreadExecutor()
    private val clientExecutor: ExecutorService = Executors.newCachedThreadPool()

    @Volatile private var session: Session? = null
    @Volatile private var proxyServer: ServerSocket? = null
    @Volatile private var acceptThread: Thread? = null
    @Volatile private var localPort: Int? = null

    fun connect(
        document: org.json.JSONObject,
        credentials: org.json.JSONObject,
        callback: (Boolean, String) -> Unit
    ) {
        lifecycleExecutor.execute {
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

                fun validateHost(value: String, label: String): String {
                    val result = required(value, label)
                    if (result.length > 253 || result.any { it.isWhitespace() } ||
                        result.any { it in "/\\\\@?#" } ||
                        result.any { it.code < 33 || it.code > 126 }
                    ) {
                        throw IllegalArgumentException("$label invalide.")
                    }
                    return result
                }

                val host = validateHost(server.optString("host"), "Hôte")
                val sshPort = server.optInt("port", 22)
                val username = required(settings.optString("username"), "Nom d’utilisateur")
                if (username.any { it.code < 33 || it.code == 127 }) {
                    throw IllegalArgumentException("Nom d’utilisateur SSH invalide.")
                }
                val fingerprint = required(
                    settings.optString("hostKeyFingerprint"),
                    "Empreinte de clé hôte"
                )
                require(sshPort in 1..65535) { "Port SSH invalide." }
                val normalizedFingerprint = fingerprint.replace(":", "").trim()
                val fingerprintIsHex = normalizedFingerprint.matches(Regex("(?i)[0-9a-f]{64}"))
                val fingerprintIsOpenSsh = fingerprint.matches(Regex("SHA256:[A-Za-z0-9+/]{20,}={0,2}"))
                require(fingerprintIsHex || fingerprintIsOpenSsh) {
                    "Empreinte SSH invalide. Utilise 64 caractères hexadécimaux ou le format SHA256:… d’OpenSSH."
                }

                val authMethod = settings.optString("authMethod", "password").lowercase()
                val transportMode = settings.optString("transportMode", "direct").lowercase()
                val payload = settings.optString("payload", "")
                val payloadResponseMode = settings.optString("payloadResponseMode", "http_connect").lowercase()
                val payloadMethod = settings.optString("payloadMethod", "CONNECT").trim().ifBlank { "CONNECT" }
                require(payloadMethod.matches(Regex("[A-Za-z0-9_-]{1,32}"))) { "Méthode HTTP du payload invalide." }
                val rawProxyHost = settings.optString("proxyHost", "").trim()
                val proxyHost = if (rawProxyHost.isBlank()) "" else validateHost(rawProxyHost, "Hôte du proxy")
                val proxyPort = settings.optInt("proxyPort", 0)
                if (transportMode !in setOf("direct", "payload")) throw IllegalArgumentException("Mode de transport SSH non reconnu.")
                if (transportMode == "payload") {
                    if (payloadResponseMode !in setOf("http_connect", "raw")) throw IllegalArgumentException("Mode de réponse du proxy non reconnu.")
                    if (payload.isBlank() || payload.length > 8192) throw IllegalArgumentException("Payload absent ou trop long (maximum 8192 caractères).")
                    if (payload.any { it.code > 255 }) throw IllegalArgumentException("Le payload doit utiliser des caractères compatibles ISO-8859-1.")
                    if (proxyHost.isNotBlank() && proxyPort !in 1..65535) throw IllegalArgumentException("Port du proxy invalide.")
                    if (proxyHost.isBlank() && proxyPort != 0) throw IllegalArgumentException("Renseigne l’hôte du proxy avec son port, ou laisse les deux vides.")
                }
                val password = credentials.optString("password")
                val privateKey = credentials.optString("privateKey")
                val jsch = JSch()
                jsch.setHostKeyRepository(PinnedHostKeyRepository(fingerprint))

                val newSession = jsch.getSession(username, host, sshPort)
                newSession.setConfig("StrictHostKeyChecking", "yes")
                newSession.setConfig(
                    "PreferredAuthentications",
                    if (authMethod == "private_key") "publickey" else "password"
                )
                newSession.setServerAliveInterval(15_000)
                newSession.setServerAliveCountMax(3)
                if (transportMode == "payload") {
                    newSession.setSocketFactory(PayloadSocketFactory(
                        connectHost = if (proxyHost.isBlank()) host else proxyHost,
                        connectPort = if (proxyHost.isBlank()) sshPort else proxyPort,
                        sshHost = host, sshPort = sshPort, payload = payload,
                        method = payloadMethod, responseMode = payloadResponseMode
                    ))
                }

                when (authMethod) {
                    "password" -> {
                        if (password.isBlank()) throw IllegalArgumentException("Mot de passe SSH absent.")
                        newSession.setPassword(password)
                    }
                    "private_key" -> {
                        if (privateKey.isBlank()) throw IllegalArgumentException("Clé privée SSH absente.")
                        jsch.addIdentity(
                            "swiftsky-user-key",
                            privateKey.toByteArray(Charsets.UTF_8),
                            null,
                            null
                        )
                    }
                    else -> throw IllegalArgumentException(
                        "Méthode SSH inconnue. Choisis password ou private_key."
                    )
                }

                newSession.connect(15_000)
                val listener = ServerSocket(0, 32, InetAddress.getByName("127.0.0.1"))
                session = newSession
                proxyServer = listener
                localPort = listener.localPort
                startAcceptLoop(listener, newSession)

                callback(
                    true,
                    "Tunnel SSH établi. Proxy SOCKS5 local : 127.0.0.1:${listener.localPort}. Le trafic des applications doit utiliser ce proxy."
                )
            } catch (error: Exception) {
                disconnectSession()
                callback(false, error.message?.take(180) ?: "Échec de la connexion SSH.")
            }
        }
    }

    fun disconnect(callback: (Boolean, String) -> Unit) {
        lifecycleExecutor.execute {
            disconnectSession()
            callback(false, "Tunnel SSH déconnecté.")
        }
    }

    private fun startAcceptLoop(listener: ServerSocket, sshSession: Session) {
        val thread = Thread({
            while (!listener.isClosed && sshSession.isConnected) {
                try {
                    val client = listener.accept()
                    clientExecutor.execute { handleSocksClient(client, sshSession) }
                } catch (_: Exception) {
                    if (!listener.isClosed) continue
                    break
                }
            }
        }, "SwiftSky-SSH-SOCKS-Accept")
        thread.isDaemon = true
        acceptThread = thread
        thread.start()
    }

    private fun handleSocksClient(client: Socket, sshSession: Session) {
        var channel: ChannelDirectTCPIP? = null
        try {
            client.soTimeout = 15_000
            val input = client.getInputStream()
            val output = client.getOutputStream()

            val version = input.read()
            val methodCount = input.read()
            if (version != 5 || methodCount !in 1..32) return
            val methods = ByteArray(methodCount)
            readFully(input, methods)
            if (methods.none { (it.toInt() and 0xff) == 0 }) {
                output.write(byteArrayOf(5, 0xff.toByte()))
                output.flush()
                return
            }
            output.write(byteArrayOf(5, 0))
            output.flush()

            val request = ByteArray(4)
            readFully(input, request)
            if ((request[0].toInt() and 0xff) != 5 ||
                (request[1].toInt() and 0xff) != 1 ||
                request[2].toInt() != 0
            ) {
                writeSocksReply(output, 7)
                return
            }

            val destinationHost = when (request[3].toInt() and 0xff) {
                1 -> {
                    val address = ByteArray(4)
                    readFully(input, address)
                    InetAddress.getByAddress(address).hostAddress
                }
                3 -> {
                    val length = input.read()
                    if (length !in 1..255) {
                        writeSocksReply(output, 8)
                        return
                    }
                    val name = ByteArray(length)
                    readFully(input, name)
                    String(name, Charsets.UTF_8)
                }
                4 -> {
                    val address = ByteArray(16)
                    readFully(input, address)
                    InetAddress.getByAddress(address).hostAddress
                }
                else -> {
                    writeSocksReply(output, 8)
                    return
                }
            }

            val portBytes = ByteArray(2)
            readFully(input, portBytes)
            val destinationPort = ((portBytes[0].toInt() and 0xff) shl 8) or
                (portBytes[1].toInt() and 0xff)
            if (destinationPort !in 1..65535 || destinationHost.isBlank()) {
                writeSocksReply(output, 8)
                return
            }

            if (!sshSession.isConnected) {
                writeSocksReply(output, 1)
                return
            }

            channel = sshSession.openChannel("direct-tcpip") as ChannelDirectTCPIP
            channel.setHost(destinationHost)
            channel.setPort(destinationPort)
            channel.setOrgIPAddress("127.0.0.1")
            channel.setOrgPort(client.port)
            channel.setInputStream(input)
            channel.setOutputStream(output)
            channel.connect(15_000)
            client.soTimeout = 0
            writeSocksReply(output, 0)

            while (!client.isClosed && channel.isConnected) {
                Thread.sleep(250)
            }
        } catch (_: Exception) {
            try {
                if (!client.isClosed) writeSocksReply(client.getOutputStream(), 1)
            } catch (_: Exception) { }
        } finally {
            try { channel?.disconnect() } catch (_: Exception) { }
            try { client.close() } catch (_: Exception) { }
        }
    }

    private fun readFully(input: java.io.InputStream, target: ByteArray) {
        var offset = 0
        while (offset < target.size) {
            val count = input.read(target, offset, target.size - offset)
            if (count < 0) throw java.io.EOFException("Connexion SOCKS5 interrompue.")
            offset += count
        }
    }

    private fun writeSocksReply(output: java.io.OutputStream, status: Int) {
        output.write(byteArrayOf(5, status.toByte(), 0, 1, 0, 0, 0, 0, 0, 0))
        output.flush()
    }

    private fun disconnectSession() {
        try { proxyServer?.close() } catch (_: Exception) { }
        proxyServer = null
        acceptThread = null
        localPort = null
        try { session?.disconnect() } catch (_: Exception) { }
        session = null
    }


    /**
     * Writes a user-provided HTTP/custom payload before JSch starts its SSH handshake.
     * This is raw TCP payload support; TLS/SNI and app-specific formats are separate transports.
     */
    private class PayloadSocketFactory(
        private val connectHost: String,
        private val connectPort: Int,
        private val sshHost: String,
        private val sshPort: Int,
        private val payload: String,
        private val method: String,
        private val responseMode: String
    ) : SocketFactory {
        // Weak keys prevent closed transport sockets from being retained for the app lifetime.
        private val preparedInputs = Collections.synchronizedMap(WeakHashMap<Socket, InputStream>())

        override fun createSocket(host: String, port: Int): Socket {
            val socket = Socket()
            socket.connect(InetSocketAddress(connectHost, connectPort), 15_000)
            socket.tcpNoDelay = true
            socket.soTimeout = 15_000
            try {
                val rendered = payload
                    .replace("[crlf]", "\r\n", ignoreCase = true)
                    .replace("[lf]", "\n", ignoreCase = true)
                    .replace("[host_port]", "${sshHost}:${sshPort}", ignoreCase = true)
                    .replace("[host]", sshHost, ignoreCase = true)
                    .replace("[port]", sshPort.toString(), ignoreCase = true)
                    .replace("[protocol]", "HTTP/1.1", ignoreCase = true)
                    .replace("[method]", method, ignoreCase = true)
                socket.getOutputStream().write(rendered.toByteArray(Charsets.ISO_8859_1))
                socket.getOutputStream().flush()

                // HTTP CONNECT gateways must acknowledge the tunnel. Raw mode returns immediately
                // so SSH can send its identification before waiting for the server banner.
                val input = java.io.PushbackInputStream(socket.getInputStream(), 5)
                if (responseMode == "http_connect") {
                    val prefix = ByteArray(5)
                    var count = 0
                    while (count < prefix.size) {
                        val read = input.read(prefix, count, prefix.size - count)
                        if (read < 0) throw java.io.EOFException("Réponse HTTP du proxy interrompue.")
                        count += read
                    }
                    if (!String(prefix, Charsets.US_ASCII).equals("HTTP/", ignoreCase = true)) {
                        input.unread(prefix, 0, count)
                        throw java.io.IOException("Le proxy n’a pas renvoyé de réponse HTTP CONNECT. Essaie le mode de réponse brute si la passerelle attend la bannière SSH.")
                    }
                    val header = StringBuilder(String(prefix, Charsets.US_ASCII))
                    while (header.length < 16_384 && !header.endsWith("\r\n\r\n") && !header.endsWith("\n\n")) {
                        val value = input.read()
                        if (value < 0) throw java.io.EOFException("Réponse HTTP du proxy interrompue.")
                        header.append(value.toChar())
                    }
                    if (!header.endsWith("\r\n\r\n") && !header.endsWith("\n\n")) {
                        throw java.io.IOException("En-têtes HTTP du proxy incomplets ou trop longs.")
                    }
                    val statusLine = header.lineSequence().firstOrNull().orEmpty()
                    val statusCode = statusLine.trim().split(Regex("\\s+")).getOrNull(1)?.toIntOrNull()
                    if (statusCode == null || statusCode !in 200..299) {
                        val detail = when (statusCode) {
                            401 -> "authentification requise ou refusée par la passerelle"
                            403 -> "accès interdit par la passerelle"
                            407 -> "authentification du proxy requise"
                            else -> "réponse HTTP non acceptée"
                        }
                        throw java.io.IOException("Le proxy a refusé le tunnel HTTP : " + (statusCode?.toString() ?: "statut inconnu") + " (" + detail + "). Essaie le mode Brute uniquement si la passerelle attend la bannière SSH.")
                    }
                }
                // In raw mode no read is attempted here: JSch must send its SSH banner first.
                socket.soTimeout = 0
                preparedInputs[socket] = input
                return socket
            } catch (error: Exception) {
                try { socket.close() } catch (_: Exception) { }
                throw error
            }
        }

        override fun getInputStream(socket: Socket): InputStream =
            preparedInputs[socket] ?: socket.getInputStream()

        override fun getOutputStream(socket: Socket): OutputStream = socket.getOutputStream()
    }
    private class PinnedHostKeyRepository(private val expected: String) : HostKeyRepository {
        private val expectedHex = expected.replace(":", "").trim().takeIf {
            it.matches(Regex("(?i)[0-9a-f]{64}"))
        }?.lowercase()
        private val expectedOpenSsh = expected.trim().removeSuffix("=")

        override fun check(host: String?, key: ByteArray?): Int {
            if (key == null) return HostKeyRepository.NOT_INCLUDED
            val digest = MessageDigest.getInstance("SHA-256").digest(key)
            val matches = if (expectedHex != null) {
                val actualHex = digest.joinToString("") { byte -> "%02x".format(byte) }
                MessageDigest.isEqual(
                    actualHex.toByteArray(Charsets.US_ASCII),
                    expectedHex.toByteArray(Charsets.US_ASCII)
                )
            } else {
                val actual = "SHA256:" + Base64.encodeToString(
                    digest,
                    Base64.NO_WRAP or Base64.NO_PADDING
                )
                MessageDigest.isEqual(
                    actual.toByteArray(Charsets.US_ASCII),
                    expectedOpenSsh.toByteArray(Charsets.US_ASCII)
                )
            }
            return if (matches) HostKeyRepository.OK else HostKeyRepository.CHANGED
        }

        override fun add(hostkey: com.jcraft.jsch.HostKey?, passphrase: com.jcraft.jsch.UserInfo?) = Unit
        override fun remove(host: String?, type: String?) = Unit
        override fun remove(host: String?, type: String?, key: ByteArray?) = Unit
        override fun getHostKey(): Array<com.jcraft.jsch.HostKey>? = null
        override fun getHostKey(host: String?, type: String?): Array<com.jcraft.jsch.HostKey>? = null
        override fun getKnownHostsRepositoryID(): String = "SwiftSky pinned SSH host key"
    }
}
