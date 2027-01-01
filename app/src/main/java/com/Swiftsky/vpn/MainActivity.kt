package com.swiftsky.vpn

import android.annotation.SuppressLint
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.net.VpnService
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import org.json.JSONObject
import java.io.File
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import android.util.Base64

class MainActivity : AppCompatActivity() {
    private lateinit var appWebView: WebView
    private lateinit var bridge: Bridge
    private var pendingWireGuardConfig: String? = null
    @Volatile private var activeProtocol: String? = null
    private val vpnPermissionRequest = 7401
    private val filePickerRequest = 7402
    private var pendingFileCallback: android.webkit.ValueCallback<Array<Uri>>? = null

    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val webView = WebView(this)
        webView.webViewClient = WebViewClient()
        webView.webChromeClient = object : WebChromeClient() {
            override fun onShowFileChooser(
                view: WebView,
                filePathCallback: android.webkit.ValueCallback<Array<Uri>>,
                fileChooserParams: FileChooserParams
            ): Boolean {
                pendingFileCallback?.onReceiveValue(null)
                pendingFileCallback = filePathCallback
                return try {
                    val intent = Intent(Intent.ACTION_OPEN_DOCUMENT).apply {
                        addCategory(Intent.CATEGORY_OPENABLE)
                        type = "*/*"
                        putExtra(Intent.EXTRA_MIME_TYPES, arrayOf(
                            "application/json", "text/plain", "application/octet-stream"
                        ))
                    }
                    startActivityForResult(intent, filePickerRequest)
                    true
                } catch (_: Exception) {
                    pendingFileCallback = null
                    filePathCallback.onReceiveValue(null)
                    Toast.makeText(this@MainActivity, "Sélecteur de fichiers indisponible.", Toast.LENGTH_LONG).show()
                    false
                }
            }
        }
        webView.settings.javaScriptEnabled = true
        webView.settings.domStorageEnabled = true
        bridge = Bridge()
        appWebView = webView
        webView.addJavascriptInterface(bridge, "AndroidBridge")

        setContentView(webView)
        webView.loadUrl("file:///android_asset/index.html")
    }


    override fun onActivityResult(requestCode: Int, resultCode: Int, data: android.content.Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == filePickerRequest) {
            val callback = pendingFileCallback
            pendingFileCallback = null
            callback?.onReceiveValue(
                if (resultCode == RESULT_OK && data?.data != null) arrayOf(data.data!!) else null
            )
            return
        }
        if (requestCode == vpnPermissionRequest) {
            val fileName = pendingWireGuardConfig
            pendingWireGuardConfig = null
            if (resultCode == RESULT_OK && fileName != null) activateWireGuard(fileName)
            else notifyVpnResult(false, "Autorisation VPN refusée.")
        }
    }

    private fun beginConnection(fileName: String) {
        try {
            if (!fileName.matches(Regex("[a-z0-9_-]{1,32}_[0-9]+\\.swift"))) {
                notifyVpnResult(false, "Nom de configuration invalide.")
                return
            }
            val directory = File(filesDir, "configs").canonicalFile
            val configFile = File(directory, fileName).canonicalFile
            if (configFile.parentFile != directory || !configFile.isFile) {
                notifyVpnResult(false, "Configuration introuvable.")
                return
            }
            when (JSONObject(configFile.readText(Charsets.UTF_8)).optString("protocol")) {
                "wireguard" -> beginWireGuard(fileName)
                "ssh" -> activateSsh(fileName)
                else -> notifyVpnResult(false, "Moteur non intégré pour ce protocole. WireGuard et SSH sont disponibles.")
            }
        } catch (_: Exception) {
            notifyVpnResult(false, "Impossible de charger cette configuration.")
        }
    }

    private fun beginWireGuard(fileName: String) {
        val permissionIntent = VpnService.prepare(this)
        if (permissionIntent != null) {
            pendingWireGuardConfig = fileName
            startActivityForResult(permissionIntent, vpnPermissionRequest)
        } else activateWireGuard(fileName)
    }

    private fun activateWireGuard(fileName: String) {
        try {
            if (!fileName.matches(Regex("[a-z0-9_-]{1,32}_[0-9]+\\.swift"))) {
                notifyVpnResult(false, "Nom de configuration invalide.")
                return
            }
            val directory = File(filesDir, "configs").canonicalFile
            val configFile = File(directory, fileName).canonicalFile
            if (configFile.parentFile != directory || !configFile.isFile) {
                notifyVpnResult(false, "Configuration introuvable.")
                return
            }
            val document = JSONObject(configFile.readText(Charsets.UTF_8))
            if (document.optString("protocol") != "wireguard") {
                notifyVpnResult(false, "Ce protocole n’est pas encore connecté. WireGuard est le premier moteur intégré.")
                return
            }
            val credentials = bridge.readCredentials(fileName)
            if (credentials == null || credentials.optString("privateKey").isBlank()) {
                notifyVpnResult(false, "Clé privée WireGuard absente. Enregistre-la dans la configuration.")
                return
            }
            WireGuardEngine.connect(this, document, credentials) { success, message ->
                if (success) activeProtocol = "wireguard"
                notifyVpnResult(success, message)
            }
        } catch (_: Exception) {
            notifyVpnResult(false, "Impossible de charger cette configuration.")
        }
    }

    private fun activateSsh(fileName: String) {
        try {
            val directory = File(filesDir, "configs").canonicalFile
            val configFile = File(directory, fileName).canonicalFile
            if (configFile.parentFile != directory || !configFile.isFile) {
                notifyVpnResult(false, "Configuration SSH introuvable.")
                return
            }
            val document = JSONObject(configFile.readText(Charsets.UTF_8))
            if (document.optString("protocol") != "ssh") {
                notifyVpnResult(false, "Cette configuration n’est pas SSH.")
                return
            }
            val credentials = bridge.readCredentials(fileName)
            if (credentials == null) {
                notifyVpnResult(false, "Identifiants SSH absents. Enregistre le mot de passe ou la clé privée.")
                return
            }
            SshEngine.connect(document, credentials) { success, message ->
                if (success) activeProtocol = "ssh"
                notifyVpnResult(success, message)
            }
        } catch (_: Exception) {
            notifyVpnResult(false, "Impossible de charger cette configuration SSH.")
        }
    }

    private fun notifyVpnResult(connected: Boolean, message: String) {
        if (!connected) activeProtocol = null
        runOnUiThread {
            appWebView.evaluateJavascript("window.onNativeVpnResult(${JSONObject.quote(message)}, $connected)", null)
            Toast.makeText(this, message, Toast.LENGTH_LONG).show()
        }
    }

    inner class Bridge {
        @JavascriptInterface
        fun connectConfig(fileName: String): String {
            if (!fileName.matches(Regex("[a-z0-9_-]{1,32}_[0-9]+\\.swift"))) return "ERROR:Nom de fichier invalide."
            runOnUiThread { beginConnection(fileName) }
            return "PENDING"
        }

        @JavascriptInterface
        fun disconnectVpn(): String {
            if (activeProtocol == "ssh") {
                SshEngine.disconnect { isConnected, message -> notifyVpnResult(isConnected, message) }
            } else {
                WireGuardEngine.disconnect { isConnected, message -> notifyVpnResult(isConnected, message) }
            }
            return "PENDING"
        }

        @JavascriptInterface
        fun saveConfig(name: String, content: String): String {
            return try {
                if (name.isBlank() || name.length > 48 || content.length > 64 * 1024) {
                    return "ERROR:Nom ou fichier invalide."
                }

                val document = JSONObject(content)
                if (document.optString("format") != "swiftsky" ||
                    document.optInt("version", -1) != 1 ||
                    document.optString("status") != "draft"
                ) {
                    return "ERROR:Format de configuration non reconnu."
                }

                val protocol = document.optString("protocol")
                val allowedProtocols = setOf("wireguard", "openvpn", "ssh", "vless", "vmess", "trojan")
                if (protocol !in allowedProtocols) {
                    return "ERROR:Protocole non pris en charge."
                }

                val forbiddenKeys = setOf(
                    "password", "privatekey", "private_key", "uuid", "token",
                    "secret", "authorization", "credential"
                )
                fun containsSecretKey(value: Any?): Boolean {
                    return when (value) {
                        is JSONObject -> {
                            val keys = value.keys()
                            while (keys.hasNext()) {
                                val key = keys.next()
                                if (key.lowercase() in forbiddenKeys || containsSecretKey(value.opt(key))) {
                                    return true
                                }
                            }
                            false
                        }
                        is org.json.JSONArray -> {
                            for (index in 0 until value.length()) {
                                if (containsSecretKey(value.opt(index))) return true
                            }
                            false
                        }
                        else -> false
                    }
                }
                if (containsSecretKey(document)) {
                    return "ERROR:Les secrets ne peuvent pas être enregistrés dans ce brouillon."
                }

                val safeName = name.lowercase()
                    .replace(Regex("[^a-z0-9_-]+"), "-")
                    .trim('-')
                    .take(32)
                    .ifBlank { "configuration" }
                val directory = File(filesDir, "configs").apply { mkdirs() }
                val file = File(directory, "${safeName}_${System.currentTimeMillis()}.swift")
                file.writeText(document.toString(2), Charsets.UTF_8)
                "OK:${file.name}"
            } catch (error: Exception) {
                "ERROR:Impossible d’enregistrer la configuration."
            }
        }

        private fun credentialKey(): SecretKey {
            val store = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
            val alias = "swiftsky.credentials.aes.v1"
            val existing = store.getKey(alias, null) as? SecretKey
            if (existing != null) return existing
            val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
            generator.init(
                KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
                )
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .setRandomizedEncryptionRequired(true)
                    .build()
            )
            return generator.generateKey()
        }

        @JavascriptInterface
        fun getConfig(fileName: String): String {
            return try {
                if (!fileName.matches(Regex("[a-z0-9_-]{1,32}_[0-9]+\\.swift"))) return "ERROR:Nom de fichier invalide."
                val directory = File(filesDir, "configs").canonicalFile
                val file = File(directory, fileName).canonicalFile
                if (file.parentFile != directory || !file.isFile || file.length() > 64 * 1024) return "ERROR:Configuration introuvable ou trop volumineuse."
                file.readText(Charsets.UTF_8)
            } catch (_: Exception) { "ERROR:Lecture de configuration impossible." }
        }

        @JavascriptInterface
        fun importConfig(sourceName: String, content: String): String {
            return try {
                if (content.length > 64 * 1024) return "ERROR:Fichier trop volumineux (64 Ko maximum)."
                val document = JSONObject(content)
                if (document.optString("format") != "swiftsky" || document.optInt("version", -1) != 1) return "ERROR:Format .swift non reconnu."
                saveConfig(document.optString("name", sourceName.substringBeforeLast('.')), content)
            } catch (_: Exception) { "ERROR:Fichier .swift invalide." }
        }

        @JavascriptInterface
        fun updateConfig(fileName: String, content: String): String {
            return try {
                if (!fileName.matches(Regex("[a-z0-9_-]{1,32}_[0-9]+\\.swift")) || content.length > 64 * 1024) return "ERROR:Nom ou fichier invalide."
                val directory = File(filesDir, "configs").canonicalFile
                val target = File(directory, fileName).canonicalFile
                if (target.parentFile != directory || !target.isFile) return "ERROR:Configuration introuvable."
                val document = JSONObject(content)
                if (document.optString("format") != "swiftsky" || document.optInt("version", -1) != 1 || document.optString("status") != "draft") return "ERROR:Format de configuration non reconnu."
                val protocol = document.optString("protocol")
                if (protocol !in setOf("wireguard", "openvpn", "ssh", "vless", "vmess", "trojan")) return "ERROR:Protocole non pris en charge."
                val forbidden = setOf("password", "privatekey", "private_key", "uuid", "token", "secret", "authorization", "credential")
                fun hasSecret(value: Any?): Boolean = when (value) {
                    is JSONObject -> value.keys().asSequence().any { it.lowercase() in forbidden || hasSecret(value.opt(it)) }
                    is org.json.JSONArray -> (0 until value.length()).any { hasSecret(value.opt(it)) }
                    else -> false
                }
                if (hasSecret(document)) return "ERROR:Les identifiants doivent rester dans le stockage chiffré."
                val tempName = saveConfig(document.optString("name", "Configuration"), content)
                if (!tempName.startsWith("OK:")) return tempName
                val temp = File(directory, tempName.substring(3)).canonicalFile
                target.writeText(temp.readText(Charsets.UTF_8), Charsets.UTF_8)
                temp.delete()
                "OK:$fileName"
            } catch (_: Exception) { "ERROR:Modification impossible." }
        }

        private fun maskConfigValue(value: Any?, path: String, masks: Set<String>): Any? {
            if (path in masks) return "[MASQUÉ]"
            return when (value) {
                is JSONObject -> JSONObject().apply {
                    val keys = value.keys()
                    while (keys.hasNext()) {
                        val key = keys.next()
                        put(key, maskConfigValue(value.opt(key), if (path.isEmpty()) key else "$path.$key", masks))
                    }
                }
                is org.json.JSONArray -> org.json.JSONArray().apply {
                    for (index in 0 until value.length()) put(maskConfigValue(value.opt(index), "$path[$index]", masks))
                }
                else -> value
            }
        }

        private fun sendConfigFile(fileName: String, exportOnly: Boolean, maskFieldsJson: String): String {
            return try {
                if (!fileName.matches(Regex("[a-z0-9_-]{1,32}_[0-9]+\\.swift"))) return "ERROR:Nom de fichier invalide."
                if (maskFieldsJson.length > 8192) return "ERROR:Options de masquage invalides."
                val directory = File(filesDir, "configs").canonicalFile
                val source = File(directory, fileName).canonicalFile
                if (source.parentFile != directory || !source.isFile || source.length() > 64 * 1024) return "ERROR:Configuration introuvable."
                val masksArray = org.json.JSONArray(maskFieldsJson)
                if (masksArray.length() > 128) return "ERROR:Trop de champs sélectionnés."
                val masks = (0 until masksArray.length()).map { masksArray.getString(it) }.toSet()
                val original = JSONObject(source.readText(Charsets.UTF_8))
                val masked = maskConfigValue(original, "", masks) as JSONObject
                val outgoing = File(cacheDir, fileName)
                outgoing.writeText(masked.toString(2), Charsets.UTF_8)
                val uri = androidx.core.content.FileProvider.getUriForFile(this@MainActivity, "$packageName.fileprovider", outgoing)
                val intent = Intent(Intent.ACTION_SEND).apply {
                    type = "application/json"
                    putExtra(Intent.EXTRA_STREAM, uri)
                    putExtra(Intent.EXTRA_SUBJECT, fileName)
                    clipData = android.content.ClipData.newUri(contentResolver, fileName, uri)
                    addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
                }
                startActivity(Intent.createChooser(intent, if (exportOnly) "Exporter la configuration .swift" else "Partager la configuration .swift"))
                "OK"
            } catch (_: Exception) { "ERROR:Impossible de préparer le fichier à partager." }
        }

        @JavascriptInterface
        fun shareConfig(fileName: String, maskFieldsJson: String): String = sendConfigFile(fileName, false, maskFieldsJson)

        @JavascriptInterface
        fun exportConfig(fileName: String, maskFieldsJson: String): String = sendConfigFile(fileName, true, maskFieldsJson)

        @JavascriptInterface
        fun saveCredentials(fileName: String, credentialsJson: String): String {
            return try {
                if (!fileName.matches(Regex("[a-z0-9_-]{1,32}_[0-9]+\\.swift")) ||
                    credentialsJson.isBlank() || credentialsJson.length > 32 * 1024
                ) return "ERROR:Identifiants ou nom de fichier invalide."
                val directory = File(filesDir, "configs").canonicalFile
                val configFile = File(directory, fileName).canonicalFile
                if (configFile.parentFile != directory || !configFile.isFile) {
                    return "ERROR:Configuration introuvable."
                }
                val credentials = JSONObject(credentialsJson)
                if (credentials.length() == 0) return "ERROR:Aucun identifiant renseigné."
                val allowedCredentialKeys = setOf("password", "privateKey", "uuid", "token", "username")
                val credentialKeys = credentials.keys()
                while (credentialKeys.hasNext()) {
                    val key = credentialKeys.next()
                    val value = credentials.opt(key)
                    if (key !in allowedCredentialKeys || value !is String || value.isBlank() || value.length > 8192) {
                        return "ERROR:Champ d’identifiant non valide."
                    }
                }
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.ENCRYPT_MODE, credentialKey())
                val encrypted = cipher.doFinal(credentials.toString().toByteArray(Charsets.UTF_8))
                val payload = JSONObject().apply {
                    put("version", 1)
                    put("iv", Base64.encodeToString(cipher.iv, Base64.NO_WRAP))
                    put("ciphertext", Base64.encodeToString(encrypted, Base64.NO_WRAP))
                }
                val secretFile = File(directory, fileName.removeSuffix(".swift") + ".secrets")
                secretFile.writeText(payload.toString(), Charsets.UTF_8)
                "OK"
            } catch (_: Exception) {
                "ERROR:Chiffrement ou enregistrement impossible."
            }
        }

        fun readCredentials(fileName: String): JSONObject? {
            if (!fileName.matches(Regex("[a-z0-9_-]{1,32}_[0-9]+\\.swift"))) return null
            return try {
                val directory = File(filesDir, "configs").canonicalFile
                val configFile = File(directory, fileName).canonicalFile
                if (configFile.parentFile != directory || !configFile.isFile) return null
                val secretFile = File(directory, fileName.removeSuffix(".swift") + ".secrets")
                if (!secretFile.isFile) return null
                val payload = JSONObject(secretFile.readText(Charsets.UTF_8))
                if (payload.optInt("version", -1) != 1) return null
                val iv = Base64.decode(payload.getString("iv"), Base64.NO_WRAP)
                val ciphertext = Base64.decode(payload.getString("ciphertext"), Base64.NO_WRAP)
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, credentialKey(), GCMParameterSpec(128, iv))
                JSONObject(String(cipher.doFinal(ciphertext), Charsets.UTF_8))
            } catch (_: Exception) {
                null
            }
        }

        @JavascriptInterface
        fun listConfigs(): String {
            return try {
                val directory = File(filesDir, "configs")
                val items = org.json.JSONArray()
                directory.listFiles()
                    ?.filter { it.isFile && it.name.endsWith(".swift") }
                    ?.sortedByDescending { it.lastModified() }
                    ?.forEach { file ->
                        try {
                            val document = JSONObject(file.readText(Charsets.UTF_8))
                            val server = document.optJSONObject("server") ?: JSONObject()
                            items.put(JSONObject().apply {
                                put("file", file.name)
                                put("name", document.optString("name", "Configuration"))
                                put("protocol", document.optString("protocol", "unknown"))
                                put("host", server.optString("host", ""))
                                put("port", server.optInt("port", 0))
                                put("status", document.optString("status", "unknown"))
                                put("hasCredentials", File(directory, file.name.removeSuffix(".swift") + ".secrets").isFile)
                            })
                        } catch (_: Exception) {
                            // Ignore malformed files rather than exposing their contents.
                        }
                    }
                items.toString()
            } catch (_: Exception) {
                "[]"
            }
        }

        @JavascriptInterface
        fun deleteConfig(fileName: String): String {
            return try {
                if (!fileName.matches(Regex("[a-z0-9_-]{1,32}_[0-9]+\\.swift"))) {
                    return "ERROR:Nom de fichier invalide."
                }
                val directory = File(filesDir, "configs").canonicalFile
                val file = File(directory, fileName).canonicalFile
                if (file.parentFile != directory || !file.isFile) {
                    "ERROR:Suppression impossible."
                } else {
                    val secrets = File(directory, fileName.removeSuffix(".swift") + ".secrets")
                    secrets.delete()
                    if (file.delete()) "OK" else "ERROR:Suppression impossible."
                }
            } catch (_: Exception) {
                "ERROR:Suppression impossible."
            }
        }

        @JavascriptInterface
        fun onConnectClicked(server: String, protocol: String) {
            runOnUiThread {
                Toast.makeText(
                    this@MainActivity,
                    "VPN non disponible : le moteur n'est pas encore intégré.",
                    Toast.LENGTH_LONG
                ).show()
            }
        }

        @JavascriptInterface
        fun onDisconnectClicked() {
            runOnUiThread {
                Toast.makeText(
                    this@MainActivity,
                    "Aucune connexion VPN active.",
                    Toast.LENGTH_SHORT
                ).show()
            }
        }
    }
}
