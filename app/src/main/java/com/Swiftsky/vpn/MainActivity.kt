package com.swiftsky.vpn

import android.annotation.SuppressLint
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity
import org.json.JSONObject
import java.io.File

class MainActivity : AppCompatActivity() {
    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val webView = WebView(this)
        webView.webViewClient = WebViewClient()
        webView.webChromeClient = WebChromeClient()
        webView.settings.javaScriptEnabled = true
        webView.settings.domStorageEnabled = true
        webView.addJavascriptInterface(Bridge(), "AndroidBridge")

        setContentView(webView)
        webView.loadUrl("file:///android_asset/index.html")
    }

    inner class Bridge {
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
                if (file.parentFile != directory || !file.isFile || !file.delete()) {
                    "ERROR:Suppression impossible."
                } else {
                    "OK"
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
