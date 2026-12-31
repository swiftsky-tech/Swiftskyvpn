package com.swiftsky.vpn
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebView
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity

class MainActivity : AppCompatActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val webView = WebView(this)
        setContentView(webView)
        webView.settings.javaScriptEnabled = true
        webView.settings.domStorageEnabled = true
        webView.addJavascriptInterface(Bridge(), "AndroidBridge")
        webView.loadUrl("file:///android_asset/index.html")
    }
    inner class Bridge {
        @JavascriptInterface fun onConnectClicked(server: String, protocol: String) {
            runOnUiThread { Toast.makeText(this@MainActivity, "Connexion: $server / $protocol", Toast.LENGTH_LONG).show() }
        }
        @JavascriptInterface fun onDisconnectClicked() {
            runOnUiThread { Toast.makeText(this@MainActivity, "Déconnecté", Toast.LENGTH_SHORT).show() }
        }
    }
}
