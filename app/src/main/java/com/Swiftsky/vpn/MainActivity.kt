package com.swiftsky.vpn

import android.annotation.SuppressLint
import android.os.Bundle
import android.webkit.JavascriptInterface
import android.webkit.WebChromeClient
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.appcompat.app.AppCompatActivity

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
