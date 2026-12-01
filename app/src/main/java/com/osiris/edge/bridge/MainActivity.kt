package com.osiris.edge.bridge

import android.app.Activity
import android.content.Intent
import android.content.res.Configuration
import android.graphics.Color
import android.graphics.Typeface
import android.graphics.drawable.GradientDrawable
import android.os.Build
import android.os.Bundle
import android.util.TypedValue
import android.view.Gravity
import android.widget.Button
import android.widget.LinearLayout
import android.widget.ScrollView
import android.widget.TextView
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.net.HttpURLConnection
import java.net.URL

class MainActivity : Activity() {

    private val bgScope = CoroutineScope(Dispatchers.IO + SupervisorJob())

    private lateinit var cardsContainer: LinearLayout
    private lateinit var statusValue: TextView
    private lateinit var backendValue: TextView
    private lateinit var ledgerValue: TextView
    private lateinit var keysValue: TextView
    private lateinit var memoryValue: TextView
    private lateinit var headHashValue: TextView
    private lateinit var displayValue: TextView
    private var lastTwoColumnMode: Boolean? = null

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val serviceIntent = Intent(this, BridgeCoreService::class.java)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            startForegroundService(serviceIntent)
        } else {
            startService(serviceIntent)
        }

        @Suppress("DEPRECATION")
        window.statusBarColor = Color.parseColor("#0A0E17")
        @Suppress("DEPRECATION")
        window.navigationBarColor = Color.parseColor("#0A0E17")

        val scroll = ScrollView(this).apply {
            setBackgroundColor(Color.parseColor("#0A0E17"))
            isFillViewport = true
        }

        val root = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = dp(24)
            setPadding(pad, dp(36), pad, pad)
        }

        val title = TextView(this).apply {
            text = "OSIRIS // EDGE BRIDGE"
            setTextColor(Color.parseColor("#00E5FF"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 22f)
            typeface = Typeface.MONOSPACE
        }

        val soc = if (Build.VERSION.SDK_INT >= 31) Build.SOC_MODEL else Build.HARDWARE
        val nodeId = NodeIdentity.resolveNodeId(Build.MODEL, Build.DEVICE)
        val subtitle = TextView(this).apply {
            text = "${Build.MANUFACTURER} ${Build.MODEL} (${Build.DEVICE} / $soc) • $nodeId"
            setTextColor(Color.parseColor("#8A94A6"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 14f)
            setPadding(0, dp(6), 0, dp(20))
        }

        root.addView(title)
        root.addView(subtitle)

        cardsContainer = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            )
        }
        root.addView(cardsContainer)
        rebuildCardGrid(resources.configuration)

        val reloadBtn = Button(this).apply {
            text = "Re-Initialize Engine & Verify Ledger"
            setTextColor(Color.parseColor("#0A0E17"))
            typeface = Typeface.DEFAULT_BOLD
            isAllCaps = false
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#00E5FF"))
                cornerRadius = dp(12).toFloat()
            }
            val lp = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                dp(52)
            ).apply {
                topMargin = dp(24)
            }
            layoutParams = lp
            setOnClickListener {
                statusValue.text = "RELOADING"
                statusValue.setTextColor(Color.parseColor("#FFAB00"))
                val reloadIntent = Intent(this@MainActivity, BridgeCoreService::class.java).apply {
                    action = BridgeCoreService.ACTION_RELOAD_ENGINE
                }
                startService(reloadIntent)
            }
        }
        root.addView(reloadBtn)

        scroll.addView(root)
        setContentView(scroll)

        startTelemetryLoop()
    }

    override fun onConfigurationChanged(newConfig: Configuration) {
        super.onConfigurationChanged(newConfig)
        rebuildCardGrid(newConfig)
        updateDisplayCard(newConfig)
    }

    private fun isUnfoldedWide(cfg: Configuration): Boolean =
        cfg.screenWidthDp >= 600 || cfg.smallestScreenWidthDp >= 600

    private fun formatDisplaySummary(cfg: Configuration): String {
        val mode = if (isUnfoldedWide(cfg)) "WIDE_INNER_LAYOUT" else "COMPACT_COVER_LAYOUT"
        return "$mode (${cfg.screenWidthDp}x${cfg.screenHeightDp}dp, sw${cfg.smallestScreenWidthDp}dp)"
    }

    private fun updateDisplayCard(cfg: Configuration) {
        if (::displayValue.isInitialized) {
            displayValue.text = formatDisplaySummary(cfg)
        }
    }

    private fun rebuildCardGrid(cfg: Configuration) {
        val twoCol = isUnfoldedWide(cfg)
        if (lastTwoColumnMode == twoCol && cardsContainer.childCount > 0) {
            updateDisplayCard(cfg)
            return
        }
        val prevStatus = if (::statusValue.isInitialized) statusValue.text.toString() else "INITIALIZING"
        val prevStatusColor = if (::statusValue.isInitialized) statusValue.currentTextColor else Color.parseColor("#FFAB00")
        val prevBackend = if (::backendValue.isInitialized) backendValue.text.toString() else "Probing LiteRT-LM / Ollama..."
        val prevLedger = if (::ledgerValue.isInitialized) ledgerValue.text.toString() else "Verifying..."
        val prevLedgerColor = if (::ledgerValue.isInitialized) ledgerValue.currentTextColor else Color.parseColor("#E0E0E0")
        val prevKeys = if (::keysValue.isInitialized) keysValue.text.toString() else "0"
        val prevMem = if (::memoryValue.isInitialized) memoryValue.text.toString() else "127.0.0.1:8080"
        val prevHead = if (::headHashValue.isInitialized) headHashValue.text.toString() else "---"

        cardsContainer.removeAllViews()
        lastTwoColumnMode = twoCol

        if (twoCol) {
            val row1 = addGridRow(cardsContainer)
            statusValue = addStatusCard(row1, "Engine Status", prevStatus, prevStatusColor, inRow = true, addEndGap = true)
            displayValue = addStatusCard(row1, "Responsive Layout (DisplayMetrics)", formatDisplaySummary(cfg), Color.parseColor("#00E5FF"), inRow = true, addEndGap = false)

            val row2 = addGridRow(cardsContainer)
            backendValue = addStatusCard(row2, "Active Backend", prevBackend, Color.parseColor("#00E5FF"), inRow = true, addEndGap = true)
            ledgerValue = addStatusCard(row2, "SHA-256 Ledger (/readyz)", prevLedger, prevLedgerColor, inRow = true, addEndGap = false)

            val row3 = addGridRow(cardsContainer)
            keysValue = addStatusCard(row3, "Ed25519 Keys (${NodeIdentity.KEY_STORAGE_TIER})", prevKeys, Color.parseColor("#E0E0E0"), inRow = true, addEndGap = true)
            memoryValue = addStatusCard(row3, "Loopback Endpoint", prevMem, Color.parseColor("#E0E0E0"), inRow = true, addEndGap = false)

            headHashValue = addStatusCard(cardsContainer, "Chain Head Digest", prevHead, Color.parseColor("#8A94A6"))
        } else {
            statusValue = addStatusCard(cardsContainer, "Engine Status", prevStatus, prevStatusColor)
            displayValue = addStatusCard(cardsContainer, "Responsive Layout (DisplayMetrics)", formatDisplaySummary(cfg), Color.parseColor("#00E5FF"))
            backendValue = addStatusCard(cardsContainer, "Active Backend", prevBackend, Color.parseColor("#00E5FF"))
            ledgerValue = addStatusCard(cardsContainer, "SHA-256 Ledger (/readyz)", prevLedger, prevLedgerColor)
            keysValue = addStatusCard(cardsContainer, "Ed25519 Keys (${NodeIdentity.KEY_STORAGE_TIER})", prevKeys, Color.parseColor("#E0E0E0"))
            memoryValue = addStatusCard(cardsContainer, "Loopback Endpoint", prevMem, Color.parseColor("#E0E0E0"))
            headHashValue = addStatusCard(cardsContainer, "Chain Head Digest", prevHead, Color.parseColor("#8A94A6"))
        }
    }

    private fun addGridRow(parent: LinearLayout): LinearLayout {
        val row = LinearLayout(this).apply {
            orientation = LinearLayout.HORIZONTAL
            layoutParams = LinearLayout.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT
            ).apply {
                bottomMargin = dp(12)
            }
        }
        parent.addView(row)
        return row
    }

    private fun addStatusCard(
        parent: LinearLayout,
        label: String,
        initialValue: String,
        valueColor: Int,
        inRow: Boolean = false,
        addEndGap: Boolean = false
    ): TextView {
        val card = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            val pad = dp(16)
            setPadding(pad, pad, pad, pad)
            background = GradientDrawable().apply {
                setColor(Color.parseColor("#121824"))
                cornerRadius = dp(12).toFloat()
                setStroke(dp(1), Color.parseColor("#1E293B"))
            }
            layoutParams = if (inRow) {
                LinearLayout.LayoutParams(0, LinearLayout.LayoutParams.MATCH_PARENT, 1f).apply {
                    if (addEndGap) marginEnd = dp(12)
                }
            } else {
                LinearLayout.LayoutParams(
                    LinearLayout.LayoutParams.MATCH_PARENT,
                    LinearLayout.LayoutParams.WRAP_CONTENT
                ).apply {
                    bottomMargin = dp(12)
                }
            }
        }

        val lbl = TextView(this).apply {
            text = label
            setTextColor(Color.parseColor("#8A94A6"))
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 12f)
        }

        val valView = TextView(this).apply {
            text = initialValue
            setTextColor(valueColor)
            setTextSize(TypedValue.COMPLEX_UNIT_SP, 15f)
            typeface = Typeface.MONOSPACE
            gravity = Gravity.START
            setPadding(0, dp(6), 0, 0)
        }

        card.addView(lbl)
        card.addView(valView)
        parent.addView(card)
        return valView
    }

    private fun startTelemetryLoop() {
        bgScope.launch {
            while (isActive) {
                val snap = fetchLocalBridgeStatus()
                if (snap != null) {
                    val health = snap.first
                    val ready = snap.second
                    val online = health.optString("status") == "ONLINE"
                    val chainValid = ready.optBoolean("chain_valid", false)
                    val rows = ready.optInt("rows", 0)
                    val head = ready.optString("head_hash", "")
                    runOnUiThread {
                        if (!isFinishing && !isDestroyed) {
                            statusValue.text = if (online) "ACTIVE_LISTENING (:8080)" else "DEGRADED"
                            statusValue.setTextColor(
                                if (online) Color.parseColor("#00C853") else Color.parseColor("#FF5252")
                            )
                            backendValue.text = health.optString("backend", "Unknown")
                            ledgerValue.text = if (chainValid) "VERIFIED ($rows rows)" else "CORRUPTED"
                            ledgerValue.setTextColor(
                                if (chainValid) Color.parseColor("#00C853") else Color.parseColor("#FF5252")
                            )
                            keysValue.text = "${health.optInt("enrolled_keys", 0)} authorized | ${health.optInt("requests_served", 0)} reqs"
                            memoryValue.text = "127.0.0.1:8080 | JVM ${health.optString("jvm_memory_mb", "N/A")} MB"
                            val dMode = health.optString("layout_mode", "")
                            if (dMode.isNotEmpty()) {
                                val dw = health.optInt("screen_width_dp", resources.configuration.screenWidthDp)
                                val dh = health.optInt("screen_height_dp", resources.configuration.screenHeightDp)
                                val dc = health.optInt("display_count", 1)
                                displayValue.text = "$dMode (${dw}x${dh}dp, $dc disp)"
                            }
                            headHashValue.text = if (head.length >= 24) "${head.take(24)}..." else head
                        }
                    }
                }
                delay(2000)
            }
        }
    }

    private fun fetchLocalBridgeStatus(): Pair<JSONObject, JSONObject>? {
        return try {
            val hConn = (URL("http://127.0.0.1:${BridgeCoreService.PORT}/healthz").openConnection() as HttpURLConnection).apply {
                connectTimeout = 800
                readTimeout = 800
            }
            val rConn = (URL("http://127.0.0.1:${BridgeCoreService.PORT}/readyz").openConnection() as HttpURLConnection).apply {
                connectTimeout = 800
                readTimeout = 800
            }
            val hJson = JSONObject(hConn.inputStream.bufferedReader(Charsets.UTF_8).readText())
            val rStream = if (rConn.responseCode < 400) rConn.inputStream else rConn.errorStream
            val rJson = JSONObject(rStream.bufferedReader(Charsets.UTF_8).readText())
            hJson to rJson
        } catch (_: Exception) {
            null
        }
    }

    private fun dp(v: Int): Int =
        TypedValue.applyDimension(TypedValue.COMPLEX_UNIT_DIP, v.toFloat(), resources.displayMetrics).toInt()

    override fun onDestroy() {
        super.onDestroy()
        bgScope.cancel()
    }
}
