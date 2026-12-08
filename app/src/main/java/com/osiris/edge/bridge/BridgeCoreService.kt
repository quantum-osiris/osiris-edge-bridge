package com.osiris.edge.bridge

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.hardware.display.DisplayManager
import android.os.Build
import android.os.IBinder
import android.util.Base64
import android.util.Log
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.MessageDigest
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.concurrent.atomic.AtomicLong

class BridgeCoreService : Service() {

    companion object {
        const val PORT = 8080
        const val CHANNEL_ID = "osiris_edge_bridge_channel"
        const val ACTION_RELOAD_ENGINE = "com.osiris.edge.bridge.ACTION_RELOAD_ENGINE"
        val totalRequests = AtomicLong(0)
    }

    private val serviceJob = SupervisorJob()
    private val serviceScope = CoroutineScope(Dispatchers.IO + serviceJob)
    private var serverSocket: ServerSocket? = null

    private lateinit var ledger: LedgerChain
    private lateinit var verifier: Ed25519Verifier
    private lateinit var engineBridge: LiteRtLmBridgeService
    private lateinit var replayGuard: ReplayGuard
    private lateinit var identity: NodeIdentity
    private val defaultNodeId: String by lazy { NodeIdentity.resolveNodeId(Build.MODEL, Build.DEVICE) }

    override fun onCreate() {
        super.onCreate()
        promoteToForeground()

        ledger = LedgerChain(File(filesDir, "living/bridge_ledger.jsonl"))
        verifier = Ed25519Verifier(File(filesDir, "keys/trusted_keys.json"))
        // A1.6: each verified signed message is accepted once within the drift window (persisted).
        replayGuard = ReplayGuard(File(filesDir, "keys/seen_requests.txt"), Ed25519Verifier.MAX_DRIFT_SECONDS)
        // A1.4: this device's own key, used only to sign response attestations.
        identity = NodeIdentity.loadOrCreate(File(filesDir, "keys/node_identity_ed25519.seed"), defaultNodeId)
        engineBridge = LiteRtLmBridgeService(
            modelDir = File(filesDir, "models"),
            cacheDir = File(cacheDir, "litert_cache")
        )

        serviceScope.launch {
            engineBridge.initializeEngine()
            val verifyRes = ledger.verify()
            if (verifyRes.rows == 0) {
                ledger.append(
                    "service_boot",
                    mapOf(
                        "node_id" to identity.nodeId,
                        "device" to "${Build.MANUFACTURER} ${Build.MODEL}",
                        "device_codename" to Build.DEVICE,
                        "soc" to getSocDescription(),
                        "sdk_int" to Build.VERSION.SDK_INT,
                        "backend" to engineBridge.activeBackend
                    )
                )
            }
        }

        startSocketServer()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent?.action == ACTION_RELOAD_ENGINE) {
            serviceScope.launch {
                engineBridge.initializeEngine()
                ledger.append(
                    "engine_reload",
                    mapOf("backend" to engineBridge.activeBackend, "model" to engineBridge.activeModelName)
                )
            }
        }
        return START_STICKY
    }

    private fun promoteToForeground() {
        try {
            val nm = getSystemService(NotificationManager::class.java)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O && nm != null) {
                val chan = NotificationChannel(
                    CHANNEL_ID,
                    "OSIRIS Edge Bridge",
                    NotificationManager.IMPORTANCE_LOW
                )
                nm.createNotificationChannel(chan)
                val notif = Notification.Builder(this, CHANNEL_ID)
                    .setContentTitle("OSIRIS Edge Bridge Active")
                    .setContentText("Listening on 127.0.0.1:$PORT (${Build.MODEL})")
                    .setSmallIcon(android.R.drawable.stat_notify_sync)
                    .setOngoing(true)
                    .build()
                if (Build.VERSION.SDK_INT >= 34) {
                    startForeground(1001, notif, ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC)
                } else {
                    startForeground(1001, notif)
                }
            }
        } catch (e: Throwable) {
            Log.w("OSIRIS_BRIDGE", "Foreground notification skipped: ${e.message}")
        }
    }

    private fun getSocDescription(): String {
        val soc = if (Build.VERSION.SDK_INT >= 31) Build.SOC_MODEL else Build.HARDWARE
        return "$soc (${Build.HARDWARE}, ${Runtime.getRuntime().availableProcessors()} cores)"
    }

    private fun startSocketServer() {
        serviceScope.launch {
            try {
                serverSocket = ServerSocket(PORT, 50, InetAddress.getByName("127.0.0.1"))
                Log.i("OSIRIS_BRIDGE", "Bridge socket bound successfully to 127.0.0.1:$PORT")
                while (isActive) {
                    val client = serverSocket?.accept() ?: break
                    launchClientHandler(client)
                }
            } catch (e: Exception) {
                Log.e("OSIRIS_BRIDGE", "Socket server stopped: ${e.message}")
            }
        }
    }

    private fun launchClientHandler(socket: Socket) {
        serviceScope.launch {
          try {
            socket.use { sock ->
                sock.soTimeout = 30000
                val input = BufferedInputStream(sock.getInputStream())
                val output = BufferedOutputStream(sock.getOutputStream())

                val requestLine = readAsciiLine(input) ?: return@use
                val parts = requestLine.trim().split(" ")
                if (parts.size < 2) return@use
                val method = parts[0].uppercase()
                val path = parts[1].substringBefore("?")
                val query = parseQuery(parts[1].substringAfter("?", ""))

                val headers = LinkedHashMap<String, String>()
                while (true) {
                    val line = readAsciiLine(input) ?: break
                    if (line.isEmpty()) break
                    val idx = line.indexOf(':')
                    if (idx > 0) {
                        val key = line.substring(0, idx).trim().lowercase()
                        val value = line.substring(idx + 1).trim()
                        headers[key] = value
                    }
                }

                val contentLength = headers["content-length"]?.toIntOrNull() ?: 0
                val bodyBytes = if (contentLength > 0 && contentLength <= 1_048_576) {
                    readExactBytes(input, contentLength)
                } else {
                    ByteArray(0)
                }

                totalRequests.incrementAndGet()

                when {
                    method == "GET" && path == "/healthz" -> handleHealthz(output)
                    method == "GET" && path == "/readyz" -> handleReadyz(output)
                    method == "GET" && path == "/v1/node/identity" -> handleNodeIdentity(output)
                    method == "GET" && path == "/v1/ledger/rows" -> handleLedgerRows(query, output)
                    method == "GET" && path == "/v1/selftest/bell" -> handleSelfTestBell(output)
                    method == "POST" && path == "/v1/keys/enroll" -> handleKeyEnroll(headers, bodyBytes, output)
                    method == "POST" && path == "/v1/chat/completions" -> handleChatCompletions(headers, bodyBytes, output)
                    else -> writeJsonResponse(
                        output,
                        404,
                        "Not Found",
                        JSONObject().put("error", "Unknown endpoint $method $path")
                    )
                }
            }
          } catch (e: Exception) {
            // One failed connection (client gone, malformed request) must not take the service down.
            Log.w("OSIRIS_BRIDGE", "connection handler: ${e.javaClass.simpleName}: ${e.message}")
          }
        }
    }

    private fun probeDisplayTelemetry(): Map<String, Any> {
        val cfg = resources.configuration
        val widthDp = cfg.screenWidthDp
        val heightDp = cfg.screenHeightDp
        val smallestDp = cfg.smallestScreenWidthDp
        val isWideLayout = smallestDp >= 600 || widthDp >= 600
        val displayCount = try {
            val dm = getSystemService(DisplayManager::class.java)
            dm?.displays?.size ?: 1
        } catch (_: Throwable) {
            1
        }
        return mapOf(
            "layout_mode" to if (isWideLayout) "WIDE_INNER_LAYOUT" else "COMPACT_COVER_LAYOUT",
            "posture_source" to "display_metrics_dp_layout_only",
            "physical_hinge_verified" to false,
            "screen_width_dp" to widthDp,
            "screen_height_dp" to heightDp,
            "smallest_width_dp" to smallestDp,
            "display_count" to displayCount
        )
    }

    private fun handleHealthz(output: BufferedOutputStream) {
        val rt = Runtime.getRuntime()
        val usedMb = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024)
        val maxMb = rt.maxMemory() / (1024 * 1024)
        val engineStatus = engineBridge.refreshStatus(null)
        val ollamaArr = org.json.JSONArray()
        for (m in engineStatus.installedOllamaModels) ollamaArr.put(m)
        val ledgerState = ledger.verify()
        val display = probeDisplayTelemetry()
        val payload = JSONObject()
            .put("status", "ONLINE")
            .put("node_id", identity.nodeId)
            .put("node_fingerprint_sha256", identity.fingerprintSha256)
            .put("key_storage_tier", NodeIdentity.KEY_STORAGE_TIER)
            .put("hardware_backed_key", NodeIdentity.HARDWARE_BACKED)
            .put("device_model", Build.MODEL)
            .put("device_codename", Build.DEVICE)
            .put("manufacturer", Build.MANUFACTURER)
            .put("soc_platform", getSocDescription())
            .put("sdk_int", Build.VERSION.SDK_INT)
            .put("layout_mode", display["layout_mode"])
            .put("posture_source", display["posture_source"])
            .put("physical_hinge_verified", display["physical_hinge_verified"])
            .put("screen_width_dp", display["screen_width_dp"])
            .put("screen_height_dp", display["screen_height_dp"])
            .put("smallest_width_dp", display["smallest_width_dp"])
            .put("display_count", display["display_count"])
            .put("model_loaded", engineStatus.modelLoaded)
            .put("backend", engineStatus.activeBackend)
            .put("active_model", engineStatus.activeModelName)
            .put("installed_ollama_models", ollamaArr)
            .put("execution_class", EngineStatusPolicy.EXECUTION_CLASS)
            .put("hardware", EngineStatusPolicy.HARDWARE_FLAG)
            .put("cpu_cores", rt.availableProcessors())
            .put("jvm_memory_mb", "$usedMb/$maxMb")
            .put("enrolled_keys", verifier.listKeys().size)
            .put("ledger_rows", ledgerState.rows)
            .put("ledger_valid", ledgerState.valid)
            .put("requests_served", totalRequests.get())
        writeJsonResponse(output, 200, "OK", payload)
    }

    private fun handleReadyz(output: BufferedOutputStream) {
        val check = ledger.verify()
        val engineStatus = engineBridge.refreshStatus(null)
        val ollamaArr = org.json.JSONArray()
        for (m in engineStatus.installedOllamaModels) ollamaArr.put(m)
        val payload = JSONObject()
            .put("status", if (check.valid) "READY" else "CORRUPTED")
            .put("chain_valid", check.valid)
            .put("rows", check.rows)
            .put("head_hash", check.headHash)
            .put("problem", check.problem ?: JSONObject.NULL)
            .put("enrolled_keys", verifier.listKeys().size)
            .put("model_loaded", engineStatus.modelLoaded)
            .put("active_model", engineStatus.activeModelName)
            .put("backend", engineStatus.activeBackend)
            .put("installed_ollama_models", ollamaArr)
            .put("execution_class", EngineStatusPolicy.EXECUTION_CLASS)
            .put("hardware", EngineStatusPolicy.HARDWARE_FLAG)
        if (check.valid) {
            writeJsonResponse(output, 200, "OK", payload)
        } else {
            writeJsonResponse(output, 503, "Service Unavailable", payload)
        }
    }

    private fun handleSelfTestBell(output: BufferedOutputStream) {
        val nowSec = System.currentTimeMillis() / 1000L
        val counts = Sys021BellParity.sampleBell2Q(shots = 1024, seed = 42)
        val (outSha, receipt) = Sys021BellParity.buildGoldenBellReceipt(counts)
        val receiptSha = receipt["receipt_sha256"] as? String ?: ""
        val parityOk = outSha == Sys021BellParity.EXPECTED_OUTPUT_SHA256 &&
            receiptSha == Sys021BellParity.EXPECTED_RECEIPT_SHA256
        val row = ledger.append(
            "sys021_bell_selftest",
            mapOf(
                "parity_ok" to parityOk,
                "output_sha256" to outSha,
                "receipt_sha256" to receiptSha,
                "execution_class" to EngineStatusPolicy.EXECUTION_CLASS
            )
        )
        val countsObj = JSONObject()
            .put("00", counts["00"] ?: 0)
            .put("11", counts["11"] ?: 0)
        val reqSha = EdgeHash.sha256Hex("GET /v1/selftest/bell".toByteArray(Charsets.UTF_8))
        val att = Attestation.build(
            identity = identity,
            requestSha256 = reqSha,
            requestTimestamp = nowSec.toString(),
            responseSha256 = receiptSha,
            chunks = 1L,
            ledgerRowHash = row.getString("hash"),
            issuedAt = nowSec
        )
        val payload = JSONObject()
            .put("schema", "osiris.edge-bell-selftest.v1")
            .put("seed", 42)
            .put("shots", 1024)
            .put("counts", countsObj)
            .put("parity_ok", parityOk)
            .put("output_sha256", outSha)
            .put("receipt_sha256", receiptSha)
            .put("execution_class", EngineStatusPolicy.EXECUTION_CLASS)
            .put("hardware", EngineStatusPolicy.HARDWARE_FLAG)
            .put("osiris_attestation", JSONObject(att as Map<*, *>))
        writeJsonResponse(
            output,
            if (parityOk) 200 else 500,
            if (parityOk) "OK" else "Internal Server Error",
            payload
        )
    }

    private fun parseQuery(q: String): Map<String, String> =
        q.split("&").filter { it.contains("=") }.associate { it.substringBefore("=") to it.substringAfter("=") }

    /** Accept a verified signed message once; refuse a byte-identical replay inside the window. */
    private fun acceptOnce(ts: String, body: ByteArray, output: BufferedOutputStream, rejectKind: String): Boolean {
        val res = replayGuard.checkAndRecord(ReplayGuard.signedMessageDigest(ts, body), ts.toLong())
        if (res == ReplayGuard.Result.ACCEPTED) return true
        val reason = if (res == ReplayGuard.Result.REPLAYED) "REPLAYED_REQUEST" else "REPLAY_CACHE_FULL"
        ledger.append(rejectKind, mapOf("reason" to reason, "payload_sha256" to LedgerChain.sha256Hex(body)))
        writeJsonResponse(output, 409, "Conflict", JSONObject().put("error", "Request refused: $reason"))
        return false
    }

    private fun handleNodeIdentity(output: BufferedOutputStream) {
        writeJsonResponse(
            output, 200, "OK",
            JSONObject()
                .put("schema", "osiris.edge-identity.v1")
                .put("node_id", identity.nodeId)
                .put("key_type", "Ed25519")
                .put("key_storage_tier", NodeIdentity.KEY_STORAGE_TIER)
                .put("hardware_backed", NodeIdentity.HARDWARE_BACKED)
                .put("public_key_b64", java.util.Base64.getEncoder().encodeToString(identity.publicKey))
                .put("fingerprint_sha256", identity.fingerprintSha256)
                .put("attestation_schema", Attestation.SCHEMA)
        )
    }

    /** A1.5: raw ledger lines so a peer can recompute the hash chain itself. */
    private fun handleLedgerRows(query: Map<String, String>, output: BufferedOutputStream) {
        val since = query["since"]?.toIntOrNull()?.coerceAtLeast(0) ?: 0
        val limit = (query["limit"]?.toIntOrNull() ?: 500).coerceIn(1, 500)
        val check = ledger.verify()
        val rows = ledger.rawRows(since, limit)
        val arr = org.json.JSONArray()
        for (r in rows) arr.put(r)
        writeJsonResponse(
            output, 200, "OK",
            JSONObject()
                .put("schema", "osiris.edge-ledger-rows.v1")
                .put("since", since)
                .put("rows", arr)
                .put("total_rows", check.rows)
                .put("head_hash", check.headHash)
                .put("chain_valid", check.valid)
        )
    }

    private fun handleKeyEnroll(
        headers: Map<String, String>,
        bodyBytes: ByteArray,
        output: BufferedOutputStream
    ) {
        try {
            val existing = verifier.listKeys()
            if (existing.isNotEmpty()) {
                val sig = headers["x-signature-ed25519"] ?: ""
                val ts = headers["x-timestamp"] ?: ""
                val (ok, reason) = verifier.verifyRequestSignature(bodyBytes, sig, ts)
                if (!ok) {
                    ledger.append("key_enroll_rejected", mapOf("reason" to reason))
                    writeJsonResponse(
                        output,
                        401,
                        "Unauthorized",
                        JSONObject().put("error", "Existing key signature required for rotation: $reason")
                    )
                    return
                }
                if (!acceptOnce(ts, bodyBytes, output, "key_enroll_rejected")) return
            }

            val req = JSONObject(String(bodyBytes, Charsets.UTF_8))
            val nodeId = req.optString("node_id", defaultNodeId)
            val pubB64 = req.getString("public_key_b64")
            val rawPub = Base64.decode(pubB64, Base64.DEFAULT)
            val nowIso = DateTimeFormatter.ISO_INSTANT.format(Instant.now().atOffset(ZoneOffset.UTC))

            val enrolled = verifier.enrollKey(nodeId, rawPub, nowIso)
            val entry = ledger.append(
                "key_enrolled",
                mapOf(
                    "node_id" to enrolled.nodeId,
                    "fingerprint_sha256" to enrolled.fingerprintSha256
                )
            )
            writeJsonResponse(
                output,
                200,
                "OK",
                JSONObject()
                    .put("status", "ENROLLED")
                    .put("node_id", enrolled.nodeId)
                    .put("fingerprint_sha256", enrolled.fingerprintSha256)
                    .put("ledger_hash", entry.getString("hash"))
            )
        } catch (e: Exception) {
            writeJsonResponse(output, 400, "Bad Request", JSONObject().put("error", e.message ?: "Bad payload"))
        }
    }

    private fun handleChatCompletions(
        headers: Map<String, String>,
        bodyBytes: ByteArray,
        output: BufferedOutputStream
    ) {
        val sigHeader = headers["x-signature-ed25519"]
        val tsHeader = headers["x-timestamp"]
        val enrolledKeys = verifier.listKeys()

        var authTag = "UNSIGNED_BOOTSTRAP"
        if (enrolledKeys.isNotEmpty() || sigHeader != null) {
            if (sigHeader.isNullOrEmpty() || tsHeader.isNullOrEmpty()) {
                ledger.append("ipc_rejected", mapOf("reason" to "MISSING_ED25519_HEADERS"))
                writeJsonResponse(
                    output,
                    401,
                    "Unauthorized",
                    JSONObject().put("error", "Missing X-Signature-Ed25519 or X-Timestamp header")
                )
                return
            }
            val (verified, reason) = verifier.verifyRequestSignature(bodyBytes, sigHeader, tsHeader)
            if (!verified) {
                ledger.append("ipc_rejected", mapOf("reason" to reason))
                writeJsonResponse(
                    output,
                    401,
                    "Unauthorized",
                    JSONObject().put("error", "Ed25519 verification failed: $reason")
                )
                return
            }
            if (!acceptOnce(tsHeader, bodyBytes, output, "ipc_rejected")) return
            authTag = reason
        }

        val reqObj = runCatching { JSONObject(String(bodyBytes, Charsets.UTF_8)) }.getOrNull()
        val promptText = try {
            val msgs = reqObj?.optJSONArray("messages")
            if (msgs != null && msgs.length() > 0) {
                msgs.getJSONObject(msgs.length() - 1).optString("content", "")
            } else {
                reqObj?.optString("prompt", "Execute OSIRIS query payload") ?: "Execute OSIRIS query payload"
            }
        } catch (_: Exception) {
            "Execute OSIRIS query payload"
        }
        val requestedModel = reqObj?.optString("model", "")?.ifEmpty { null }
        val allowEchoDiagnostic = reqObj?.optBoolean("allow_echo_diagnostic", false) ?: false

        val reqDigest = LedgerChain.sha256Hex(bodyBytes)
        val currentStatus = engineBridge.refreshStatus(requestedModel)
        if (!currentStatus.modelLoaded && !allowEchoDiagnostic) {
            val ollamaArr = org.json.JSONArray()
            for (m in currentStatus.installedOllamaModels) ollamaArr.put(m)
            val rejectedRow = ledger.append(
                "ipc_no_model_rejected",
                mapOf(
                    "payload_sha256" to reqDigest,
                    "auth" to authTag,
                    "backend" to EngineStatusPolicy.NO_MODEL_LABEL
                )
            )
            writeJsonResponse(
                output,
                503,
                "Service Unavailable",
                JSONObject()
                    .put("error", "No local model loaded on Edge Bridge (stage a .litertlm bundle or start Termux Ollama gemma3:1b)")
                    .put("error_code", "NO_LOCAL_MODEL_LOADED")
                    .put("model_loaded", false)
                    .put("active_model", EngineStatusPolicy.NONE_MODEL_NAME)
                    .put("backend", EngineStatusPolicy.NO_MODEL_LABEL)
                    .put("installed_ollama_models", ollamaArr)
                    .put("execution_class", EngineStatusPolicy.EXECUTION_CLASS)
                    .put("hardware", EngineStatusPolicy.HARDWARE_FLAG)
                    .put("ledger_row_hash", rejectedRow.getString("hash"))
            )
            return
        }

        ledger.append(
            "ipc_intent_write_ahead",
            mapOf("payload_sha256" to reqDigest, "auth" to authTag)
        )

        val respHeaders = buildString {
            append("HTTP/1.1 200 OK\r\n")
            append("Content-Type: text/event-stream; charset=utf-8\r\n")
            append("Cache-Control: no-cache\r\n")
            append("Connection: close\r\n\r\n")
        }
        output.write(respHeaders.toByteArray(Charsets.UTF_8))
        output.flush()

        var chunksEmitted = 0
        val responseDigest = MessageDigest.getInstance("SHA-256")
        try {
            engineBridge.generateStream(promptText, requestedModel, allowEchoDiagnostic) { chunkJson ->
                chunksEmitted++
                responseDigest.update((chunkJson + "\n").toByteArray(Charsets.UTF_8))
                val frame = "data: $chunkJson\n\n"
                try {
                    output.write(frame.toByteArray(Charsets.UTF_8))
                    output.flush()
                } catch (e: java.io.IOException) {
                    throw ClientDisconnected(e)
                }
            }
        } catch (e: NoLocalModelLoadedException) {
            val errFrame = JSONObject()
                .put("error", e.message ?: "NO_LOCAL_MODEL_LOADED")
                .put("error_code", "NO_LOCAL_MODEL_LOADED")
                .put("model_loaded", false)
                .put("backend", EngineStatusPolicy.NO_MODEL_LABEL)
            output.write("data: $errFrame\n\n".toByteArray(Charsets.UTF_8))
            output.flush()
        } catch (e: ClientDisconnected) {
            // Previously this fell through to the fallback reply, whose write threw outside any handler
            // and killed the app (2026-11-20 07:21:35, Broken pipe). Record it and stop.
            ledger.append(
                "ipc_intent_aborted",
                mapOf("payload_sha256" to reqDigest, "chunks" to chunksEmitted, "auth" to authTag,
                    "model" to engineBridge.activeModelName, "reason" to "CLIENT_DISCONNECTED")
            )
            Log.w("OSIRIS_BRIDGE", "client disconnected after $chunksEmitted chunks")
            return
        }

        val completed = ledger.append(
            "ipc_intent_completed",
            mapOf("payload_sha256" to reqDigest, "chunks" to chunksEmitted, "auth" to authTag,
                "model" to engineBridge.activeModelName)
        )
        // A1.4: signed statement binding request, response bytes and ledger row. A failure is reported,
        // never replaced by an unsigned claim.
        val attFrame = try {
            val att = Attestation.build(
                identity, reqDigest, tsHeader ?: "", EdgeHash.hex(responseDigest.digest()),
                chunksEmitted.toLong(), completed.getString("hash"), System.currentTimeMillis() / 1000L
            )
            JSONObject().put("osiris_attestation", JSONObject(att as Map<*, *>))
        } catch (e: Exception) {
            JSONObject().put("osiris_attestation_error", e.message ?: "attestation failed")
        }
        output.write("data: $attFrame\n\n".toByteArray(Charsets.UTF_8))
        output.write("data: [DONE]\n\n".toByteArray(Charsets.UTF_8))
        output.flush()
    }

    private fun writeJsonResponse(
        output: BufferedOutputStream,
        code: Int,
        statusText: String,
        body: JSONObject
    ) {
        val bytes = body.toString().toByteArray(Charsets.UTF_8)
        val header = buildString {
            append("HTTP/1.1 $code $statusText\r\n")
            append("Content-Type: application/json; charset=utf-8\r\n")
            append("Content-Length: ${bytes.size}\r\n")
            append("Connection: close\r\n\r\n")
        }
        output.write(header.toByteArray(Charsets.UTF_8))
        output.write(bytes)
        output.flush()
    }

    private fun readAsciiLine(input: BufferedInputStream): String? {
        val buf = ByteArrayOutputStream()
        while (true) {
            val b = input.read()
            if (b == -1) {
                return if (buf.size() == 0) null else buf.toString("UTF-8").trimEnd('\r')
            }
            if (b == '\n'.code) {
                return buf.toString("UTF-8").trimEnd('\r')
            }
            buf.write(b)
            if (buf.size() > 16384) break
        }
        return buf.toString("UTF-8").trimEnd('\r')
    }

    private fun readExactBytes(input: BufferedInputStream, count: Int): ByteArray {
        val out = ByteArray(count)
        var offset = 0
        while (offset < count) {
            val n = input.read(out, offset, count - offset)
            if (n <= 0) break
            offset += n
        }
        return if (offset == count) out else out.copyOf(offset)
    }

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onDestroy() {
        super.onDestroy()
        serverSocket?.close()
        engineBridge.close()
        serviceScope.cancel()
    }
}
