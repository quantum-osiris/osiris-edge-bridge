package com.osiris.edge.bridge

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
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

    override fun onCreate() {
        super.onCreate()
        promoteToForeground()

        ledger = LedgerChain(File(filesDir, "living/bridge_ledger.jsonl"))
        verifier = Ed25519Verifier(File(filesDir, "keys/trusted_keys.json"))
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
                        "device" to "${Build.MANUFACTURER} ${Build.MODEL}",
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
            socket.use { sock ->
                sock.soTimeout = 30000
                val input = BufferedInputStream(sock.getInputStream())
                val output = BufferedOutputStream(sock.getOutputStream())

                val requestLine = readAsciiLine(input) ?: return@use
                val parts = requestLine.trim().split(" ")
                if (parts.size < 2) return@use
                val method = parts[0].uppercase()
                val path = parts[1].substringBefore("?")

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
        }
    }

    private fun handleHealthz(output: BufferedOutputStream) {
        val rt = Runtime.getRuntime()
        val usedMb = (rt.totalMemory() - rt.freeMemory()) / (1024 * 1024)
        val maxMb = rt.maxMemory() / (1024 * 1024)
        val ledgerState = ledger.verify()
        val payload = JSONObject()
            .put("status", "ONLINE")
            .put("device_model", Build.MODEL)
            .put("manufacturer", Build.MANUFACTURER)
            .put("soc_platform", getSocDescription())
            .put("sdk_int", Build.VERSION.SDK_INT)
            .put("backend", engineBridge.activeBackend)
            .put("active_model", engineBridge.activeModelName)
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
        val payload = JSONObject()
            .put("status", if (check.valid) "READY" else "CORRUPTED")
            .put("chain_valid", check.valid)
            .put("rows", check.rows)
            .put("head_hash", check.headHash)
            .put("problem", check.problem ?: JSONObject.NULL)
            .put("enrolled_keys", verifier.listKeys().size)
            .put("backend", engineBridge.activeBackend)
        if (check.valid) {
            writeJsonResponse(output, 200, "OK", payload)
        } else {
            writeJsonResponse(output, 503, "Service Unavailable", payload)
        }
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
            }

            val req = JSONObject(String(bodyBytes, Charsets.UTF_8))
            val nodeId = req.optString("node_id", "node_alpha_s26_ultra")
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
            authTag = reason
        }

        val promptText = try {
            val req = JSONObject(String(bodyBytes, Charsets.UTF_8))
            val msgs = req.optJSONArray("messages")
            if (msgs != null && msgs.length() > 0) {
                msgs.getJSONObject(msgs.length() - 1).optString("content", "")
            } else {
                req.optString("prompt", "Execute OSIRIS query payload")
            }
        } catch (_: Exception) {
            "Execute OSIRIS query payload"
        }

        val reqDigest = LedgerChain.sha256Hex(bodyBytes)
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
        engineBridge.generateStream(promptText) { chunkJson ->
            chunksEmitted++
            val frame = "data: $chunkJson\n\n"
            output.write(frame.toByteArray(Charsets.UTF_8))
            output.flush()
        }

        output.write("data: [DONE]\n\n".toByteArray(Charsets.UTF_8))
        output.flush()

        ledger.append(
            "ipc_intent_completed",
            mapOf("payload_sha256" to reqDigest, "chunks" to chunksEmitted, "auth" to authTag)
        )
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
