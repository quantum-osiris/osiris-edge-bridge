package com.osiris.edge.bridge

import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.io.BufferedReader
import java.io.File
import java.io.InputStreamReader
import java.net.HttpURLConnection
import java.net.URL

/** The HTTP client went away while a response was streaming. Not an engine failure: no fallback reply. */
class ClientDisconnected(cause: Throwable) : java.io.IOException("client disconnected: ${cause.message}", cause)

/** Thrown when no `.litertlm` bundle or local Ollama model is loaded so callers never mistake an echo for a model. */
class NoLocalModelLoadedException(
    val installedOllamaModels: List<String>
) : java.io.IOException("No local model loaded on Edge Bridge (stage a .litertlm bundle or start local Ollama gemma3:1b)")

/**
 * Hardware-accelerated local inference engine wrapper.
 *
 * Tier 1: Google AI Edge LiteRT-LM (`com.google.ai.edge.litertlm.Engine`) when a `.litertlm`
 *         model bundle is staged on-device and the LiteRT-LM runtime class is present.
 * Tier 2: Local Termux/Android Ollama daemon (`http://127.0.0.1:11434`) if active on-device.
 * Tier 3: Honest `"no model"` status (`modelLoaded = false`) — refuses silent echo impersonation.
 */
class LiteRtLmBridgeService(
    private val modelDir: File,
    private val cacheDir: File
) {
    @Volatile
    var modelLoaded: Boolean = false
        private set

    @Volatile
    var activeBackend: String = EngineStatusPolicy.NO_MODEL_LABEL
        private set

    @Volatile
    var activeModelName: String = EngineStatusPolicy.NONE_MODEL_NAME
        private set

    @Volatile
    var installedOllamaModels: List<String> = emptyList()
        private set

    private var liteRtEngine: Any? = null
    private var loadedLiteRtModelName: String? = null

    fun initializeEngine() {
        modelDir.mkdirs()
        cacheDir.mkdirs()
        liteRtEngine = null
        loadedLiteRtModelName = null

        val litertFile = modelDir.listFiles()?.firstOrNull {
            it.isFile && (it.name.endsWith(".litertlm") || it.name.endsWith(".task"))
        }

        if (litertFile != null) {
            try {
                val backendClass = Class.forName("com.google.ai.edge.litertlm.Backend\$GPU")
                val gpuBackend = backendClass.getDeclaredConstructor().newInstance()
                val configClass = Class.forName("com.google.ai.edge.litertlm.EngineConfig")
                val ctor = configClass.constructors.first()
                val engineClass = Class.forName("com.google.ai.edge.litertlm.Engine")
                val cfg = ctor.newInstance(litertFile.absolutePath, gpuBackend, cacheDir.absolutePath)
                val eng = engineClass.getDeclaredConstructor(configClass).newInstance(cfg)
                engineClass.getMethod("initialize").invoke(eng)
                liteRtEngine = eng
                loadedLiteRtModelName = litertFile.nameWithoutExtension
                Log.i("OSIRIS_BRIDGE", "Initialized native LiteRT-LM engine with ${litertFile.name}")
            } catch (e: Throwable) {
                Log.w("OSIRIS_BRIDGE", "LiteRT-LM native init fallback: ${e.message}")
            }
        }

        refreshStatus(null)
        Log.i("OSIRIS_BRIDGE", "Engine status resolved: loaded=$modelLoaded backend=$activeBackend model=$activeModelName")
    }

    fun refreshStatus(requestedModel: String? = null): EngineStatusPolicy.ResolvedEngineStatus {
        val ollamaList = probeLocalOllama()
        val status = EngineStatusPolicy.resolve(
            stagedLiteRtModelName = if (liteRtEngine != null) loadedLiteRtModelName else null,
            installedOllamaModels = ollamaList,
            requestedModel = requestedModel
        )
        modelLoaded = status.modelLoaded
        activeModelName = status.activeModelName
        activeBackend = status.activeBackend
        installedOllamaModels = status.installedOllamaModels
        return status
    }

    /** Names of the installed Ollama models, in Ollama's order; empty if Ollama is not reachable. */
    private fun probeLocalOllama(): List<String> {
        return try {
            val conn = (URL("http://127.0.0.1:11434/api/tags").openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 800
                readTimeout = 800
            }
            if (conn.responseCode == 200) {
                val body = conn.inputStream.bufferedReader(Charsets.UTF_8).readText()
                val models = JSONObject(body).optJSONArray("models")
                (0 until (models?.length() ?: 0)).mapNotNull { i ->
                    models!!.getJSONObject(i).optString("name", "").ifEmpty { null }
                }
            } else {
                emptyList()
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun generateStream(
        prompt: String,
        requestedModel: String? = null,
        allowEchoDiagnostic: Boolean = false,
        onChunk: (String) -> Unit
    ) {
        val eng = liteRtEngine
        val litertName = loadedLiteRtModelName
        if (eng != null && !litertName.isNullOrBlank()) {
            val litertReply = tryInvokeLiteRtEngine(eng, prompt)
            if (!litertReply.isNullOrBlank()) {
                modelLoaded = true
                activeModelName = litertName
                activeBackend = "LiteRT-LM GPU (Adreno / OpenCL)"
                val delta = JSONObject()
                    .put("status", litertReply)
                    .put("substrate", activeBackend)
                    .put("model", activeModelName)
                    .put("execution_class", EngineStatusPolicy.EXECUTION_CLASS)
                    .put("hardware", EngineStatusPolicy.HARDWARE_FLAG)
                    .put(
                        "choices",
                        JSONArray().put(
                            JSONObject().put("delta", JSONObject().put("content", litertReply))
                        )
                    )
                onChunk(delta.toString())
                return
            }
        }

        val installed = probeLocalOllama()
        installedOllamaModels = installed
        val ollamaModel = ModelChoice.choose(installed, requestedModel)
        if (ollamaModel != null) {
            modelLoaded = true
            activeModelName = ollamaModel
            activeBackend = "On-Device Ollama Loopback (:11434 -> $ollamaModel)"
            if (streamFromOllama(ollamaModel, prompt, onChunk)) {
                return
            }
        }

        modelLoaded = false
        activeModelName = EngineStatusPolicy.NONE_MODEL_NAME
        activeBackend = EngineStatusPolicy.NO_MODEL_LABEL

        if (!allowEchoDiagnostic) {
            throw NoLocalModelLoadedException(installed)
        }

        val ack = JSONObject()
            .put("status", "NO_MODEL_DIAGNOSTIC_ECHO")
            .put("model_loaded", false)
            .put("substrate", EngineStatusPolicy.NO_MODEL_LABEL)
            .put("model", EngineStatusPolicy.NONE_MODEL_NAME)
            .put("execution_class", EngineStatusPolicy.EXECUTION_CLASS)
            .put("hardware", EngineStatusPolicy.HARDWARE_FLAG)
            .put("echo_intent", prompt.take(240))
        onChunk(ack.toString())
    }

    private fun tryInvokeLiteRtEngine(engine: Any, prompt: String): String? {
        return try {
            val createConv = engine.javaClass.methods.firstOrNull {
                it.name == "createConversation" && it.parameterCount == 0
            }
            if (createConv != null) {
                val conv = createConv.invoke(engine) ?: return null
                try {
                    val sendMsg = conv.javaClass.methods.firstOrNull {
                        (it.name == "sendMessage" || it.name == "generateResponse") && it.parameterCount == 1
                    } ?: return null
                    val raw = sendMsg.invoke(conv, prompt)
                    raw?.toString()
                } finally {
                    runCatching { conv.javaClass.methods.firstOrNull { it.name == "close" && it.parameterCount == 0 }?.invoke(conv) }
                }
            } else {
                val gen = engine.javaClass.methods.firstOrNull {
                    it.name == "generateContent" && it.parameterCount == 1
                }
                gen?.invoke(engine, prompt)?.toString()
            }
        } catch (e: Throwable) {
            Log.w("OSIRIS_BRIDGE", "LiteRT-LM conversation invocation failed: ${e.message}")
            null
        }
    }

    private fun streamFromOllama(model: String, prompt: String, onChunk: (String) -> Unit): Boolean {
        return try {
            val conn = (URL("http://127.0.0.1:11434/api/chat").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                connectTimeout = 1500
                readTimeout = 25000
                setRequestProperty("Content-Type", "application/json")
            }
            val reqJson = JSONObject()
                .put("model", model)
                .put("stream", true)
                .put(
                    "messages",
                    JSONArray().put(
                        JSONObject()
                            .put("role", "user")
                            .put("content", prompt)
                    )
                )
            conn.outputStream.use { it.write(reqJson.toString().toByteArray(Charsets.UTF_8)) }
            if (conn.responseCode != 200) return false

            BufferedReader(InputStreamReader(conn.inputStream, Charsets.UTF_8)).use { reader ->
                var line: String?
                while (reader.readLine().also { line = it } != null) {
                    val trimmed = line!!.trim()
                    if (trimmed.isEmpty()) continue
                    val obj = JSONObject(trimmed)
                    val msg = obj.optJSONObject("message")?.optString("content", "") ?: ""
                    if (msg.isNotEmpty()) {
                        val delta = JSONObject()
                            .put("status", msg)
                            .put("substrate", activeBackend)
                            .put(
                                "choices",
                                JSONArray().put(
                                    JSONObject().put("delta", JSONObject().put("content", msg))
                                )
                            )
                        onChunk(delta.toString())
                    }
                    if (obj.optBoolean("done", false)) break
                }
            }
            true
        } catch (e: ClientDisconnected) {
            throw e  // leaving the reader closes the Ollama connection, which stops generation
        } catch (e: Exception) {
            Log.w("OSIRIS_BRIDGE", "Ollama stream fallback: ${e.message}")
            false
        }
    }

    fun close() {
        try {
            liteRtEngine?.javaClass?.getMethod("close")?.invoke(liteRtEngine)
        } catch (_: Throwable) {
        }
        liteRtEngine = null
    }
}
