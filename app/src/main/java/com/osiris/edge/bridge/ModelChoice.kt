package com.osiris.edge.bridge

/**
 * Which local Ollama model answers a request. Pure (no Android), tested in app/src/test/jvm.
 *
 * Before this, the bridge used whichever model Ollama listed first. Ollama lists the most recently
 * modified model first, so installing any new model silently changed the model behind the bridge
 * (observed 2026-11-20: qwen2.5-coder:7b replaced gemma3:1b and a one-sentence answer exceeded 120 s).
 *
 * Order: the request's "model" if it is exactly an installed model (it is inside the signed body),
 * then the first installed entry of PREFERRED, then Ollama's first-listed model (the old behaviour).
 */
object ModelChoice {
    val PREFERRED: List<String> = listOf("gemma3:1b")

    fun choose(installed: List<String>, requested: String?, preferred: List<String> = PREFERRED): String? {
        if (installed.isEmpty()) return null
        if (!requested.isNullOrEmpty() && requested in installed) return requested
        return preferred.firstOrNull { it in installed } ?: installed.first()
    }
}

/**
 * Pure, truthful status resolver for Edge Bridge inference substrates (NEXUS Invariant 5).
 *
 * When neither a staged `.litertlm` bundle nor an on-device Ollama model is loaded, the bridge
 * MUST report `modelLoaded = false`, `activeModelName = "none"`, and `activeBackend = "no model"`
 * rather than advertising `"Snapdragon 8 Elite Deterministic Edge Kernel"`.
 */
object EngineStatusPolicy {
    const val EXECUTION_CLASS = "EDGE_MOBILE"
    const val HARDWARE_FLAG = false
    const val NO_MODEL_LABEL = "no model"
    const val NONE_MODEL_NAME = "none"

    data class ResolvedEngineStatus(
        val modelLoaded: Boolean,
        val activeModelName: String,
        val activeBackend: String,
        val installedOllamaModels: List<String>,
        val executionClass: String = EXECUTION_CLASS,
        val hardware: Boolean = HARDWARE_FLAG
    )

    fun resolve(
        stagedLiteRtModelName: String?,
        installedOllamaModels: List<String>,
        requestedModel: String? = null
    ): ResolvedEngineStatus {
        if (!stagedLiteRtModelName.isNullOrBlank()) {
            return ResolvedEngineStatus(
                modelLoaded = true,
                activeModelName = stagedLiteRtModelName,
                activeBackend = "LiteRT-LM GPU (Adreno / OpenCL)",
                installedOllamaModels = installedOllamaModels
            )
        }
        val chosenOllama = ModelChoice.choose(installedOllamaModels, requestedModel)
        if (chosenOllama != null) {
            return ResolvedEngineStatus(
                modelLoaded = true,
                activeModelName = chosenOllama,
                activeBackend = "On-Device Ollama Loopback (:11434 -> $chosenOllama)",
                installedOllamaModels = installedOllamaModels
            )
        }
        return ResolvedEngineStatus(
            modelLoaded = false,
            activeModelName = NONE_MODEL_NAME,
            activeBackend = NO_MODEL_LABEL,
            installedOllamaModels = emptyList()
        )
    }
}
