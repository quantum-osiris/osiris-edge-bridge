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
