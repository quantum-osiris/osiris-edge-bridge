package com.osiris.edge.bridge

import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.security.MessageDigest
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter

/**
 * Append-only SHA-256 hash-chained ledger matching dnalang.ledger.Ledger:
 * entry["hash"] = SHA256(prev + canonical_json_sorted_keys_without_prev_and_hash)
 */
class LedgerChain(private val file: File) {

    companion object {
        const val GENESIS = "0000000000000000000000000000000000000000000000000000000000000000"

        fun sha256Hex(bytes: ByteArray): String {
            val md = MessageDigest.getInstance("SHA-256")
            return md.digest(bytes).joinToString("") { "%02x".format(it) }
        }

        fun canonicalJson(value: Any?): String = when (value) {
            null, JSONObject.NULL -> "null"
            is Boolean -> if (value) "true" else "false"
            is Int, is Long -> value.toString()
            is Float, is Double, is Number -> {
                val d = (value as Number).toDouble()
                if (d == d.toLong().toDouble()) d.toLong().toString() else d.toString()
            }
            is String -> JSONObject.quote(value)
            is JSONObject -> {
                val keys = mutableListOf<String>()
                val iter = value.keys()
                while (iter.hasNext()) keys.add(iter.next())
                keys.sort()
                val body = keys.joinToString(",") { k ->
                    "${JSONObject.quote(k)}:${canonicalJson(value.opt(k))}"
                }
                "{$body}"
            }
            is JSONArray -> {
                val items = (0 until value.length()).joinToString(",") { idx ->
                    canonicalJson(value.opt(idx))
                }
                "[$items]"
            }
            is Map<*, *> -> {
                val sorted = value.entries
                    .map { it.key.toString() to it.value }
                    .sortedBy { it.first }
                val body = sorted.joinToString(",") { (k, v) ->
                    "${JSONObject.quote(k)}:${canonicalJson(v)}"
                }
                "{$body}"
            }
            is Iterable<*> -> {
                val items = value.joinToString(",") { canonicalJson(it) }
                "[$items]"
            }
            else -> JSONObject.quote(value.toString())
        }
    }

    init {
        file.parentFile?.mkdirs()
        if (!file.exists()) {
            file.createNewFile()
        }
    }

    @Synchronized
    fun append(kind: String, payload: Map<String, Any?> = emptyMap()): JSONObject {
        val prev = lastHashInternal()
        val ts = DateTimeFormatter.ISO_INSTANT.format(Instant.now().atOffset(ZoneOffset.UTC))
        val bodyMap = LinkedHashMap<String, Any?>()
        bodyMap["kind"] = kind
        bodyMap["ts"] = ts
        for ((k, v) in payload) {
            if (k != "prev" && k != "hash") {
                bodyMap[k] = v
            }
        }
        val bodyJson = canonicalJson(bodyMap)
        val entryHash = sha256Hex((prev + bodyJson).toByteArray(Charsets.UTF_8))

        val fullMap = LinkedHashMap<String, Any?>()
        fullMap["prev"] = prev
        fullMap.putAll(bodyMap)
        fullMap["hash"] = entryHash

        val line = canonicalJson(fullMap)
        file.appendText(line + "\n", Charsets.UTF_8)
        return JSONObject(line)
    }

    @Synchronized
    fun verify(): VerificationResult {
        if (!file.exists()) {
            return VerificationResult(true, 0, GENESIS, null)
        }
        var prev = GENESIS
        var count = 0
        val lines = file.readLines(Charsets.UTF_8)
        for ((idx, raw) in lines.withIndex()) {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) continue
            val obj = try {
                JSONObject(trimmed)
            } catch (e: Exception) {
                return VerificationResult(false, count, prev, "entry $idx: malformed JSON")
            }
            val recordedPrev = obj.optString("prev", "")
            val recordedHash = obj.optString("hash", "")
            if (recordedPrev != prev) {
                return VerificationResult(false, count, prev, "entry $idx: prev-hash mismatch")
            }
            val bodyObj = JSONObject()
            val iter = obj.keys()
            while (iter.hasNext()) {
                val k = iter.next()
                if (k != "prev" && k != "hash") {
                    bodyObj.put(k, obj.opt(k))
                }
            }
            val expectedHash = sha256Hex((prev + canonicalJson(bodyObj)).toByteArray(Charsets.UTF_8))
            if (recordedHash != expectedHash) {
                return VerificationResult(false, count, prev, "entry $idx: hash mismatch")
            }
            prev = recordedHash
            count++
        }
        return VerificationResult(true, count, prev, null)
    }

    /** The ledger's lines exactly as stored, from row index `since` (0-based), at most `limit`. */
    @Synchronized
    fun rawRows(since: Int, limit: Int): List<String> {
        if (!file.exists()) return emptyList()
        return file.readLines(Charsets.UTF_8).map { it.trim() }.filter { it.isNotEmpty() }.drop(since).take(limit)
    }

    private fun lastHashInternal(): String {
        var last = GENESIS
        if (!file.exists()) return last
        file.forEachLine(Charsets.UTF_8) { line ->
            val t = line.trim()
            if (t.isNotEmpty()) {
                val obj = JSONObject(t)
                val h = obj.optString("hash", "")
                if (h.isNotEmpty()) last = h
            }
        }
        return last
    }

    data class VerificationResult(
        val valid: Boolean,
        val rows: Int,
        val headHash: String,
        val problem: String?
    )
}
