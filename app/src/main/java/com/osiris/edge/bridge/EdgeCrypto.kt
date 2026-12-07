package com.osiris.edge.bridge

import java.io.File
import java.math.BigInteger
import java.security.MessageDigest
import java.security.SecureRandom

/**
 * Pure-Kotlin pieces of the bridge's security, with no Android or org.json dependency so they can be
 * tested on a desktop JVM (see app/src/test/jvm/EdgeCryptoTest.kt):
 *
 *  - [Ed25519]       RFC 8032 signing, public-key derivation and verification.
 *  - [ReplayGuard]   rejects a verified request whose exact signed message was already accepted inside
 *                    the timestamp window. Persisted, so a restart does not reopen the window.
 *  - [NodeIdentity]  this device's own Ed25519 key, created once in app-private storage, used only to
 *                    sign response attestations (it grants nothing on any other node).
 *  - [Attestation]   the signed statement appended to each SSE response: which request, which response
 *                    bytes, which ledger row.
 */
object EdgeHash {
    fun sha256(bytes: ByteArray): ByteArray = MessageDigest.getInstance("SHA-256").digest(bytes)
    fun hex(bytes: ByteArray): String = bytes.joinToString("") { "%02x".format(it) }
    fun sha256Hex(bytes: ByteArray): String = hex(sha256(bytes))
}

object Ed25519 {
    private val P: BigInteger = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19))
    private val L: BigInteger = BigInteger.TWO.pow(252).add(BigInteger("27742317777372353535851937790883648493"))
    private val D: BigInteger = BigInteger.valueOf(-121665).mod(P).multiply(BigInteger.valueOf(121666).modInverse(P)).mod(P)
    private val TWO_D: BigInteger = D.shiftLeft(1).mod(P)
    private val SQRT_M1: BigInteger = BigInteger.TWO.modPow(P.subtract(BigInteger.ONE).shiftRight(2), P)

    private class Pt(val x: BigInteger, val y: BigInteger, val z: BigInteger, val t: BigInteger)

    private val ZERO = Pt(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)
    private val BASE: Pt by lazy {
        val by = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P)
        val bx = recoverX(by, 0)!!
        Pt(bx, by, BigInteger.ONE, bx.multiply(by).mod(P))
    }

    private fun sha512(vararg parts: ByteArray): ByteArray {
        val md = MessageDigest.getInstance("SHA-512")
        for (p in parts) md.update(p)
        return md.digest()
    }

    private fun leToInt(le: ByteArray): BigInteger {
        val be = ByteArray(le.size + 1)
        for (i in le.indices) be[be.size - 1 - i] = le[i]
        return BigInteger(be)
    }

    private fun intToLe32(v: BigInteger): ByteArray {
        val be = v.toByteArray()
        val out = ByteArray(32)
        for (i in be.indices) {
            val j = be.size - 1 - i
            if (i < 32) out[i] = be[j]
        }
        return out
    }

    private fun recoverX(y: BigInteger, sign: Int): BigInteger? {
        if (y >= P) return null
        val y2 = y.multiply(y).mod(P)
        val u = y2.subtract(BigInteger.ONE).mod(P)
        val v = D.multiply(y2).add(BigInteger.ONE).mod(P)
        val x2 = u.multiply(v.modInverse(P)).mod(P)
        if (x2.signum() == 0) return if (sign == 1) null else BigInteger.ZERO
        var x = x2.modPow(P.add(BigInteger.valueOf(3)).shiftRight(3), P)
        if (x.multiply(x).mod(P) != x2) x = x.multiply(SQRT_M1).mod(P)
        if (x.multiply(x).mod(P) != x2) return null
        if ((if (x.testBit(0)) 1 else 0) != sign) x = P.subtract(x)
        return x
    }

    private fun add(a: Pt, b: Pt): Pt {
        val aa = a.y.subtract(a.x).multiply(b.y.subtract(b.x)).mod(P)
        val bb = a.y.add(a.x).multiply(b.y.add(b.x)).mod(P)
        val c = a.t.multiply(TWO_D).multiply(b.t).mod(P)
        val d = a.z.shiftLeft(1).multiply(b.z).mod(P)
        val e = bb.subtract(aa).mod(P)
        val f = d.subtract(c).mod(P)
        val g = d.add(c).mod(P)
        val h = bb.add(aa).mod(P)
        return Pt(e.multiply(f).mod(P), g.multiply(h).mod(P), f.multiply(g).mod(P), e.multiply(h).mod(P))
    }

    private fun mul(p: Pt, s: BigInteger): Pt {
        var r = ZERO
        var acc = p
        var k = s
        while (k.signum() > 0) {
            if (k.testBit(0)) r = add(r, acc)
            acc = add(acc, acc)
            k = k.shiftRight(1)
        }
        return r
    }

    private fun encode(p: Pt): ByteArray {
        val zi = p.z.modInverse(P)
        val x = p.x.multiply(zi).mod(P)
        val y = p.y.multiply(zi).mod(P)
        val out = intToLe32(y)
        if (x.testBit(0)) out[31] = (out[31].toInt() or 0x80).toByte()
        return out
    }

    private fun decode(enc: ByteArray): Pt? {
        if (enc.size != 32) return null
        val c = enc.clone()
        val sign = (c[31].toInt() ushr 7) and 1
        c[31] = (c[31].toInt() and 0x7f).toByte()
        val y = leToInt(c)
        val x = recoverX(y, sign) ?: return null
        return Pt(x, y, BigInteger.ONE, x.multiply(y).mod(P))
    }

    private fun expand(seed: ByteArray): Pair<BigInteger, ByteArray> {
        require(seed.size == 32) { "Ed25519 seed must be 32 bytes" }
        val h = sha512(seed)
        val a = h.copyOfRange(0, 32)
        a[0] = (a[0].toInt() and 248).toByte()
        a[31] = ((a[31].toInt() and 127) or 64).toByte()
        return leToInt(a) to h.copyOfRange(32, 64)
    }

    fun publicKey(seed: ByteArray): ByteArray = encode(mul(BASE, expand(seed).first))

    fun sign(seed: ByteArray, msg: ByteArray): ByteArray {
        val (a, prefix) = expand(seed)
        val pub = encode(mul(BASE, a))
        val r = leToInt(sha512(prefix, msg)).mod(L)
        val rEnc = encode(mul(BASE, r))
        val k = leToInt(sha512(rEnc, pub, msg)).mod(L)
        val s = r.add(k.multiply(a)).mod(L)
        return rEnc + intToLe32(s)
    }

    fun verify(pub: ByteArray, msg: ByteArray, sig: ByteArray): Boolean {
        if (pub.size != 32 || sig.size != 64) return false
        val rEnc = sig.copyOfRange(0, 32)
        val s = leToInt(sig.copyOfRange(32, 64))
        if (s >= L) return false
        val a = decode(pub) ?: return false
        val r = decode(rEnc) ?: return false
        val k = leToInt(sha512(rEnc, pub, msg)).mod(L)
        val eight = BigInteger.valueOf(8)
        val lhs = mul(BASE, s.multiply(eight))
        val rhs = add(mul(r, eight), mul(a, k.multiply(eight)))
        val dx = lhs.x.multiply(rhs.z).subtract(rhs.x.multiply(lhs.z)).mod(P)
        val dy = lhs.y.multiply(rhs.z).subtract(rhs.y.multiply(lhs.z)).mod(P)
        return dx.signum() == 0 && dy.signum() == 0
    }
}

/**
 * Single-use acceptance of signed requests. Key: SHA-256 of the exact signed message
 * (`timestamp + "." + body`), recorded only after the signature verified, kept until the request's
 * timestamp can no longer pass the drift check. A byte-identical replay inside the window is refused.
 */
class ReplayGuard(
    private val file: File,
    private val windowSeconds: Long,
    private val maxEntries: Int = 20_000,
    private val clock: () -> Long = { System.currentTimeMillis() / 1000L },
) {
    private val seen = LinkedHashMap<String, Long>()

    init {
        file.parentFile?.mkdirs()
        if (file.exists()) {
            for (line in file.readLines(Charsets.UTF_8)) {
                val parts = line.trim().split(" ")
                if (parts.size == 2 && parts[0].length == 64) {
                    parts[1].toLongOrNull()?.let { seen[parts[0]] = it }
                }
            }
        }
        prune(rewrite = true)
    }

    enum class Result { ACCEPTED, REPLAYED, CACHE_FULL }

    @Synchronized
    fun checkAndRecord(signedMessageDigestHex: String, requestTimestamp: Long): Result {
        prune(rewrite = seen.size > maxEntries / 2)
        if (seen.containsKey(signedMessageDigestHex)) return Result.REPLAYED
        if (seen.size >= maxEntries) return Result.CACHE_FULL
        val expiry = requestTimestamp + windowSeconds + 1
        seen[signedMessageDigestHex] = expiry
        file.appendText("$signedMessageDigestHex $expiry\n", Charsets.UTF_8)
        return Result.ACCEPTED
    }

    @Synchronized
    fun size(): Int = seen.size

    private fun prune(rewrite: Boolean) {
        val now = clock()
        val removed = seen.entries.removeIf { it.value < now }
        if (removed || rewrite) {
            val tmp = File(file.path + ".tmp")
            tmp.writeText(seen.entries.joinToString("") { "${it.key} ${it.value}\n" }, Charsets.UTF_8)
            if (!tmp.renameTo(file)) {
                file.writeText(tmp.readText(Charsets.UTF_8), Charsets.UTF_8)
                tmp.delete()
            }
        }
    }

    companion object {
        fun signedMessageDigest(timestamp: String, body: ByteArray): String =
            EdgeHash.sha256Hex(timestamp.toByteArray(Charsets.UTF_8) + ".".toByteArray(Charsets.UTF_8) + body)
    }
}

/** This device's attestation key. Created once; never replaced; never sent anywhere but its public half. */
class NodeIdentity private constructor(private val seed: ByteArray, val nodeId: String) {
    val publicKey: ByteArray = Ed25519.publicKey(seed)
    val fingerprintSha256: String = EdgeHash.sha256Hex(publicKey)

    fun sign(message: ByteArray): ByteArray = Ed25519.sign(seed, message)

    companion object {
        /** Honest security tier: Ed25519 seed lives in app-private 0600 storage, not Android Keystore TEE/StrongBox. */
        const val KEY_STORAGE_TIER = "APP_PRIVATE_SOFTWARE_ED25519"
        const val HARDWARE_BACKED = false

        /**
         * Derive a printable-ASCII informational device-class label from Android Build.MODEL / Build.DEVICE.
         * Informational only: model and codename never establish cryptographic trust.
         */
        fun resolveNodeId(model: String?, device: String?): String {
            val m = (model ?: "").trim().uppercase()
            val d = (device ?: "").trim().lowercase()
            if (m.startsWith("SM-F971") || d.startsWith("h8q")) return "node_alpha_fold8"
            if (m.startsWith("SM-S948") || d.startsWith("canoe")) return "node_alpha_s26_ultra"
            val candidate = model?.trim()?.takeIf { it.isNotEmpty() }
                ?: device?.trim()?.takeIf { it.isNotEmpty() }
                ?: ""
            val normalized = candidate
                .lowercase()
                .replace(Regex("[^a-z0-9]+"), "_")
                .trim('_')
            return if (normalized.isEmpty()) "node_alpha_unknown" else "node_alpha_$normalized"
        }

        fun loadOrCreate(seedFile: File, nodeId: String, random: SecureRandom = SecureRandom()): NodeIdentity {
            seedFile.parentFile?.mkdirs()
            if (!seedFile.exists()) {
                val seed = ByteArray(32).also { random.nextBytes(it) }
                val tmp = File(seedFile.path + ".new")
                tmp.writeBytes(seed)
                tmp.setReadable(false, false); tmp.setReadable(true, true)
                tmp.setWritable(false, false); tmp.setWritable(true, true)
                if (!tmp.renameTo(seedFile)) throw IllegalStateException("could not store node identity")
            }
            val seed = seedFile.readBytes()
            require(seed.size == 32) { "node identity file is not a 32-byte Ed25519 seed; refusing to replace it" }
            return NodeIdentity(seed, nodeId)
        }
    }
}

/**
 * Response attestation, schema osiris.edge-attestation.v1. Every value is a printable-ASCII string or a
 * Long, so the canonical form equals Python's json.dumps(obj, sort_keys=True, separators=(",", ":")).
 * The signature covers "OSIRIS-EDGE-ATTESTATION-V1." + canonical(fields without "signature_b64").
 */
object Attestation {
    const val SCHEMA = "osiris.edge-attestation.v1"
    const val DOMAIN = "OSIRIS-EDGE-ATTESTATION-V1."

    fun canonical(fields: Map<String, Any>): String = fields.toSortedMap().entries.joinToString(",", "{", "}") { (k, v) ->
        "${quote(k)}:" + when (v) {
            is Long -> v.toString()
            is Int -> v.toString()
            is String -> quote(v)
            else -> throw IllegalArgumentException("attestation field $k must be a string or integer")
        }
    }

    private fun quote(s: String): String {
        for (c in s) require(c in ' '..'~' && c != '"' && c != '\\') { "attestation strings must be plain printable ASCII" }
        return "\"" + s + "\""
    }

    fun build(
        identity: NodeIdentity,
        requestSha256: String,
        requestTimestamp: String,
        responseSha256: String,
        chunks: Long,
        ledgerRowHash: String,
        issuedAt: Long,
    ): Map<String, Any> {
        val fields = linkedMapOf<String, Any>(
            "schema" to SCHEMA,
            "node_id" to identity.nodeId,
            "node_fingerprint_sha256" to identity.fingerprintSha256,
            "request_sha256" to requestSha256,
            "request_timestamp" to requestTimestamp,
            "response_sha256" to responseSha256,
            "chunks" to chunks,
            "ledger_row_hash" to ledgerRowHash,
            "issued_at" to issuedAt,
        )
        val sig = identity.sign((DOMAIN + canonical(fields)).toByteArray(Charsets.UTF_8))
        fields["signature_b64"] = java.util.Base64.getEncoder().encodeToString(sig)
        return fields
    }
}


/**
 * SYS-021 Cross-Substrate RFC 8785 (JCS) Canonicalizer & Golden Bell Parity Verifier.
 *
 * Pure Kotlin (JDK + Android stdlib only; no org.json) so desktop JVM (`tools/test_jvm.sh`)
 * and Android (`compile_check.sh`) produce byte-identical SHA-256 digests matching Node Beta
 * Python (`rfc8785` / `osiris_cli.vaultmind_gate.BELL_GOLDEN_VECTOR`).
 */
object Sys021BellParity {
    const val EXPECTED_SOURCE_SHA256 = "9f9c2d93bdcdab0e8532a1021992d0d98d13ea950f2b909a4951e3670c646151"
    const val EXPECTED_QASM_SHA256 = "d968a17773b836bfcab2ce5eebf273c94697438547217c362f734c9c94bb0ffa"
    const val EXPECTED_OUTPUT_SHA256 = "75aaceb741ced419dcf46139e6147fac764a2967c36a8b8e31a6b19562af4293"
    const val EXPECTED_RECEIPT_SHA256 = "6b51f3e2762fab660f9ffa34af7b8d1117445ef216552dde595ca594e09628b9"
    const val EXPECTED_LEGACY_V1_OUT = "bb6158efeec83f680a220036ff9fb59b889e6172094854f5951c65ea4474f5e1"
    const val EXPECTED_LEGACY_V1_RCPT = "174437a509c496cc80541f1e99b5413cf19e4717abc8bd0dbe907ab0ec57ec9f"

    class Mulberry32(seed: Int) {
        private var a: Int = seed
        fun nextDouble(): Double {
            a += 0x6D2B79F5
            var t = (a xor (a ushr 15)) * (1 or a)
            t = (t + (t xor (t ushr 7)) * (61 or t)) xor t
            val u32 = (t xor (t ushr 14)).toLong() and 0xFFFFFFFFL
            return u32.toDouble() / 4294967296.0
        }
    }

    fun sampleBell2Q(shots: Int = 1024, seed: Int = 42): Map<String, Int> {
        require(shots > 0) { "shots must be > 0" }
        val invSqrt2 = 1.0 / Math.sqrt(2.0)
        val p00 = invSqrt2 * invSqrt2
        val cdf = doubleArrayOf(p00, p00, p00, 1.0)
        val rng = Mulberry32(seed)
        var c00 = 0
        var c11 = 0
        repeat(shots) {
            val u = rng.nextDouble()
            var lo = 0
            var hi = 3
            while (lo < hi) {
                val mid = (lo + hi) ushr 1
                if (u < cdf[mid]) hi = mid else lo = mid + 1
            }
            if (lo == 0) c00++ else if (lo == 3) c11++
        }
        return linkedMapOf("00" to c00, "11" to c11)
    }

    private val UTF16_KEY_COMPARATOR = Comparator<String> { a, b ->
        val minLen = minOf(a.length, b.length)
        var diff = 0
        for (i in 0 until minLen) {
            val ca = a[i].code
            val cb = b[i].code
            if (ca != cb) {
                diff = ca - cb
                break
            }
        }
        if (diff != 0) diff else a.length - b.length
    }

    private fun jcsEscapeString(s: String): String {
        val sb = StringBuilder(s.length + 2)
        sb.append('"')
        for (ch in s) {
            when (ch.code) {
                0x22 -> sb.append('\\').append('"')
                0x5C -> sb.append('\\').append('\\')
                0x08 -> sb.append('\\').append('b')
                0x0C -> sb.append('\\').append('f')
                0x0A -> sb.append('\\').append('n')
                0x0D -> sb.append('\\').append('r')
                0x09 -> sb.append('\\').append('t')
                else -> if (ch.code < 0x20) {
                    sb.append('\\').append("u%04x".format(ch.code))
                } else {
                    sb.append(ch)
                }
            }
        }
        sb.append('"')
        return sb.toString()
    }

    private fun jcsFormatDouble(d: Double): String {
        require(d.isFinite()) { "RFC 8785 JCS rejects non-finite floating-point value: $d" }
        if (d == 0.0) return "0"
        val sign = if (d < 0.0) "-" else ""
        val absVal = Math.abs(d)
        val bd = java.math.BigDecimal.valueOf(absVal).stripTrailingZeros()
        val exp = bd.precision() - bd.scale() - 1
        return if (exp in -6..20) {
            sign + bd.toPlainString()
        } else {
            val unscaled = bd.unscaledValue().toString()
            val mantissa = if (unscaled.length == 1) unscaled else unscaled[0] + "." + unscaled.substring(1)
            val expSign = if (exp >= 0) "+" else ""
            "$sign${mantissa}e$expSign$exp"
        }
    }

    fun jcsCanonical(value: Any?): String = when (value) {
        null -> "null"
        is Boolean -> if (value) "true" else "false"
        is Int -> value.toString()
        is Long -> value.toString()
        is Double -> jcsFormatDouble(value)
        is String -> jcsEscapeString(value)
        is List<*> -> value.joinToString(",", "[", "]") { jcsCanonical(it) }
        is Map<*, *> -> {
            val entries = value.entries.map { (k, v) ->
                require(k is String) { "RFC 8785 JCS object keys must be strings" }
                k to v
            }.sortedWith { a, b -> UTF16_KEY_COMPARATOR.compare(a.first, b.first) }
            entries.joinToString(",", "{", "}") { (k, v) -> "${jcsEscapeString(k)}:${jcsCanonical(v)}" }
        }
        else -> throw IllegalArgumentException("Unsupported JCS value type: ${value::class.java.name}")
    }

    fun jcsSha256Hex(value: Any?): String = EdgeHash.sha256Hex(jcsCanonical(value).toByteArray(Charsets.UTF_8))

    fun buildGoldenBellReceipt(countsOverride: Map<String, Int>? = null): Pair<String, Map<String, Any>> {
        val shots = 1024
        val seed = 42
        val counts = countsOverride ?: sampleBell2Q(shots = shots, seed = seed)
        val c00 = counts["00"] ?: 0
        val c11 = counts["11"] ?: 0
        val p00 = Math.round((c00.toDouble() / shots) * 1_000_000.0) / 1_000_000.0
        val p11 = Math.round((c11.toDouble() / shots) * 1_000_000.0) / 1_000_000.0
        var entropy = 0.0
        for (cnt in listOf(c00, c11)) {
            if (cnt > 0) {
                val p = cnt.toDouble() / shots.toDouble()
                entropy -= p * (Math.log(p) / Math.log(2.0))
            }
        }
        val entropyRounded = Math.round(entropy * 10_000.0) / 10_000.0
        val parityRounded = Math.round(((c00 + c11).toDouble() / shots) * 1_000_000.0) / 1_000_000.0

        val outputDigest = mapOf<String, Any>(
            "counts" to mapOf("00" to c00, "11" to c11),
            "probabilities" to mapOf("00" to p00, "11" to p11),
            "entropy_bits" to entropyRounded,
            "parity_expectation" to parityRounded,
        )
        val outputSha256 = jcsSha256Hex(outputDigest)
        val receiptPreimage = linkedMapOf<String, Any>(
            "schema_version" to "osiris.evidence-receipt.v2",
            "canonicalization" to "RFC-8785-JCS",
            "evidence_class" to "SIMULATED",
            "scientific_validity" to "NOT_ESTABLISHED_BY_RECEIPT",
            "created_at" to "2026-11-30T00:00:00.000Z",
            "executor" to mapOf(
                "engine" to "dna-lang-ts-statevector",
                "version" to "1.0.0",
                "execution_mode" to "web-worker-ts",
                "hardware" to false,
                "prng" to "mulberry32-v1",
            ),
            "source_sha256" to EXPECTED_SOURCE_SHA256,
            "qasm_sha256" to EXPECTED_QASM_SHA256,
            "compiler_passes" to listOf(
                mapOf(
                    "name" to "lower-to-openqasm3",
                    "order" to 0,
                    "input_sha256" to EXPECTED_SOURCE_SHA256,
                    "output_sha256" to EXPECTED_QASM_SHA256,
                    "equivalence_status" to "IDENTITY",
                )
            ),
            "execution_parameters" to mapOf(
                "num_qubits" to 2,
                "shots" to shots,
                "seed" to seed,
                "noise" to mapOf("depolarizing" to 0, "dephasing" to 0, "readout" to 0),
            ),
            "output_digest" to outputDigest,
            "output_sha256" to outputSha256,
            "legacy_v1_output_sha256" to EXPECTED_LEGACY_V1_OUT,
            "legacy_v1_receipt_sha256" to EXPECTED_LEGACY_V1_RCPT,
        )
        val receiptSha256 = jcsSha256Hex(receiptPreimage)
        val fullReceipt = LinkedHashMap(receiptPreimage).apply {
            put("receipt_id", "osiris-rcpt-v2-${receiptSha256.substring(0, 16)}")
            put("receipt_sha256", receiptSha256)
        }
        return outputSha256 to fullReceipt
    }
}
