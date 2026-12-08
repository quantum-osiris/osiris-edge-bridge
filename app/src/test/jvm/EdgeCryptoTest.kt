// Desktop-JVM tests for EdgeCrypto.kt (no Android, no JUnit). Run with tools/test_jvm.sh.
// Exits non-zero on the first failure. Writes an attestation sample for the Python cross-check
// (tools/check_attestation_sample.py) when an output path is given.
import com.osiris.edge.bridge.Attestation
import com.osiris.edge.bridge.Ed25519
import com.osiris.edge.bridge.EdgeHash
import com.osiris.edge.bridge.EngineStatusPolicy
import com.osiris.edge.bridge.ModelChoice
import com.osiris.edge.bridge.NodeIdentity
import com.osiris.edge.bridge.ReplayGuard
import com.osiris.edge.bridge.Sys021BellParity
import java.io.File
import java.nio.file.Files
import java.security.KeyFactory
import java.security.SecureRandom
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import kotlin.system.exitProcess

private var passed = 0
private fun check(name: String, cond: Boolean) {
    if (!cond) { System.err.println("FAIL $name"); exitProcess(1) }
    passed++
    println("ok   $name")
}

private fun unhex(s: String) = ByteArray(s.length / 2) { s.substring(it * 2, it * 2 + 2).toInt(16).toByte() }

private fun jdkVerify(pub: ByteArray, msg: ByteArray, sig: ByteArray): Boolean {
    val spki = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00) + pub
    val key = KeyFactory.getInstance("Ed25519").generatePublic(X509EncodedKeySpec(spki))
    return Signature.getInstance("Ed25519").run { initVerify(key); update(msg); verify(sig) }
}

fun main(args: Array<String>) {
    // RFC 8032 section 7.1, tests 1-3.
    val vectors = listOf(
        Triple("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60", "",
            "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"),
        Triple("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb", "72",
            "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"),
        Triple("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7", "af82",
            "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"),
    )
    val pubs = listOf("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
        "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
        "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
    for ((i, v) in vectors.withIndex()) {
        val seed = unhex(v.first); val msg = unhex(v.second)
        check("rfc8032 #${i + 1} public key", EdgeHash.hex(Ed25519.publicKey(seed)) == pubs[i])
        check("rfc8032 #${i + 1} signature", EdgeHash.hex(Ed25519.sign(seed, msg)) == v.third)
        check("rfc8032 #${i + 1} verifies", Ed25519.verify(unhex(pubs[i]), msg, unhex(v.third)))
    }

    val rnd = SecureRandom()
    repeat(20) { n ->
        val seed = ByteArray(32).also { rnd.nextBytes(it) }
        val msg = ByteArray(n * 7).also { rnd.nextBytes(it) }
        val pub = Ed25519.publicKey(seed); val sig = Ed25519.sign(seed, msg)
        check("random #$n: JDK Ed25519 accepts our signature", jdkVerify(pub, msg, sig))
        val bad = sig.clone(); bad[n % 64] = (bad[n % 64].toInt() xor 1).toByte()
        check("random #$n: flipped bit rejected", !Ed25519.verify(pub, msg, bad))
    }

    val dir = Files.createTempDirectory("edge-crypto-test").toFile()
    var now = 1_800_000_000L
    val gFile = File(dir, "seen.txt")
    val g = ReplayGuard(gFile, 300, maxEntries = 3, clock = { now })
    val d1 = ReplayGuard.signedMessageDigest("1800000000", "{\"a\":1}".toByteArray())
    val d2 = ReplayGuard.signedMessageDigest("1800000000", "{\"a\":2}".toByteArray())
    check("first request accepted", g.checkAndRecord(d1, now) == ReplayGuard.Result.ACCEPTED)
    check("byte-identical replay refused", g.checkAndRecord(d1, now) == ReplayGuard.Result.REPLAYED)
    check("different body accepted", g.checkAndRecord(d2, now) == ReplayGuard.Result.ACCEPTED)
    val g2 = ReplayGuard(gFile, 300, maxEntries = 3, clock = { now })
    check("replay refused after restart", g2.checkAndRecord(d1, now) == ReplayGuard.Result.REPLAYED)
    check("cache full fails closed", g2.checkAndRecord("a".repeat(64), now) == ReplayGuard.Result.ACCEPTED &&
        g2.checkAndRecord("b".repeat(64), now) == ReplayGuard.Result.CACHE_FULL)
    now += 302
    check("entries expire after the window", g2.checkAndRecord("b".repeat(64), now) == ReplayGuard.Result.ACCEPTED && g2.size() == 1)

    check("fold8 model resolves to node_alpha_fold8", NodeIdentity.resolveNodeId("SM-F971U1", "h8q") == "node_alpha_fold8")
    check("fold8 codename alone resolves to node_alpha_fold8", NodeIdentity.resolveNodeId("", "h8quew") == "node_alpha_fold8")
    check("legacy s26 model resolves to node_alpha_s26_ultra", NodeIdentity.resolveNodeId("SM-S948U1", "canoe") == "node_alpha_s26_ultra")
    check("generic model normalizes to ascii node id", NodeIdentity.resolveNodeId("Pixel 10 Pro Fold", "mustang") == "node_alpha_pixel_10_pro_fold")
    check("blank model/device falls back to node_alpha_unknown", NodeIdentity.resolveNodeId("", "") == "node_alpha_unknown")
    check("key storage tier honestly reports software app-private ed25519", NodeIdentity.KEY_STORAGE_TIER == "APP_PRIVATE_SOFTWARE_ED25519" && !NodeIdentity.HARDWARE_BACKED)

    val idFile = File(dir, "keys/node_identity_ed25519.seed")
    val id1 = NodeIdentity.loadOrCreate(idFile, NodeIdentity.resolveNodeId("SM-F971U1", "h8q"))
    val id2 = NodeIdentity.loadOrCreate(idFile, NodeIdentity.resolveNodeId("SM-F971U1", "h8q"))
    check("identity is created once and reused", id1.fingerprintSha256 == id2.fingerprintSha256 && id1.nodeId == "node_alpha_fold8")
    val badId = File(dir, "bad.seed").also { it.writeBytes(ByteArray(5)) }
    check("malformed identity file is not replaced", runCatching { NodeIdentity.loadOrCreate(badId, "x") }.isFailure && badId.length() == 5L)

    val att = Attestation.build(id1, "1".repeat(64), "1800000000", "2".repeat(64), 3, "3".repeat(64), 1_800_000_025)
    val sig = java.util.Base64.getDecoder().decode(att["signature_b64"] as String)
    val body = Attestation.DOMAIN + Attestation.canonical(att - "signature_b64")
    check("attestation verifies", Ed25519.verify(id1.publicKey, body.toByteArray(), sig))
    check("attestation canonical form", Attestation.canonical(mapOf("b" to 1L, "a" to "x")) == "{\"a\":\"x\",\"b\":1}")
    check("non-ASCII attestation value refused", runCatching { Attestation.canonical(mapOf("a" to "é")) }.isFailure)

    val installed = listOf("qwen2.5-coder:7b", "gemma3:1b")  // Ollama order on the phone, 2026-11-20
    check("preferred model beats Ollama's first-listed", ModelChoice.choose(installed, null) == "gemma3:1b")
    check("unknown requested model is ignored", ModelChoice.choose(installed, "litert-gemma-3b") == "gemma3:1b")
    check("installed requested model is used", ModelChoice.choose(installed, "qwen2.5-coder:7b") == "qwen2.5-coder:7b")
    check("no preferred model installed: old behaviour", ModelChoice.choose(listOf("a", "b"), null) == "a")
    check("no models: none", ModelChoice.choose(emptyList(), "gemma3:1b") == null)

    // NEXUS Invariant 5: honest "no model" status (never "Deterministic Edge Kernel" when no model exists)
    val noModelStatus = EngineStatusPolicy.resolve(stagedLiteRtModelName = null, installedOllamaModels = emptyList())
    check("no model loaded reports honest 'no model' backend", !noModelStatus.modelLoaded &&
        noModelStatus.activeBackend == "no model" && noModelStatus.activeModelName == "none" &&
        noModelStatus.executionClass == "EDGE_MOBILE" && !noModelStatus.hardware)
    val litertStatus = EngineStatusPolicy.resolve(stagedLiteRtModelName = "gemma3-1b-it-int4", installedOllamaModels = installed)
    check("staged litertlm bundle takes precedence over ollama", litertStatus.modelLoaded &&
        litertStatus.activeModelName == "gemma3-1b-it-int4" && litertStatus.activeBackend.startsWith("LiteRT-LM"))
    val ollamaStatus = EngineStatusPolicy.resolve(stagedLiteRtModelName = null, installedOllamaModels = installed)
    check("ollama status selects preferred gemma3:1b", ollamaStatus.modelLoaded &&
        ollamaStatus.activeModelName == "gemma3:1b" && ollamaStatus.activeBackend.contains("gemma3:1b"))

    // SYS-021 cross-substrate RFC 8785 JCS golden Bell vector parity (Node Alpha Kotlin == Node Beta Python)
    val bellCounts = Sys021BellParity.sampleBell2Q(shots = 1024, seed = 42)
    check("sys021 bell mulberry32 seed=42 yields 00:494, 11:530", bellCounts == mapOf("00" to 494, "11" to 530))
    val (outSha, bellReceipt) = Sys021BellParity.buildGoldenBellReceipt(bellCounts)
    check("sys021 bell output_sha256 matches python rfc8785", outSha == Sys021BellParity.EXPECTED_OUTPUT_SHA256)
    check("sys021 bell receipt_sha256 matches python rfc8785", bellReceipt["receipt_sha256"] == Sys021BellParity.EXPECTED_RECEIPT_SHA256)
    check("sys021 jcs formats integer-valued double 1.0 as 1", Sys021BellParity.jcsCanonical(mapOf("p" to 1.0, "a" to 0.9991)) == "{\"a\":0.9991,\"p\":1}")
    check("sys021 jcs rejects non-finite NaN", runCatching { Sys021BellParity.jcsCanonical(Double.NaN) }.isFailure)
    val (_, tamperedBell) = Sys021BellParity.buildGoldenBellReceipt(mapOf("00" to 495, "11" to 529))
    check("sys021 bell tampered counts change receipt_sha256", tamperedBell["receipt_sha256"] != Sys021BellParity.EXPECTED_RECEIPT_SHA256)

    if (args.isNotEmpty()) {
        val pubB64 = java.util.Base64.getEncoder().encodeToString(id1.publicKey)
        val fields = att.entries.joinToString(",") { (k, v) -> "\"$k\":" + (if (v is String) "\"$v\"" else v.toString()) }
        File(args[0]).writeText("{\"public_key_b64\":\"$pubB64\",\"attestation\":{$fields}}\n")
    }
    dir.deleteRecursively()
    println("$passed checks passed")
}
