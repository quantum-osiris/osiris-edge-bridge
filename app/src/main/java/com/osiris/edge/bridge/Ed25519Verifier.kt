package com.osiris.edge.bridge

import android.util.Base64
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.math.BigInteger
import java.security.KeyFactory
import java.security.MessageDigest
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import kotlin.math.abs

/**
 * Ed25519 request verifier and trusted key store for Termux / WSL IPC payloads.
 * Combines JCA (Ed25519 / OID 1.3.101.112) with a deterministic pure-Kotlin RFC 8032 verifier
 * so verification succeeds across all Android Conscrypt / OpenSSL provider configurations.
 */
class Ed25519Verifier(private val storeFile: File) {

    companion object {
        private val ED25519_SPKI_PREFIX = byteArrayOf(
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00
        )
        const val MAX_DRIFT_SECONDS = 300L
    }

    data class TrustedKey(
        val nodeId: String,
        val publicKeyB64: String,
        val fingerprintSha256: String,
        val registeredAt: String
    )

    init {
        storeFile.parentFile?.mkdirs()
    }

    @Synchronized
    fun listKeys(): List<TrustedKey> {
        if (!storeFile.exists()) return emptyList()
        return try {
            val arr = JSONArray(storeFile.readText(Charsets.UTF_8))
            (0 until arr.length()).map { idx ->
                val obj = arr.getJSONObject(idx)
                TrustedKey(
                    nodeId = obj.optString("node_id", "unknown"),
                    publicKeyB64 = obj.getString("public_key_b64"),
                    fingerprintSha256 = obj.optString("fingerprint_sha256", ""),
                    registeredAt = obj.optString("registered_timestamp", "")
                )
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    @Synchronized
    fun enrollKey(nodeId: String, pubKeyRawBytes: ByteArray, timestampIso: String): TrustedKey {
        require(pubKeyRawBytes.size == 32) { "Ed25519 raw public key must be exactly 32 bytes" }
        val b64 = Base64.encodeToString(pubKeyRawBytes, Base64.NO_WRAP)
        val fp = LedgerChain.sha256Hex(pubKeyRawBytes)
        val existing = listKeys().filterNot { it.fingerprintSha256 == fp }.toMutableList()
        val entry = TrustedKey(nodeId, b64, fp, timestampIso)
        existing.add(entry)

        val arr = JSONArray()
        for (k in existing) {
            arr.put(
                JSONObject()
                    .put("node_id", k.nodeId)
                    .put("key_type", "Ed25519")
                    .put("public_key_b64", k.publicKeyB64)
                    .put("fingerprint_sha256", k.fingerprintSha256)
                    .put("registered_timestamp", k.registeredAt)
                    .put("status", "AUTHORIZED")
            )
        }
        storeFile.writeText(arr.toString(2), Charsets.UTF_8)
        return entry
    }

    fun verifyRequestSignature(
        payloadBytes: ByteArray,
        signatureB64: String,
        timestampStr: String
    ): Pair<Boolean, String> {
        val requestTime = timestampStr.toLongOrNull()
            ?: return false to "INVALID_TIMESTAMP"
        val currentTime = System.currentTimeMillis() / 1000L
        if (abs(currentTime - requestTime) > MAX_DRIFT_SECONDS) {
            return false to "TIMESTAMP_DRIFT_EXCEEDED"
        }

        val sigBytes = try {
            Base64.decode(signatureB64.trim(), Base64.DEFAULT)
        } catch (_: Exception) {
            return false to "MALFORMED_SIGNATURE_BASE64"
        }
        if (sigBytes.size != 64) {
            return false to "INVALID_SIGNATURE_LENGTH"
        }

        val keys = listKeys()
        if (keys.isEmpty()) {
            return false to "NO_ENROLLED_KEYS"
        }

        val message = timestampStr.toByteArray(Charsets.UTF_8) +
            ".".toByteArray(Charsets.UTF_8) +
            payloadBytes

        for (trusted in keys) {
            val rawPub = try {
                Base64.decode(trusted.publicKeyB64, Base64.DEFAULT)
            } catch (_: Exception) {
                continue
            }
            if (rawPub.size != 32) continue
            if (verifyRawEd25519(rawPub, message, sigBytes)) {
                return true to "VERIFIED:${trusted.nodeId}:${trusted.fingerprintSha256.take(12)}"
            }
        }
        return false to "SIGNATURE_VERIFICATION_FAILED"
    }

    private fun verifyRawEd25519(rawPub32: ByteArray, message: ByteArray, sig64: ByteArray): Boolean {
        val spki = ED25519_SPKI_PREFIX + rawPub32
        val algorithms = listOf("Ed25519", "1.3.101.112", "EdDSA")
        for (alg in algorithms) {
            try {
                val kf = KeyFactory.getInstance(alg)
                val pubKey = kf.generatePublic(X509EncodedKeySpec(spki))
                val verifier = Signature.getInstance(alg)
                verifier.initVerify(pubKey)
                verifier.update(message)
                if (verifier.verify(sig64)) return true
            } catch (_: Throwable) {
            }
        }
        return Rfc8032Ed25519.verify(rawPub32, message, sig64)
    }

    /**
     * Pure RFC 8032 Ed25519 signature verifier over Twisted Edwards curve -x^2 + y^2 = 1 + d*x^2*y^2 (mod 2^255 - 19).
     */
    private object Rfc8032Ed25519 {
        private val P: BigInteger = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19))
        private val L: BigInteger = BigInteger.TWO.pow(252)
            .add(BigInteger("27742317777372353535851937790883648493"))
        private val D: BigInteger = BigInteger.valueOf(-121665)
            .mod(P)
            .multiply(BigInteger.valueOf(121666).modInverse(P))
            .mod(P)
        private val TWO_D: BigInteger = D.shiftLeft(1).mod(P)
        private val SQRT_M1: BigInteger = BigInteger.TWO.modPow(
            P.subtract(BigInteger.ONE).shiftRight(2),
            P
        )

        private data class ExtPoint(
            val x: BigInteger,
            val y: BigInteger,
            val z: BigInteger,
            val t: BigInteger
        )

        private val ZERO_POINT = ExtPoint(BigInteger.ZERO, BigInteger.ONE, BigInteger.ONE, BigInteger.ZERO)
        private val BASE_POINT: ExtPoint by lazy {
            val by = BigInteger.valueOf(4).multiply(BigInteger.valueOf(5).modInverse(P)).mod(P)
            val bx = recoverX(by, 0)!!
            ExtPoint(bx, by, BigInteger.ONE, bx.multiply(by).mod(P))
        }

        fun verify(pub32: ByteArray, msg: ByteArray, sig64: ByteArray): Boolean {
            if (pub32.size != 32 || sig64.size != 64) return false
            val rBytes = sig64.copyOfRange(0, 32)
            val sBytes = sig64.copyOfRange(32, 64)

            val s = fromLittleEndianUnsigned(sBytes)
            if (s < BigInteger.ZERO || s >= L) return false

            val pointA = decodePoint(pub32) ?: return false
            val pointR = decodePoint(rBytes) ?: return false

            val sha512 = MessageDigest.getInstance("SHA-512")
            sha512.update(rBytes)
            sha512.update(pub32)
            sha512.update(msg)
            val k = fromLittleEndianUnsigned(sha512.digest()).mod(L)

            val eight = BigInteger.valueOf(8)
            val lhs = scalarMul(BASE_POINT, s.multiply(eight))
            val rhs = add(scalarMul(pointR, eight), scalarMul(pointA, k.multiply(eight)))
            return pointsEqual(lhs, rhs)
        }

        private fun fromLittleEndianUnsigned(le: ByteArray): BigInteger {
            val be = ByteArray(le.size + 1)
            for (i in le.indices) {
                be[be.size - 1 - i] = le[i]
            }
            return BigInteger(be)
        }

        private fun recoverX(y: BigInteger, sign: Int): BigInteger? {
            if (y >= P) return null
            val y2 = y.multiply(y).mod(P)
            val u = y2.subtract(BigInteger.ONE).mod(P)
            val v = D.multiply(y2).add(BigInteger.ONE).mod(P)
            val x2 = u.multiply(v.modInverse(P)).mod(P)
            if (x2 == BigInteger.ZERO) {
                return if (sign == 1) null else BigInteger.ZERO
            }
            var x = x2.modPow(P.add(BigInteger.valueOf(3)).shiftRight(3), P)
            if (x.multiply(x).mod(P) != x2) {
                x = x.multiply(SQRT_M1).mod(P)
            }
            if (x.multiply(x).mod(P) != x2) return null
            val bit = if (x.testBit(0)) 1 else 0
            if (bit != sign) {
                x = P.subtract(x)
            }
            return x
        }

        private fun decodePoint(enc: ByteArray): ExtPoint? {
            val copy = enc.clone()
            val sign = (copy[31].toInt() ushr 7) and 1
            copy[31] = (copy[31].toInt() and 0x7f).toByte()
            val y = fromLittleEndianUnsigned(copy)
            val x = recoverX(y, sign) ?: return null
            return ExtPoint(x, y, BigInteger.ONE, x.multiply(y).mod(P))
        }

        private fun add(p1: ExtPoint, p2: ExtPoint): ExtPoint {
            val a = p1.y.subtract(p1.x).mod(P).multiply(p2.y.subtract(p2.x).mod(P)).mod(P)
            val b = p1.y.add(p1.x).mod(P).multiply(p2.y.add(p2.x).mod(P)).mod(P)
            val c = p1.t.multiply(TWO_D).mod(P).multiply(p2.t).mod(P)
            val d = p1.z.shiftLeft(1).mod(P).multiply(p2.z).mod(P)
            val e = b.subtract(a).mod(P)
            val f = d.subtract(c).mod(P)
            val g = d.add(c).mod(P)
            val h = b.add(a).mod(P)
            return ExtPoint(
                x = e.multiply(f).mod(P),
                y = g.multiply(h).mod(P),
                z = f.multiply(g).mod(P),
                t = e.multiply(h).mod(P)
            )
        }

        private fun scalarMul(pt: ExtPoint, scalar: BigInteger): ExtPoint {
            var res = ZERO_POINT
            var acc = pt
            var k = scalar
            while (k > BigInteger.ZERO) {
                if (k.testBit(0)) {
                    res = add(res, acc)
                }
                acc = add(acc, acc)
                k = k.shiftRight(1)
            }
            return res
        }

        private fun pointsEqual(p1: ExtPoint, p2: ExtPoint): Boolean {
            val dx = p1.x.multiply(p2.z).subtract(p2.x.multiply(p1.z)).mod(P)
            val dy = p1.y.multiply(p2.z).subtract(p2.y.multiply(p1.z)).mod(P)
            return dx == BigInteger.ZERO && dy == BigInteger.ZERO
        }
    }
}
