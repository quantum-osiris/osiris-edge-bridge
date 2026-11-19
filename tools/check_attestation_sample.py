"""Verify a Kotlin-signed attestation sample with Python's `cryptography` (independent implementation)."""
import base64, json, sys
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

doc = json.load(open(sys.argv[1]))
att = dict(doc["attestation"])
sig = base64.b64decode(att.pop("signature_b64"))
msg = b"OSIRIS-EDGE-ATTESTATION-V1." + json.dumps(att, sort_keys=True, separators=(",", ":")).encode()
Ed25519PublicKey.from_public_bytes(base64.b64decode(doc["public_key_b64"])).verify(sig, msg)
att["chunks"] += 1
try:
    Ed25519PublicKey.from_public_bytes(base64.b64decode(doc["public_key_b64"])).verify(
        sig, b"OSIRIS-EDGE-ATTESTATION-V1." + json.dumps(att, sort_keys=True, separators=(",", ":")).encode())
    sys.exit("FAIL: tampered attestation verified")
except Exception:
    pass
print("ok   Python cryptography verifies the Kotlin attestation; tampered copy rejected")
