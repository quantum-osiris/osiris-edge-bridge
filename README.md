# OSIRIS Edge Bridge (`com.osiris.edge.bridge`)

Local Android edge bridge micro-server for **Samsung Galaxy Z Fold 8 (`SM-F971U1` / `h8q` / Snapdragon 8 Elite Gen 5 `SM8850` / Android 17)** (with backwards compatibility for Galaxy S26 Ultra `SM-S948U1`) and Termux / WSL IPC.

## Features
- **Loopback HTTP + SSE Endpoint (`127.0.0.1:8080`)**:
  - `GET /healthz`: Hardware & responsive layout telemetry (`SM-F971U1`, `h8q` codename, `node_alpha_fold8`, `node_fingerprint_sha256`, `key_storage_tier: APP_PRIVATE_SOFTWARE_ED25519`, `hardware_backed_key: false`, `SM8850` SoC, CPU cores, `layout_mode: WIDE_INNER_LAYOUT` / `COMPACT_COVER_LAYOUT` with `posture_source: display_metrics_dp_layout_only`, JVM heap, active backend, enrolled key count, ledger row count).
  - `GET /readyz`: Re-computes and verifies the entire SHA-256 hash chain across `files/living/bridge_ledger.jsonl` (compatible with `dnalang.ledger.Ledger`).
  - `POST /v1/keys/enroll`: Enrolls raw 32-byte Ed25519 operator/node public keys (`trusted_keys.json`).
  - `POST /v1/chat/completions`: Verifies `X-Signature-Ed25519` + `X-Timestamp` (`<= 300s` replay drift guard), writes write-ahead & completion records to the SHA-256 ledger, and streams SSE tokens via:
    1. **Google AI Edge LiteRT-LM (`com.google.ai.edge.litertlm`)** when a `.litertlm` / `.task` bundle is placed in `files/models/`.
    2. **On-Device Ollama (`127.0.0.1:11434`)** automatic loopback proxy if active in Termux.
    3. **Deterministic Snapdragon 8 Elite Edge Kernel** fallback.
- **Fold 8 Adaptive UI (`MainActivity`)**: Switches automatically between a 2-column dashboard on the unfolded inner display (`sw821dp`) and a 1-column compact view on the cover screen (`sw475dp`) without restarting the Activity on fold/unfold transitions.

## Security additions (branch `claude/a1-replay-attest-readback`)
- **Replay protection:** a verified signed message (`X-Timestamp` + body) is accepted once. A byte-identical
  replay within the 300 s window gets `409 REPLAYED_REQUEST` and an `ipc_rejected` ledger row. Seen digests
  persist in `files/keys/seen_requests.txt`, so a restart does not reopen the window. Clients that repeat a
  request on purpose put a fresh `osiris_request_id` in the body.
- **Response attestation:** the app creates its own Ed25519 key once (`files/keys/node_identity_ed25519.seed`,
  app-private, never replaced). Each `/v1/chat/completions` stream ends with a frame
  `{"osiris_attestation": {...}}` (schema `osiris.edge-attestation.v1`) before `[DONE]`. It is signed over
  `"OSIRIS-EDGE-ATTESTATION-V1." + canonical JSON` and binds the request body sha256, the response sha256 (each
  chunk's JSON + `\n`), the chunk count and the completion ledger row's hash.
- `GET /v1/node/identity`: the public key and fingerprint, for a peer to pin once (over USB).
- `GET /v1/ledger/rows?since=N&limit=M`: raw ledger lines (max 500), so a peer can recompute the chain.
- Tests: `tools/test_jvm.sh` (desktop JVM, RFC 8032 vectors, JDK cross-check, replay guard);
  `tools/check_attestation_sample.py` (verifies a Kotlin-signed attestation with Python `cryptography`);
  `tools/compile_check.sh` (whole app against android.jar).

## Build & Deploy
- **Fast Local SDK APK Build**:
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\build_apk.ps1
  ```
- **Gradle Build (with Jetpack Compose & LiteRT-LM Maven artifacts)**:
  Open this repository in Android Studio and run `:app:assembleDebug`.
