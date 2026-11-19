# OSIRIS Edge Bridge (`com.osiris.edge.bridge`)

Local Android edge bridge micro-server for **Samsung Galaxy S26 Ultra (`SM-S948U1` / Snapdragon 8 Elite Gen 5)** and Termux / WSL IPC.

## Features
- **Loopback HTTP + SSE Endpoint (`127.0.0.1:8080`)**:
  - `GET /healthz`: Hardware substrate telemetry (`SM-S948U1`, `canoe` SoC, CPU cores, JVM heap, active backend, enrolled key count, ledger row count).
  - `GET /readyz`: Re-computes and verifies the entire SHA-256 hash chain across `files/living/bridge_ledger.jsonl` (compatible with `dnalang.ledger.Ledger`).
  - `POST /v1/keys/enroll`: Enrolls raw 32-byte Ed25519 operator/node public keys (`trusted_keys.json`).
  - `POST /v1/chat/completions`: Verifies `X-Signature-Ed25519` + `X-Timestamp` (`<= 300s` replay drift guard), writes write-ahead & completion records to the SHA-256 ledger, and streams SSE tokens via:
    1. **Google AI Edge LiteRT-LM (`com.google.ai.edge.litertlm`)** when a `.litertlm` / `.task` bundle is placed in `files/models/`.
    2. **On-Device Ollama (`127.0.0.1:11434`)** automatic loopback proxy if active in Termux.
    3. **Deterministic Snapdragon 8 Elite Edge Kernel** fallback.

## Build & Deploy
- **Fast Local SDK APK Build**:
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\build_apk.ps1
  ```
- **Gradle Build (with Jetpack Compose & LiteRT-LM Maven artifacts)**:
  Open `C:\Users\there\osiris-edge-bridge` in Android Studio and run `:app:assembleDebug`.
