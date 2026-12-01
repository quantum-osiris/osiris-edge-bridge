#!/usr/bin/env bash
# Compile and run the desktop-JVM tests for EdgeCrypto.kt with Android Studio's kotlinc and JBR (Windows,
# called from WSL). Optional: tools/test_jvm.sh <attestation-sample-out.json>
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
AS="/mnt/c/Program Files/Android/Android Studio"
U="$(cd /mnt/c && cmd.exe /c 'echo %USERNAME%' 2>/dev/null | tail -n 1 | tr -d '\r')"
WIN_TMP="/mnt/c/Users/$U/AppData/Local/Temp/osiris-edge-bridge-jvmtest"
rm -rf "$WIN_TMP" && mkdir -p "$WIN_TMP/src" "$WIN_TMP/out"
cp "$HERE/app/src/main/java/com/osiris/edge/bridge/EdgeCrypto.kt" "$HERE/app/src/main/java/com/osiris/edge/bridge/ModelChoice.kt" "$HERE/app/src/test/jvm/EdgeCryptoTest.kt" "$WIN_TMP/src/"
W="$(wslpath -w "$WIN_TMP")"
KC="$(wslpath -w "$AS/plugins/Kotlin/kotlinc/bin/kotlinc.bat")"
JH="$(wslpath -w "$AS/jbr")"
printf '@echo off\r\ncd /d "%%~dp0"\r\nset "JAVA_HOME=%s"\r\ncall "%s" -jvm-target 17 -include-runtime -d out\\t.jar src\\EdgeCrypto.kt src\\ModelChoice.kt src\\EdgeCryptoTest.kt\r\n' "$JH" "$KC" > "$WIN_TMP/build.bat"
(cmd.exe /c "$W\\build.bat" 2>&1 | tr -d '\r' | grep -v "^$" || true)
test -f "$WIN_TMP/out/t.jar" || { echo "compile failed"; exit 1; }
OUT_ARG=()
if [ $# -ge 1 ]; then OUT_ARG=("$W\\out\\sample.json"); fi
"$AS/jbr/bin/java.exe" -cp "$W\\out\\t.jar" EdgeCryptoTestKt "${OUT_ARG[@]}" | tr -d '\r'
if [ $# -ge 1 ]; then cp "$WIN_TMP/out/sample.json" "$1"; fi
rm -rf "$WIN_TMP"
