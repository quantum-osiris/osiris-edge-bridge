#!/usr/bin/env bash
# Compile and run desktop-JVM tests for EdgeCrypto.kt + Sys021BellParity on either native Linux (CI)
# or WSL2 delegating to Windows Android Studio's bundled kotlinc and JBR.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
OUT_SAMPLE="${1:-}"

if command -v kotlinc >/dev/null 2>&1 && command -v java >/dev/null 2>&1; then
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT
  kotlinc -jvm-target 17 -include-runtime -d "$TMP_DIR/t.jar"     "$HERE/app/src/main/java/com/osiris/edge/bridge/EdgeCrypto.kt"     "$HERE/app/src/main/java/com/osiris/edge/bridge/ModelChoice.kt"     "$HERE/app/src/test/jvm/EdgeCryptoTest.kt"
  if [ -n "$OUT_SAMPLE" ]; then
    java -cp "$TMP_DIR/t.jar" EdgeCryptoTestKt "$OUT_SAMPLE"
  else
    java -cp "$TMP_DIR/t.jar" EdgeCryptoTestKt
  fi
  exit 0
fi

AS="/mnt/c/Program Files/Android/Android Studio"
RAW_LOCAL="$(cd /mnt/c && cmd.exe /c echo %LOCALAPPDATA% 2>/dev/null | tail -n 1 | tr -d '\r')"
LOCAL_APP="$(wslpath "$RAW_LOCAL")"
WIN_TMP="$LOCAL_APP/Temp/osiris-edge-bridge-jvmtest"
rm -rf "$WIN_TMP" && mkdir -p "$WIN_TMP/src" "$WIN_TMP/out"
cp "$HERE/app/src/main/java/com/osiris/edge/bridge/EdgeCrypto.kt"    "$HERE/app/src/main/java/com/osiris/edge/bridge/ModelChoice.kt"    "$HERE/app/src/test/jvm/EdgeCryptoTest.kt" "$WIN_TMP/src/"
W="$(wslpath -w "$WIN_TMP")"
KC="$(wslpath -w "$AS/plugins/Kotlin/kotlinc/bin/kotlinc.bat")"
JH="$(wslpath -w "$AS/jbr")"
printf '@echo off\r\ncd /d "%%~dp0"\r\nset "JAVA_HOME=%s"\r\ncall "%s" -jvm-target 17 -include-runtime -d out\\t.jar src\\EdgeCrypto.kt src\\ModelChoice.kt src\\EdgeCryptoTest.kt\r\n' "$JH" "$KC" > "$WIN_TMP/build.bat"
(cd /mnt/c && cmd.exe /c "$W\\build.bat" 2>&1 | tr -d '\r' | grep -v "^$" || true)
test -f "$WIN_TMP/out/t.jar" || { echo "compile failed"; rm -rf "$WIN_TMP"; exit 1; }
if [ -n "$OUT_SAMPLE" ]; then
  "$AS/jbr/bin/java.exe" -cp "$W\\out\\t.jar" EdgeCryptoTestKt "$W\\out\\sample.json" | tr -d '\r'
  cp "$WIN_TMP/out/sample.json" "$OUT_SAMPLE"
else
  "$AS/jbr/bin/java.exe" -cp "$W\\out\\t.jar" EdgeCryptoTestKt | tr -d '\r'
fi
rm -rf "$WIN_TMP"
