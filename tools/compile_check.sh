#!/usr/bin/env bash
# Compile every app source against android.jar (SDK 37 preferred) on native Linux (CI) or WSL2.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"

if command -v kotlinc >/dev/null 2>&1 && [ -n "${ANDROID_HOME:-}" ]; then
  AJAR="$(ls -1d "$ANDROID_HOME"/platforms/android-37*/android.jar "$ANDROID_HOME"/platforms/android-36*/android.jar 2>/dev/null | head -n 1 || true)"
  COROUTINES_JAR="${KOTLINX_COROUTINES_JAR:-}"
  if [ -n "$AJAR" ] && [ -n "$COROUTINES_JAR" ] && [ -f "$COROUTINES_JAR" ]; then
    TMP_DIR="$(mktemp -d)"
    trap 'rm -rf "$TMP_DIR"' EXIT
    kotlinc -classpath "$AJAR:$COROUTINES_JAR" -jvm-target 17 -d "$TMP_DIR/out"       "$HERE"/app/src/main/java/com/osiris/edge/bridge/*.kt
    N=$(find "$TMP_DIR/out" -name "*.class" | wc -l)
    echo "compiled OK ($N classes)"
    exit 0
  fi
fi

AS="/mnt/c/Program Files/Android/Android Studio"
RAW_LOCAL="$(cd /mnt/c && cmd.exe /c echo %LOCALAPPDATA% 2>/dev/null | tail -n 1 | tr -d '\r')"
LOCAL_APP="$(wslpath "$RAW_LOCAL")"
SDK="$LOCAL_APP/Android/Sdk"
WIN_TMP="$LOCAL_APP/Temp/osiris-edge-bridge-compile"
rm -rf "$WIN_TMP" && mkdir -p "$WIN_TMP/src" "$WIN_TMP/out"
cp "$HERE"/app/src/main/java/com/osiris/edge/bridge/*.kt "$WIN_TMP/src/"
KD="$(wslpath -w "$AS/plugins/Kotlin/kotlinc")"
CP="$(wslpath -w "$SDK/platforms/android-37.0/android.jar");$KD\\lib\\kotlin-stdlib.jar;$KD\\lib\\kotlinx-coroutines-core-jvm.jar;$KD\\lib\\annotations-13.0.jar"
FILES=$(cd "$HERE/app/src/main/java/com/osiris/edge/bridge" && ls *.kt | sed 's/^/src\\/' | tr '\n' ' ')
printf '@echo off\r\ncd /d "%%~dp0"\r\nset "JAVA_HOME=%s"\r\ncall "%s\\bin\\kotlinc.bat" -classpath "%s" -jvm-target 17 -d out %s\r\n' "$(wslpath -w "$AS/jbr")" "$KD" "$CP" "$FILES" > "$WIN_TMP/build.bat"
W="$(wslpath -w "$WIN_TMP")"
LOG="$(cd /mnt/c && cmd.exe /c "$W\\build.bat" 2>&1 | tr -d '\r')"
echo "$LOG" | grep -E "error:|warning:" || true
N=$(find "$WIN_TMP/out" -name "*.class" | wc -l)
rm -rf "$WIN_TMP"
if echo "$LOG" | grep -q "error:"; then echo "COMPILE FAILED"; exit 1; fi
echo "compiled OK ($N classes)"
