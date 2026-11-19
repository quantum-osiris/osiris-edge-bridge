#!/usr/bin/env bash
# Compile every app source against android.jar (same classpath as build_apk.ps1). Builds no APK.
set -euo pipefail
HERE="$(cd "$(dirname "$0")/.." && pwd)"
AS="/mnt/c/Program Files/Android/Android Studio"
U="$(cmd.exe /c 'echo %USERNAME%' 2>/dev/null | tr -d '\r')"
SDK="/mnt/c/Users/$U/AppData/Local/Android/Sdk"
WIN_TMP="/mnt/c/Users/$U/AppData/Local/Temp/osiris-edge-bridge-compile"
rm -rf "$WIN_TMP" && mkdir -p "$WIN_TMP/src" "$WIN_TMP/out"
cp "$HERE"/app/src/main/java/com/osiris/edge/bridge/*.kt "$WIN_TMP/src/"
KD="$(wslpath -w "$AS/plugins/Kotlin/kotlinc")"
CP="$(wslpath -w "$SDK/platforms/android-37.0/android.jar");$KD\\lib\\kotlin-stdlib.jar;$KD\\lib\\kotlinx-coroutines-core-jvm.jar;$KD\\lib\\annotations-13.0.jar"
printf '@echo off\r\nset "JAVA_HOME=%s"\r\ncall "%s\\bin\\kotlinc.bat" -classpath "%s" -jvm-target 17 -d out src\r\n' "$(wslpath -w "$AS/jbr")" "$KD" "$CP" > "$WIN_TMP/build.bat"
LOG="$(cd "$WIN_TMP" && cmd.exe /c build.bat 2>&1 | tr -d '\r')"
echo "$LOG" | grep -E "error:|warning:" || true
N=$(find "$WIN_TMP/out" -name "*.class" | wc -l)
rm -rf "$WIN_TMP"
if echo "$LOG" | grep -q "error:"; then echo "COMPILE FAILED"; exit 1; fi
echo "compiled OK ($N classes)"
