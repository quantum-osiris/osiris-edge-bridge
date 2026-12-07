param(
    # Build output. Wiped at the start of every build, so it must never hold the signing key.
    [string]$WorkDir = "$env:TEMP\osiris-edge-bridge-build",
    # The key that signed the installed app. Android refuses an update signed by any other key, and the
    # only way round that is an uninstall, which deletes trusted_keys.json and the ledger.
    [Parameter(Mandatory = $true)][string]$KeystorePath,
    # Certificate SHA-256 of the installed app (adb shell pm path + apksigner verify --print-certs).
    [string]$ExpectedCertSha256 = "94b33f7cb98c709205b4ae5a86a7bf8d10e09f57377f528e40efadf1a8152f5a"
)

$ErrorActionPreference = "Stop"

$ProjectRoot = $PSScriptRoot
$SdkDir      = @($env:ANDROID_SDK_ROOT, $env:ANDROID_HOME, "$env:LOCALAPPDATA\Android\Sdk") |
    Where-Object { $_ -and (Test-Path $_) } | Select-Object -First 1
if (-not $SdkDir) { throw "Android SDK not found. Set ANDROID_SDK_ROOT or install Android SDK under $env:LOCALAPPDATA\Android\Sdk." }
$BuildTools  = Get-ChildItem "$SdkDir\build-tools" -Directory -ErrorAction SilentlyContinue |
    Sort-Object Name -Descending | Select-Object -First 1 -ExpandProperty FullName
if (-not $BuildTools) { throw "No Android build-tools found under $SdkDir\build-tools." }
$AndroidJar  = Get-ChildItem "$SdkDir\platforms\android-*\android.jar" -File -ErrorAction SilentlyContinue |
    Sort-Object FullName -Descending | Select-Object -First 1 -ExpandProperty FullName
if (-not $AndroidJar) { throw "No android.jar found under $SdkDir\platforms." }
$JbrHome     = "C:\Program Files\Android\Android Studio\jbr"
$KotlincDir  = "C:\Program Files\Android\Android Studio\plugins\Kotlin\kotlinc"

$env:JAVA_HOME = $JbrHome
$env:PATH      = "$JbrHome\bin;$BuildTools;$env:PATH"

$OutDir      = $WorkDir
$ClassesDir  = "$OutDir\classes"
$DexDir      = "$OutDir\dex"
$GenJavaDir  = "$OutDir\gen"
$DistDir     = "$ProjectRoot\dist"

if (-not (Test-Path $KeystorePath)) { throw "Keystore not found: $KeystorePath. Refusing to create a new signing key." }
$KeystorePath = (Resolve-Path $KeystorePath).Path
if ($KeystorePath.StartsWith([System.IO.Path]::GetFullPath($OutDir))) { throw "The keystore is inside WorkDir, which this script deletes." }
if (Test-Path $OutDir) { Remove-Item -Recurse -Force $OutDir }
[System.IO.Directory]::CreateDirectory($ClassesDir) | Out-Null
[System.IO.Directory]::CreateDirectory($DexDir) | Out-Null
[System.IO.Directory]::CreateDirectory($GenJavaDir) | Out-Null

$ManifestPath = "$ProjectRoot\app\src\main\AndroidManifest.xml"
$ResDir       = "$ProjectRoot\app\src\main\res"

Write-Host "[1/5] Linking Android resources & manifest with aapt2..."
$CompiledResZip = "$OutDir\compiled_res.zip"
& "$BuildTools\aapt2.exe" compile --dir $ResDir -o $CompiledResZip
$UnalignedApk = "$OutDir\unaligned.apk"
& "$BuildTools\aapt2.exe" link `
    -o $UnalignedApk `
    -I $AndroidJar `
    --manifest $ManifestPath `
    --java $GenJavaDir `
    --min-sdk-version 26 `
    --target-sdk-version 37 `
    $CompiledResZip

Write-Host "[2/5] Compiling Kotlin sources with kotlinc..."
$KotlinStdlib     = "$KotlincDir\lib\kotlin-stdlib.jar"
$KotlinStdlibJdk8 = "$KotlincDir\lib\kotlin-stdlib-jdk8.jar"
$CoroutinesCore   = "$KotlincDir\lib\kotlinx-coroutines-core-jvm.jar"
$AnnotationsJar   = "$KotlincDir\lib\annotations-13.0.jar"
$Classpath        = "$AndroidJar;$KotlinStdlib;$KotlinStdlibJdk8;$CoroutinesCore;$AnnotationsJar"

[string[]]$KtFiles   = @(Get-ChildItem -Path "$ProjectRoot\app\src\main\java" -Recurse -Filter *.kt | ForEach-Object { $_.FullName })
[string[]]$JavaFiles = @(Get-ChildItem -Path $GenJavaDir -Recurse -Filter *.java | ForEach-Object { $_.FullName })
[string[]]$AllSrc    = $KtFiles + $JavaFiles

& "$KotlincDir\bin\kotlinc.bat" `
    -classpath $Classpath `
    -jvm-target 17 `
    -d $ClassesDir `
    $AllSrc

if ($JavaFiles.Count -gt 0) {
    & "$JbrHome\bin\javac.exe" --release 17 -cp "$AndroidJar;$ClassesDir" -d $ClassesDir $JavaFiles
}

Write-Host "[3/5] Dexing bytecode + Kotlin/Coroutines runtime with d8..."
$ClassJar = "$OutDir\app-classes.jar"
& "$JbrHome\bin\jar.exe" cf $ClassJar -C $ClassesDir .

$D8Args = @(
    "-cp", "`"$BuildTools\lib\d8.jar`"",
    "com.android.tools.r8.D8",
    "--min-api", "26",
    "--lib", "`"$AndroidJar`"",
    "--output", "`"$DexDir`"",
    "`"$ClassJar`"",
    "`"$KotlinStdlib`"",
    "`"$KotlinStdlibJdk8`"",
    "`"$CoroutinesCore`"",
    "`"$AnnotationsJar`""
)
$D8Proc = Start-Process -FilePath "$JbrHome\bin\java.exe" `
    -ArgumentList $D8Args `
    -RedirectStandardOutput "$OutDir\d8.out.log" `
    -RedirectStandardError "$OutDir\d8.err.log" `
    -NoNewWindow -PassThru -Wait
if ($D8Proc.ExitCode -ne 0 -or -not (Test-Path "$DexDir\classes.dex")) {
    throw "d8 failed with exit code $($D8Proc.ExitCode)"
}

Write-Host "[4/5] Packaging classes.dex & zipaligning APK..."
Push-Location $DexDir
[string[]]$DexFiles = @(Get-ChildItem -Filter "classes*.dex" | ForEach-Object { $_.Name })
& "$JbrHome\bin\jar.exe" uf $UnalignedApk $DexFiles
Pop-Location

$AlignedApk = "$OutDir\aligned.apk"
& "$BuildTools\zipalign.exe" -f -p 4 $UnalignedApk $AlignedApk

Write-Host "[5/5] Signing APK with apksigner..."
$ScratchFinalApk = "$OutDir\osiris-edge-bridge.apk"
$ErrorActionPreference = "Continue"
& "$BuildTools\apksigner.bat" sign `
    --ks $KeystorePath `
    --ks-pass pass:android `
    --key-pass pass:android `
    --out $ScratchFinalApk `
    $AlignedApk 2>$null

$Certs = & "$BuildTools\apksigner.bat" verify --print-certs $ScratchFinalApk 2>$null | Out-String
if ($Certs -notmatch "SHA-256 digest: $ExpectedCertSha256") {
    throw "Built APK is not signed with the installed app's certificate ($ExpectedCertSha256); not copying it to dist."
}
[System.IO.Directory]::CreateDirectory($DistDir) | Out-Null
Copy-Item -Force $ScratchFinalApk "$DistDir\osiris-edge-bridge.apk"
& "$BuildTools\apksigner.bat" verify --verbose $ScratchFinalApk 2>$null | Select-Object -First 6
Write-Host "[+] Built signed APK: $ScratchFinalApk"
