param(
    [string]$WorkDir = "C:\Users\there\.gemini\antigravity-cli\brain\5b58477d-d07e-40bf-b3dd-d6cfc77a6431\scratch\sdk-apk"
)

$ErrorActionPreference = "Stop"

$ProjectRoot = "C:\Users\there\osiris-edge-bridge"
$SdkDir      = "C:\Users\there\AppData\Local\Android\Sdk"
$BuildTools  = "$SdkDir\build-tools\36.0.0"
$AndroidJar  = "$SdkDir\platforms\android-37.0\android.jar"
$JbrHome     = "C:\Program Files\Android\Android Studio\jbr"
$KotlincDir  = "C:\Program Files\Android\Android Studio\plugins\Kotlin\kotlinc"

$env:JAVA_HOME = $JbrHome
$env:PATH      = "$JbrHome\bin;$BuildTools;$env:PATH"

$OutDir      = $WorkDir
$ClassesDir  = "$OutDir\classes"
$DexDir      = "$OutDir\dex"
$GenJavaDir  = "$OutDir\gen"
$DistDir     = "$ProjectRoot\dist"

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
    --target-sdk-version 36 `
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
$KeystorePath = "$OutDir\..\osiris-edge-debug.keystore"
if (-not (Test-Path $KeystorePath)) {
    & "$JbrHome\bin\keytool.exe" -genkeypair `
        -keystore $KeystorePath `
        -storepass android `
        -keypass android `
        -alias androiddebugkey `
        -keyalg RSA `
        -keysize 2048 `
        -validity 10000 `
        -dname "CN=OSIRIS Edge Debug,O=OSIRIS,C=US" | Out-Null
}

$ScratchFinalApk = "$OutDir\osiris-edge-bridge.apk"
$ErrorActionPreference = "Continue"
& "$BuildTools\apksigner.bat" sign `
    --ks $KeystorePath `
    --ks-pass pass:android `
    --key-pass pass:android `
    --out $ScratchFinalApk `
    $AlignedApk 2>$null

Copy-Item -Force $ScratchFinalApk "$DistDir\osiris-edge-bridge.apk" -ErrorAction SilentlyContinue
& "$BuildTools\apksigner.bat" verify --verbose $ScratchFinalApk 2>$null | Select-Object -First 6
Write-Host "[+] Built signed APK: $ScratchFinalApk"
