$ErrorActionPreference = "Stop"

$Root = Split-Path -Parent $MyInvocation.MyCommand.Path
$Sdk = "D:\Android\sdk"
$Ndk = "$Sdk\ndk\28.2.13676358"
$CmakeBin = "$Sdk\cmake\3.31.6\bin\cmake.exe"
$Ninja = "$Sdk\cmake\3.31.6\bin\ninja.exe"
$Strip = "$Ndk\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-strip.exe"
$ReadElf = "$Ndk\toolchains\llvm\prebuilt\windows-x86_64\bin\llvm-readelf.exe"
$JavaHome = "C:\Program Files\Java\jdk-21.0.10"
$Javac = "$JavaHome\bin\javac.exe"
$D8 = "$Sdk\build-tools\36.1.0\d8.bat"
$AndroidJar = "$Sdk\platforms\android-36\android.jar"

$BuildRoot = Join-Path $Root "build"
$ModDir = Join-Path $Root "module"
$ZygiskDir = Join-Path $ModDir "zygisk"
$BinDir = Join-Path $ModDir "bin"
New-Item -ItemType Directory -Force -Path $BuildRoot, $ZygiskDir, $BinDir | Out-Null

# 1. Build privtool.dex
$ToolBuild = Join-Path $BuildRoot "privtool_cls"
if (Test-Path $ToolBuild) { Remove-Item -Recurse -Force $ToolBuild }
New-Item -ItemType Directory -Force -Path $ToolBuild | Out-Null
Write-Host "==> Compiling PrivTool.java -> privtool.dex"
& $Javac --release 17 -cp $AndroidJar -d $ToolBuild (Join-Path $Root "privtool\PrivTool.java")
if ($LASTEXITCODE -ne 0) { throw "javac failed for PrivTool.java" }
[string[]]$ClassFiles = @(Get-ChildItem -Recurse -Filter *.class $ToolBuild | ForEach-Object { $_.FullName })
$DexTmp = Join-Path $BuildRoot "privtool_dex"
if (Test-Path $DexTmp) { Remove-Item -Recurse -Force $DexTmp }
New-Item -ItemType Directory -Force -Path $DexTmp | Out-Null
& $D8 --min-api 31 --output $DexTmp $ClassFiles
if ($LASTEXITCODE -ne 0) { throw "d8 failed for PrivTool" }
Copy-Item (Join-Path $DexTmp "classes.dex") (Join-Path $BinDir "privtool.dex") -Force

# 2. Build native C++ binaries for arm64-v8a and armeabi-v7a
$Abis = @("arm64-v8a", "armeabi-v7a")
foreach ($Abi in $Abis) {
    Write-Host "==> Building native ABI: $Abi"
    $Out = Join-Path $BuildRoot $Abi
    & $CmakeBin -S $Root -B $Out -G Ninja `
        "-DCMAKE_MAKE_PROGRAM=$Ninja" `
        "-DCMAKE_TOOLCHAIN_FILE=$Ndk\build\cmake\android.toolchain.cmake" `
        "-DANDROID_ABI=$Abi" `
        "-DANDROID_PLATFORM=android-31" `
        "-DCMAKE_BUILD_TYPE=Release"
    if ($LASTEXITCODE -ne 0) { throw "CMake configure failed for $Abi" }

    & $CmakeBin --build $Out
    if ($LASTEXITCODE -ne 0) { throw "CMake build failed for $Abi" }

    $SoSrc = Join-Path $Out "libprivspace.so"
    $SoDst = Join-Path $ZygiskDir "$Abi.so"
    Copy-Item $SoSrc $SoDst -Force
    & $Strip --strip-all $SoDst

    $ElfHdr = & $ReadElf -l $SoDst | Out-String
    if ($ElfHdr -match "\bTLS\b") {
        throw "$Abi.so contains PT_TLS segment, unsafe for dlopen/Zygisk!"
    }
    if ($ElfHdr -notmatch "align\s+2\*\*14|0x4000") {
        Write-Warning "$Abi.so segment alignment check: verify 16KB alignment output"
    }

    if ($Abi -eq "arm64-v8a") {
        foreach ($BinName in @("privctl", "privwatch")) {
            $Src = Join-Path $Out $BinName
            $Dst = Join-Path $BinDir $BinName
            Copy-Item $Src $Dst -Force
            & $Strip --strip-all $Dst
        }
    }
}

# 3. Package KSU flashable zip cleanly with Unix modes & forward slashes
$DistDir = Join-Path $Root "dist"
New-Item -ItemType Directory -Force -Path $DistDir | Out-Null
$Version = ((Get-Content (Join-Path $ModDir "module.prop")) -match "^version=")[0] -replace "^version=", ""
$ZipOut = Join-Path $DistDir "PrivSpace-$Version.zip"
if (Test-Path $ZipOut) { Remove-Item -Force $ZipOut }

Write-Host "==> Packaging $ZipOut"
$PyScript = @"
import os, zipfile, time

mod_dir = r'''$ModDir'''
zip_out = r'''$ZipOut'''

exec_names = {'post-fs-data.sh', 'service.sh', 'action.sh', 'customize.sh', 'uninstall.sh', 'update-binary', 'privctl', 'privwatch'}

with zipfile.ZipFile(zip_out, 'w', compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
    for root, dirs, files in os.walk(mod_dir):
        dirs.sort()
        files.sort()
        for f in files:
            full = os.path.join(root, f)
            rel = os.path.relpath(full, mod_dir).replace(os.sep, '/')
            is_exec = (f in exec_names)
            mode = 0o755 if is_exec else 0o644
            zi = zipfile.ZipInfo(rel, date_time=(2026, 12, 14, 12, 0, 0))
            zi.external_attr = ((0o100000 | mode) << 16)
            data = open(full, 'rb').read()
            if rel.endswith('.sh') or f in {'module.prop', 'update-binary', 'updater-script'}:
                data = data.replace(b'\r\n', b'\n')
            zf.writestr(zi, data)
print('PACKAGED:', zip_out, os.path.getsize(zip_out))
"@
$PyScript | python -
if ($LASTEXITCODE -ne 0) { throw "Packaging zip failed" }
