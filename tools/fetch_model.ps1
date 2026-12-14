$ErrorActionPreference = "Stop"

$ModelDir = Join-Path $PSScriptRoot "..\models"
$OutPath  = Join-Path $ModelDir "yolov8n.onnx"
$TmpPath  = "$OutPath.tmp"
$ExpectedSha256 = "b0ada942ffcbc3be0efac651d60fc15ed7cb9ec56554525fccc3b95aa906460c"
$Url = "https://huggingface.co/undeadrewrite/tessera-models/resolve/main/yolov8n.onnx"

if (-not (Test-Path $ModelDir)) {
    New-Item -ItemType Directory -Path $ModelDir | Out-Null
}

if (Test-Path $OutPath) {
    $existingHash = (Get-FileHash -Path $OutPath -Algorithm SHA256).Hash.ToLower()
    if ($existingHash -eq $ExpectedSha256) {
        Write-Host "yolov8n.onnx already present and SHA-256 verified: $OutPath"
        exit 0
    }
}

Write-Host "Downloading Ultralytics yolov8n.onnx (~12.85 MB)..."
try {
    if (Test-Path $TmpPath) {
        Remove-Item -Force $TmpPath
    }
    curl.exe -fL --retry 3 -o $TmpPath $Url
    if ($LASTEXITCODE -ne 0) {
        throw "curl.exe failed with exit code $LASTEXITCODE"
    }

    $actualHash = (Get-FileHash -Path $TmpPath -Algorithm SHA256).Hash.ToLower()
    if ($actualHash -ne $ExpectedSha256) {
        throw "SHA-256 mismatch! Expected $ExpectedSha256, got $actualHash"
    }

    Move-Item -Force $TmpPath $OutPath
    Write-Host "Downloaded and verified yolov8n.onnx ($actualHash) -> $OutPath"
} finally {
    if (Test-Path $TmpPath) {
        Remove-Item -Force $TmpPath
    }
}
