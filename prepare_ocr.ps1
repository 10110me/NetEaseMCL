param(
    [string]$ModelDirectory = $env:NOVA_OCR_MODEL_DIRECTORY,
    [string]$RuntimeDirectory = $env:NOVA_ONNXRUNTIME_DIRECTORY
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
foreach ($inputDirectory in @(
    @{ Name='ModelDirectory'; Value=$ModelDirectory; Environment='NOVA_OCR_MODEL_DIRECTORY' },
    @{ Name='RuntimeDirectory'; Value=$RuntimeDirectory; Environment='NOVA_ONNXRUNTIME_DIRECTORY' }
)) {
    if ([string]::IsNullOrWhiteSpace($inputDirectory.Value)) {
        throw ('请通过 -{0} 或环境变量 {1} 指定构建资源目录；详见 SOURCE_ONLY.md。' -f $inputDirectory.Name,$inputDirectory.Environment)
    }
    if (-not (Test-Path -LiteralPath $inputDirectory.Value -PathType Container)) {
        throw ('构建资源目录不存在：{0}。请检查 -{1}。' -f $inputDirectory.Value,$inputDirectory.Name)
    }
}
$destination = Join-Path $PSScriptRoot 'dist/ocr'
$files = @(
    @{ Source = (Join-Path $ModelDirectory '4399ocr.onnx'); Name = '4399ocr.onnx'; Hash = 'F6154ACA658E0A94C585E90CD83E0D44BBBD50F8AF652F7B4E4EA3E830474317' },
    @{ Source = (Join-Path $ModelDirectory '4399ocr.json'); Name = '4399ocr.json'; Hash = '0568332B1CBD2D851A26ABCA2F612F1CA3137B224FBB3AB63F3152C813ACCA07' },
    @{ Source = (Join-Path $RuntimeDirectory 'capi/onnxruntime.dll'); Name = 'onnxruntime.dll'; Hash = 'F529520505E46BA357E8042BB690F30135B2DF01F5FF674B8D069F8201E091E9' },
    @{ Source = (Join-Path $RuntimeDirectory 'capi/onnxruntime_providers_shared.dll'); Name = 'onnxruntime_providers_shared.dll'; Hash = 'A3C19EF4C526F9D5F9275A6598ECAC810189863C8503964FFAF2692C3BE207C1' }
)
# Verify all pinned inputs before copying any file. This is packaging only;
# Python is not launched and is not a dependency of the resulting program.
foreach ($file in $files) {
    if (-not (Test-Path -LiteralPath $file.Source -PathType Leaf)) { throw ('缺少 OCR 文件：' + $file.Source) }
    if ((Get-FileHash -LiteralPath $file.Source -Algorithm SHA256).Hash -ne $file.Hash) {
        throw ('OCR 文件版本或内容与锁定版本不同：' + $file.Source)
    }
}
$notices = @('LICENSE','ThirdPartyNotices.txt') | ForEach-Object { Join-Path $RuntimeDirectory $_ }
foreach ($notice in $notices) {
    if (-not (Test-Path -LiteralPath $notice -PathType Leaf)) { throw ('缺少 ONNX Runtime 许可文件：' + $notice) }
}
New-Item -ItemType Directory -Path $destination -Force | Out-Null
foreach ($file in $files) { Copy-Item -LiteralPath $file.Source -Destination (Join-Path $destination $file.Name) -Force }
Copy-Item -LiteralPath $notices -Destination $destination -Force
Write-Output '已准备原生 OCR：4399 模型 + ONNX Runtime 1.32.0 x64，运行时不需要 Python。'
