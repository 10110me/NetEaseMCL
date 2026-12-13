param(
    [string]$ModelDirectory = 'D:/我的python项目/4399Cookies/4399ocr',
    [string]$RuntimeDirectory = 'C:/Users/dengqiqia/AppData/Roaming/Python/Python314/site-packages/onnxruntime'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$destination = Join-Path $PSScriptRoot 'dist/ocr'
New-Item -ItemType Directory -Path $destination -Force | Out-Null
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
foreach ($file in $files) { Copy-Item -LiteralPath $file.Source -Destination (Join-Path $destination $file.Name) -Force }
Copy-Item -LiteralPath (Join-Path $RuntimeDirectory 'LICENSE'),(Join-Path $RuntimeDirectory 'ThirdPartyNotices.txt') -Destination $destination -Force
Write-Output '已准备原生 OCR：4399 模型 + ONNX Runtime 1.32.0 x64，运行时不需要 Python。'
