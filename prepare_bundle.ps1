param(
    [string]$OcrDirectory = (Join-Path $PSScriptRoot 'dist/ocr'),
    [string]$CrtDirectory = 'C:/Program Files (x86)/Microsoft Visual Studio/18/BuildTools/VC/Redist/MSVC/14.51.36231/x64/Microsoft.VC145.CRT',
    [string]$RedistNotice = 'C:/Program Files (x86)/Microsoft Visual Studio/18/BuildTools/Licenses/2052/Redist.txt',
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'build'),
    [string]$StagingDirectory = 'D:/MSYS2/tmp/nova-login-payload'
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$inputs = @(
    @{ Id=201; Name='4399ocr.onnx'; Source=(Join-Path $OcrDirectory '4399ocr.onnx'); Hash='F6154ACA658E0A94C585E90CD83E0D44BBBD50F8AF652F7B4E4EA3E830474317' },
    @{ Id=202; Name='4399ocr.json'; Source=(Join-Path $OcrDirectory '4399ocr.json'); Hash='0568332B1CBD2D851A26ABCA2F612F1CA3137B224FBB3AB63F3152C813ACCA07' },
    @{ Id=203; Name='onnxruntime.dll'; Source=(Join-Path $OcrDirectory 'onnxruntime.dll'); Hash='F529520505E46BA357E8042BB690F30135B2DF01F5FF674B8D069F8201E091E9' },
    @{ Id=204; Name='onnxruntime_providers_shared.dll'; Source=(Join-Path $OcrDirectory 'onnxruntime_providers_shared.dll'); Hash='A3C19EF4C526F9D5F9275A6598ECAC810189863C8503964FFAF2692C3BE207C1' },
    @{ Id=205; Name='vcruntime140.dll'; Source=(Join-Path $CrtDirectory 'vcruntime140.dll'); Hash='D1F4225DF2CD877DBF130D5668A021DCE3F94118455FF5EC952061C30AFC9CE7' },
    @{ Id=206; Name='vcruntime140_1.dll'; Source=(Join-Path $CrtDirectory 'vcruntime140_1.dll'); Hash='A7146C08F89FE5B04541AB507CDB59FF7B44534D4BA3C668A426C6450A03434E' },
    @{ Id=207; Name='msvcp140.dll'; Source=(Join-Path $CrtDirectory 'msvcp140.dll'); Hash='7C26614E1D733892C2DEAC7E245CE115504B1D80592DD0A01B08E3E5A55F89CA' },
    @{ Id=208; Name='msvcp140_1.dll'; Source=(Join-Path $CrtDirectory 'msvcp140_1.dll'); Hash='206C931BF90FDAD8816DE3B5E2EF80B2BCAA9406C89ECC05FE6FDDFFE251E982' },
    @{ Id=209; Name='ONNX-LICENSE.txt'; Source=(Join-Path $OcrDirectory 'LICENSE'); Hash='' },
    @{ Id=210; Name='ONNX-ThirdPartyNotices.txt'; Source=(Join-Path $OcrDirectory 'ThirdPartyNotices.txt'); Hash='' },
    @{ Id=211; Name='nlohmann-LICENSE.MIT'; Source=(Join-Path $PSScriptRoot 'third_party/nlohmann-LICENSE.MIT'); Hash='' },
    @{ Id=212; Name='OpenSSL-LICENSE.txt'; Source=(Join-Path $PSScriptRoot 'third_party/OpenSSL-LICENSE.txt'); Hash='' },
    @{ Id=213; Name='PROJECT-LICENSE.txt'; Source=(Join-Path $PSScriptRoot 'LICENSE'); Hash='' },
    @{ Id=214; Name='MSVC-Redist.txt'; Source=$RedistNotice; Hash='' }
)
# Validate all pinned build inputs before generating any resource output.
$items = foreach ($item in $inputs) {
    if (-not (Test-Path -LiteralPath $item.Source -PathType Leaf)) { throw ('缺少打包资源：' + $item.Source) }
    $file = Get-Item -LiteralPath $item.Source
    $digest = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash
    if ($item.Hash -and $digest -cne $item.Hash) { throw ('打包资源与锁定 SHA256 不同：' + $item.Source) }
    [pscustomobject]@{ Id=$item.Id; Name=$item.Name; Source=$file.FullName.Replace('\','/'); Hash=$digest.ToLowerInvariant(); Size=$file.Length }
}
$identity = ($items | ForEach-Object { '{0}:{1}:{2}:{3}' -f $_.Id,$_.Name,$_.Hash,$_.Size }) -join [char]10
$hasher = [System.Security.Cryptography.SHA256]::Create()
try { $bundleId = ([BitConverter]::ToString($hasher.ComputeHash([Text.Encoding]::UTF8.GetBytes($identity)))).Replace('-','').ToLowerInvariant().Substring(0,24) }
finally { $hasher.Dispose() }
$header = [Collections.Generic.List[string]]::new()
$header.Add('#pragma once')
$header.Add('#include <cstddef>')
$header.Add('namespace nova::embedded {')
$header.Add('struct Resource { unsigned int id; const char* filename; const char* sha256; std::size_t size; };')
foreach ($index in 0..1) {
    $item = $items[$index]
    $name = @('model','configuration')[$index]
    $header.Add(('inline constexpr Resource {0}{{{1},"{2}","{3}",{4}}};' -f $name,$item.Id,$item.Name,$item.Hash,$item.Size))
}
$header.Add('inline constexpr Resource runtime_files[] = {')
foreach ($item in $items[2..($items.Count-1)]) { $header.Add(('    {{{0},"{1}","{2}",{3}}},' -f $item.Id,$item.Name,$item.Hash,$item.Size)) }
$header.Add('};')
$header.Add(('inline constexpr char bundle_id[] = "{0}";' -f $bundleId))
$header.Add('}')
# GNU windres cannot open Unicode resource filenames on this toolchain. Stage
# verified public payloads under an ASCII-only path; never stage account data.
$stage = Join-Path $StagingDirectory $bundleId
if ($stage -match '[^\x20-\x7e]') { throw 'windres 暂存目录必须使用 ASCII 路径' }
New-Item -ItemType Directory -Path $stage -Force | Out-Null
$resources = [Collections.Generic.List[string]]::new()
$resources.Add('#include <windows.h>')
foreach ($item in $items) {
    $staged = Join-Path $stage $item.Name
    Copy-Item -LiteralPath $item.Source -Destination $staged -Force
    if ((Get-FileHash -LiteralPath $staged -Algorithm SHA256).Hash.ToLowerInvariant() -cne $item.Hash) { throw '暂存资源校验失败' }
    $resources.Add(('{0} RCDATA "{1}"' -f $item.Id,$staged.Replace('\','/')))
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllLines((Join-Path $OutputDirectory 'embedded_manifest.hpp'), $header, $utf8)
[IO.File]::WriteAllLines((Join-Path $OutputDirectory 'embedded_payload.rc'), $resources, $utf8)
@{ bundle_id=$bundleId; resources=$items } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'embedded_payload.json') -Encoding utf8
Write-Output ('已准备内置资源：{0}，共 {1} 项。' -f $bundleId,$items.Count)
