param(
    [string]$Toolchain = 'D:/MSYS2/mingw64',
    [switch]$Debug,
    [switch]$SkipTests
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$projectRoot = $PSScriptRoot
$compiler = Join-Path $Toolchain 'bin/g++.exe'
$windres = Join-Path $Toolchain 'bin/windres.exe'
if (-not (Test-Path -LiteralPath $compiler)) { throw "未找到 C++ 编译器：$compiler" }
$buildRoot = Join-Path $projectRoot 'build'
$distRoot = Join-Path $projectRoot 'dist'
New-Item -ItemType Directory -Path $buildRoot,$distRoot -Force | Out-Null
$oldPath = $env:PATH
$oldTemp = $env:TEMP
$oldTmp = $env:TMP
try {
    $env:PATH = (Join-Path $Toolchain 'bin') + ';' + $oldPath
    $env:TEMP = 'D:/MSYS2/tmp'
    $env:TMP = 'D:/MSYS2/tmp'
    Push-Location -LiteralPath $projectRoot
    try {
        & $compiler --version | Select-Object -First 1
        & $windres '-i' 'app.rc' '-o' 'build/app.res.o' '--codepage=65001'
        if ($LASTEXITCODE -ne 0) { throw '编译资源失败' }
        $flags = @('-std=c++17','-Wall','-Wextra','-Wpedantic','-Wconversion',
            '-DUNICODE','-D_UNICODE','-D_WIN32_WINNT=0x0A00','-Isrc','-Ithird_party')
        if ($Debug) { $flags += @('-O0','-g3') } else { $flags += @('-O2','-DNDEBUG') }
        $sources = @('src/main.cpp','src/protocol.cpp','src/auth4399.cpp','src/proxy.cpp','src/system_integration.cpp','build/app.res.o')
        $libs = @('-lssl','-lcrypto','-lz','-lwinpthread',
            '-lwinhttp','-lbcrypt','-lcrypt32','-ldnsapi','-lws2_32','-lgdi32','-lgdiplus',
            '-lole32','-luuid','-lcomctl32','-lcomdlg32','-lshell32','-ladvapi32','-luser32')
        $command = $flags + @('-static','-static-libgcc','-static-libstdc++','-municode','-mwindows') + $sources + @('-o','dist/nova_login.exe') + $libs
        $command | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $buildRoot 'compile-command.json') -Encoding utf8
        Set-Content -LiteralPath (Join-Path $buildRoot 'build.log') -Value ('Build started: ' + [DateTime]::Now.ToString('o'))
        & $compiler @command 2>&1 | Tee-Object -FilePath (Join-Path $buildRoot 'build.log') -Append
        if ($LASTEXITCODE -ne 0) { throw 'C++ 构建失败，见 build/build.log' }
        if (-not $SkipTests) {
            $testCommand = $flags + @('-static','-static-libgcc','-static-libstdc++',
                'tests/protocol_tests.cpp','src/protocol.cpp','-o','build/protocol_tests.exe') + $libs
            & $compiler @testCommand
            if ($LASTEXITCODE -ne 0) { throw '协议测试构建失败' }
            & (Join-Path $buildRoot 'protocol_tests.exe')
            if ($LASTEXITCODE -ne 0) { throw '协议测试未通过' }
            $systemTests = $flags + @('-static','-static-libgcc','-static-libstdc++',
                'tests/system_integration_tests.cpp','-o','build/system_integration_tests.exe') + $libs
            & $compiler @systemTests
            if ($LASTEXITCODE -ne 0) { throw '系统集成纯函数测试构建失败' }
            & (Join-Path $buildRoot 'system_integration_tests.exe')
            if ($LASTEXITCODE -ne 0) { throw '系统集成纯函数测试未通过' }
        }
        Get-FileHash -LiteralPath (Join-Path $distRoot 'nova_login.exe') -Algorithm SHA256
    } finally { Pop-Location }
} finally { $env:PATH = $oldPath; $env:TEMP = $oldTemp; $env:TMP = $oldTmp }
