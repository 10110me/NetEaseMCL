param(
    [string]$Toolchain = 'D:/MSYS2/mingw64',
    [hashtable]$BundleOptions = @{},
    [string]$TemporaryDirectory = 'D:/MSYS2/tmp',
    [string]$IntegrationPython = 'C:/Python314/python.exe',
    [switch]$Debug,
    [switch]$SkipTests,
    [switch]$IntegrationTests,
    [switch]$UiSmoke
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$projectRoot = $PSScriptRoot
$compiler = Join-Path $Toolchain 'bin/g++.exe'
$windres = Join-Path $Toolchain 'bin/windres.exe'
if (-not (Test-Path -LiteralPath $compiler)) { throw "未找到 C++ 编译器：$compiler" }
if ($BundleOptions.ContainsKey('OutputDirectory')) { throw '内置资源输出目录由构建脚本管理' }
$buildRoot = Join-Path $projectRoot 'build'
$distRoot = Join-Path $projectRoot 'dist'
New-Item -ItemType Directory -Path $buildRoot,$distRoot -Force | Out-Null
$oldPath = $env:PATH
$oldTemp = $env:TEMP
$oldTmp = $env:TMP
try {
    $env:PATH = (Join-Path $Toolchain 'bin') + ';' + $oldPath
    New-Item -ItemType Directory -Path $TemporaryDirectory -Force | Out-Null
    $env:TEMP = $TemporaryDirectory
    $env:TMP = $TemporaryDirectory
    Push-Location -LiteralPath $projectRoot
    try {
        & $compiler --version | Select-Object -First 1
        $resource = 'app.rc'
        $output = 'dist/nova_login_single.exe'
        if ($UiSmoke) {
            (Get-Content -LiteralPath 'app.manifest' -Raw).Replace('requireAdministrator','asInvoker') | Set-Content -LiteralPath 'build/smoke.manifest' -Encoding utf8
            (Get-Content -LiteralPath 'app.rc' -Raw).Replace('app.manifest','build/smoke.manifest') | Set-Content -LiteralPath 'build/smoke.rc' -Encoding utf8
            $resource = 'build/smoke.rc'
            $output = 'build/ui-smoke/nova_login_ui_smoke.exe'
            New-Item -ItemType Directory -Path 'build/ui-smoke' -Force | Out-Null
        }
        & (Join-Path $projectRoot 'prepare_bundle.ps1') -OutputDirectory $buildRoot @BundleOptions
        & $windres '-i' 'build/embedded_payload.rc' '-o' 'build/bundled.res.o' '--codepage=65001'
        if ($LASTEXITCODE -ne 0) { throw '编译内置资源失败' }
        & $windres '-i' $resource '-o' 'build/app.res.o' '--codepage=65001'
        if ($LASTEXITCODE -ne 0) { throw '编译资源失败' }
        $flags = @('-std=c++17','-Wall','-Wextra','-Wpedantic','-Wconversion',
            '-DUNICODE','-D_UNICODE','-D_WIN32_WINNT=0x0A00','-Isrc','-Ithird_party','-Ibuild')
        if ($Debug) { $flags += @('-O0','-g3') } else { $flags += @('-O2','-DNDEBUG') }
        if ($UiSmoke) { $flags += '-DNOVA_UI_SMOKE' }
        $sources = @('src/main.cpp','src/ui_dialogs.cpp','src/account_store.cpp','src/bundled_assets.cpp','src/captcha_ocr.cpp','src/login_flow.cpp','src/sdk_verification.cpp','src/protocol.cpp','src/auth4399.cpp','src/proxy.cpp','src/system_integration.cpp','build/app.res.o','build/bundled.res.o')
        $libs = @('-lssl','-lcrypto','-lz','-lwinpthread',
            '-lwinhttp','-lbcrypt','-lcrypt32','-ldnsapi','-lws2_32','-lgdi32','-lgdiplus',
            '-lole32','-luuid','-lcomctl32','-lcomdlg32','-lshell32','-ladvapi32','-luser32')
        $command = $flags + @('-static','-static-libgcc','-static-libstdc++','-municode','-mwindows') + $sources + @('-o',$output) + $libs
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
            foreach ($target in @('account_store','login_flow','captcha_ocr','sdk_verification','bundled_assets')) {
                $extraSources = switch ($target) {
                    'account_store' { @('src/account_store.cpp') }
                    'login_flow' { @('src/login_flow.cpp','src/auth4399.cpp','src/sdk_verification.cpp') }
                    'captcha_ocr' { @('src/captcha_ocr.cpp','src/bundled_assets.cpp','build/bundled.res.o') }
                    'sdk_verification' { @('src/sdk_verification.cpp') }
                    'bundled_assets' { @('src/bundled_assets.cpp','build/bundled.res.o') }
                }
                $testArgs = $flags + @('-static','-static-libgcc','-static-libstdc++',('tests/'+$target+'_tests.cpp')) + $extraSources + @('-o',('build/'+$target+'_tests.exe')) + $libs
                & $compiler @testArgs
                if ($LASTEXITCODE -ne 0) { throw ($target + ' 测试构建失败') }
                & (Join-Path $buildRoot ($target+'_tests.exe'))
                if ($LASTEXITCODE -ne 0) { throw ($target + ' 测试未通过') }
            }
            if ($IntegrationTests) {
                $proxyTests = $flags + @('-static','-static-libgcc','-static-libstdc++',
                    'tests/proxy_integration.cpp','src/proxy.cpp','src/protocol.cpp',
                    '-o','build/proxy_integration.exe') + $libs
                & $compiler @proxyTests
                if ($LASTEXITCODE -ne 0) { throw '代理集成测试构建失败' }
                & $IntegrationPython -u tests/run_proxy_integration.py
                if ($LASTEXITCODE -ne 0) { throw '代理集成测试未通过' }
            }
        }
        if (-not $Debug) {
            & (Join-Path $Toolchain 'bin/strip.exe') '--strip-unneeded' $output
            if ($LASTEXITCODE -ne 0) { throw '移除调试符号失败' }
        }
        Get-FileHash -LiteralPath (Join-Path $projectRoot $output) -Algorithm SHA256
    } finally { Pop-Location }
} finally { $env:PATH = $oldPath; $env:TEMP = $oldTemp; $env:TMP = $oldTmp }
