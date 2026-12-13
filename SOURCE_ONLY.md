# 源码发布与构建输入

本仓库发布源码、测试（含八张无凭据的验证码图片样本）、构建脚本及许可文档。EXE、DLL、模型权重、资源暂存、build/dist/data、加密账号文件、网络恢复文件和 SSH 密钥不属于源码提交。运行后产生的账号数据即使加密也不应提交。

## 单程序所需的独立输入

仅克隆源码不足以生成带 OCR 的单 EXE。需要自行准备以下与脚本锁定 SHA256 完全一致的文件；版本或内容不一致时脚本会停止，不会自动下载替代品。

| 输入目录 | 文件与版本 |
|---|---|
| 模型目录 ModelDirectory | 4399ocr.onnx、4399ocr.json；精确 SHA256 见 prepare_ocr.ps1 |
| ONNX 包目录 RuntimeDirectory | capi/onnxruntime.dll、capi/onnxruntime_providers_shared.dll，Windows x64 CPU1.32.0；目录根部同时保留原始 LICENSE、ThirdPartyNotices.txt |
| VC 运行库目录 CrtDirectory | x64 release14.51.36247.0的 vcruntime140.dll、vcruntime140_1.dll、msvcp140.dll、msvcp140_1.dll；精确 SHA256 见 prepare_bundle.ps1 |
| RedistNotice | 与 VC 运行库配套的 Redist.txt 原始通知文件 |
| 构建工具链 Toolchain | MSYS2 mingw64 GCC15.2.0及 OpenSSL3.5.2开发/静态库、GNU windres；Windows10/11 x64 |
| 集成测试 IntegrationPython | 可运行 tests/run_proxy_integration.py 的 Python；成品运行不依赖 Python |

提供的模型没有附带许可证；现有材料无法确认其再分发许可。本仓库不提供模型文件，也不将项目 GPL 许可证赋予模型。各原生运行库沿用自身条款，保留配套许可与通知；Microsoft Redist 通知不是本项目授予的新许可。详细归属见 THIRD_PARTY.md。

## 准备与构建

PowerShell 示例中的 E:/ 目录仅表示自行准备的输入位置，并非必须使用的磁盘。

    ./prepare_ocr.ps1 -ModelDirectory 'E:/nova-assets/4399ocr' -RuntimeDirectory 'E:/nova-assets/onnxruntime'
    $bundle = @{ CrtDirectory='E:/nova-assets/VC/CRT'; RedistNotice='E:/nova-assets/VC/Redist.txt'; StagingDirectory='E:/nova-tmp/payload' }
    ./build.ps1 -Toolchain 'E:/MSYS2/mingw64' -BundleOptions $bundle -TemporaryDirectory 'E:/nova-tmp' -IntegrationPython 'E:/Python/python.exe' -IntegrationTests

模型与 ONNX 包目录也可通过进程环境变量提供：

    $env:NOVA_OCR_MODEL_DIRECTORY = 'E:/nova-assets/4399ocr'
    $env:NOVA_ONNXRUNTIME_DIRECTORY = 'E:/nova-assets/onnxruntime'
    ./prepare_ocr.ps1

显式参数优先于环境变量。参数未提供、目录不存在、许可缺失或任一 SHA256 不匹配时，准备脚本直接报告原因，不询问交互输入。全部输入校验完成后才创建/写入 dist/ocr。

prepare_ocr.ps1 将校验过的模型、字符表、ONNX DLL及原始许可复制到已忽略的 dist/ocr。build.ps1 会重新运行 prepare_bundle.ps1，并转发 BundleOptions。若 OCR 准备目录不同，可在 BundleOptions 中设置 OcrDirectory；OutputDirectory 由 build.ps1 管理，不能自行覆盖。

prepare_bundle.ps1 将14项明确列出的资源写入可配置 ASCII 暂存目录，生成 build/embedded_manifest.hpp、embedded_payload.rc、embedded_payload.json，再由 windres 生成资源对象。生成清单含本机输入路径，勿提交。手写 C++ 源码不携带模型或 DLL 字节数组。正式产物为 dist/nova_login_single.exe。

TemporaryDirectory 与 StagingDirectory 应使用可写的 ASCII 绝对路径。CMake 路径只作参考且未经本机验证；如使用，应选 build/cmake 或其他已忽略的目录并核对依赖输入，不要在源码根目录生成资源文件。

## 提交前检查

保留源文件与完整许可。检查 Git 暂存清单，确认只包含有意提交的源码、测试、脚本和文档，不包含生成的模型/DLL资源、账号配置、恢复日志、密钥或本机缓存。.gitignore 只能防止新文件被自动加入，已经跟踪的发布目录必须单独从索引移除并保留本地文件。
