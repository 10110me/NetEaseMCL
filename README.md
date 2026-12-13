# nova 上号器 0.2

原生 Windows C++17 外置上号器，支持 Sauth 与 4399 账号密码。目标平台为 Windows 10/11 x64，兼容 x86 网易启动器。

## 单程序使用

1. 先在旧版窗口关闭上号服务并退出，再运行 nova_login_single.exe。只需复制这一个 EXE 到可写目录，无需另带 ocr 文件夹、Python 或预先安装 Visual C++ 运行库。旧 nova_login_v2.exe 保留作回退，它仍按旧版资源布局使用。
2. 首次运行自动建立同级 data/accounts.dat，保存经过 Windows DPAPI 加密的空账号列表。内置运行库与许可释放到 data/runtime/<资源版本>/；模型与字符表直接从 EXE 内存加载，不写出模型文件。
3. 左侧列表下方“添加账号”，选择 Sauth 或 4399 账号密码，填写名称和凭据后保存。选择账号后可“查看”“更改”“使用账号”，双击列表也可使用。
4. 4399 账号首次使用会取得 Sauth，之后复用缓存。右键菜单或右侧“刷新 Sauth”可重新登录；验证码自动识别最多三次，仍未通过转人工输入，支持换图和取消。密码或网络错误会单独显示并停止。
5. 点击右下角“启动上号服务”，自行打开网易启动器并登录；开启后同一按钮变为“停止上号服务”。运行中切换“使用账号”会更新后续登录凭据。
6. 停止服务或正常退出会恢复本程序的网络配置。异常退出后重新运行可“恢复上次残留”。

主窗口默认内容区860×520，最小800×480；添加位于列表下方，服务开关位于右下角。启动器由使用者自行打开。data 是运行后自动生成的数据目录，不需要预先准备；保留它即可保留本机账号，移动或更新 EXE 时请同时保留需要的数据。

## 手机安全验证

4399 账号或已有 Sauth 被网易 SDK 要求安全验证时，窗口显示服务器指引的可读文本；若包含短信链接，还会单独显示号码和内容，方便选择复制。按实际提示在手机上完成，再点击“我已完成，重新检查”。程序保留同一份 Sauth，不重复提交账号密码或重新识别图片验证码，可随时取消。

已有 Sauth 可通过“安全验证”主动检查。服务运行时，启动器 /login-otp 明确失败后也会在原响应转回启动器后查询详情。检查通过后仍需回到启动器重新登录；SDK 接受凭据不等于启动器已登录成功。程序不自动发送短信，也不增加独立网易手机号账号登录；不猜测服务器未提供的短信号码或内容。凭据失效时需刷新 Sauth；验证中尚未保存的凭据取消后只从内存丢弃。

## 账号与运行缓存

账号、密码、Sauth 及保留的旧版设置字段使用 Windows CurrentUser DPAPI 加密，存放在 data/accounts.dat。临时文件也只有密文，保存使用原子替换。解密依赖原 Windows 用户和 DPAPI 密钥，跨机器或换系统账号不保证可用，请保留原凭据。

更改 4399 账号或密码会清除旧缓存。刷新成功先保存，再更新代理凭据。读取失败保留原文件并禁止覆盖；已有账号文件不会因首次运行初始化而重置。修改后点击“使用账号”应用新凭据。

当前内置资源版本为 e68a774858f099cbe1994a6a，共14项：模型、字符表、ONNX Runtime、四个配套 VC 运行库与许可。运行时仅提取12项运行库/许可；每次启动校验大小和 SHA256，缓存缺失或被修改时从 EXE 恢复。模型和字符表始终直接取自内存资源。运行库加载期间固定缓存文件，防止被同时改写。

## 外置工作方式

本机 TLS 服务监听127.0.0.1:8443，通过独立 hosts 标记和临时证书接收启动器请求。仅改写 /login-otp 的 Sauth 与对应签名，其他字段、路径及原服务器响应继续转发。上游保留 SNI 和证书校验，使用预解析真实 IP 避免循环代理。停止仅移除自身标记和精确证书指纹。

data/hosts.before、redirect-state.json 以及失败恢复时可能保留的 hosts.cleanup-before/after 用于网络恢复，不包含账号凭据。恢复完成前请保留这些文件。

## 从源码构建

源码仓库只包含 C++ 源码、测试及图片样本、构建脚本、文档和许可。EXE、DLL、OCR 模型、生成的资源包以及账号配置和运行缓存均不提交。完整单 EXE 构建需要另外提供匹配脚本 SHA256 的模型、字符表、ONNX Runtime 和 VC++ 运行库；模型未附许可证，不能由本项目的许可证推定其再分发权限。输入清单及版本见 SOURCE_ONLY.md。

已验证工具链：MSYS2 mingw64 GCC15.2.0、C++17、Windows x64、OpenSSL3.5.2。以下示例目录应替换为实际构建资源位置；不需要 Python 来运行成品，代理集成测试使用 Python。

    ./prepare_ocr.ps1 -ModelDirectory 'E:/nova-assets/4399ocr' -RuntimeDirectory 'E:/nova-assets/onnxruntime'
    $bundle = @{ CrtDirectory='E:/nova-assets/VC/CRT'; RedistNotice='E:/nova-assets/VC/Redist.txt'; StagingDirectory='E:/nova-tmp/payload' }
    ./build.ps1 -Toolchain 'E:/MSYS2/mingw64' -BundleOptions $bundle -TemporaryDirectory 'E:/nova-tmp' -IntegrationPython 'E:/Python/python.exe' -IntegrationTests

prepare_ocr.ps1 也可读取 NOVA_OCR_MODEL_DIRECTORY 和 NOVA_ONNXRUNTIME_DIRECTORY 环境变量，未指定输入时会直接说明缺少的参数。它会先检查目录、全部锁定文件的 SHA256 和许可文件，再准备 dist/ocr。build.ps1 每次都会调用 prepare_bundle.ps1；BundleOptions 用来转发 OcrDirectory、CrtDirectory、RedistNotice、StagingDirectory，资源输出目录由构建脚本管理，无需另行运行打包脚本。

build.ps1 输出 dist/nova_login_single.exe，静态链接 C++/OpenSSL。TemporaryDirectory 与 StagingDirectory 使用可写 ASCII 路径，因为本工具链 GNU windres 无法可靠读取中文绝对路径。生成的清单、资源对象、资源暂存和运行缓存均不属于源码。模型格式、依赖及许可见 OCR_README.md、THIRD_PARTY.md。

    ./build.ps1 -Toolchain 'E:/MSYS2/mingw64' -BundleOptions $bundle -TemporaryDirectory 'E:/nova-tmp' -UiSmoke -SkipTests

界面副本位于 build/ui-smoke，使用独立互斥锁及同目录测试数据，禁止开启服务和恢复网络。CMake 入口仅作参考，本机未安装 CMake，未验证；如使用请将输出放在 build/cmake 等已忽略的构建目录，并核对其资源输入参数，避免将生成文件放到源码目录。

## 验证范围

正式单EXE构建通过，大小约32.95MiB；本轮完整登录、存储、验证码、SDK、系统与本地代理回归通过。单程序资源辅助测试39项及缺失资源2项已通过；隔离目录只复制测试EXE，八张验证码全部符合预期，实际ONNX/VC模块来自自动生成的缓存。同源隔离主界面首次运行显示OCR就绪，并自动创建加密空账号文件；正式管理员EXE本轮未实际启动。详细验证记录见 VALIDATION.md；本机生成的 dist/SHA256SUMS.txt 属于已排除的发布产物。

此前版本用户确认完整登录可用。本次内嵌改造未提交真实账号登录、未开启真实服务、未发送或完成真实短信验证；样本识别不代表服务器接受率。ASan/UBSan/TSan 未运行。模型未提供许可证文件，现有资料无法确认其再分发许可；源码发布可排除模型及二进制资源。
