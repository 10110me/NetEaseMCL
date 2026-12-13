# 内嵌验证码识别

生产入口为 nova_login_single.exe。模型、字符表、ONNX Runtime 和配套 VC 运行库都在 EXE 内，无需外置 ocr 目录、Python 或预先安装 VC 运行库。目标平台为 Windows 10/11 x64；Windows 自带 UCRT、系统 DLL 仍由操作系统提供。

## 内存模型与运行缓存

默认 CaptchaOcr 使用 BundledOcrAssets。4399ocr.onnx 和4399ocr.json 是当前 EXE 只读资源的视图，经大小与 SHA256 校验后交给 ONNX CreateSessionFromArray，模型和字符表不释放为磁盘文件。

当前资源版本 e68a774858f099cbe1994a6a 共14项。另12项运行库和许可首次释放到 EXE 同级 data/runtime/<资源版本>/：ONNX Runtime1.32.0 的两个 DLL，四个配套 VC DLL，以及 ONNX、项目、OpenSSL、JSON、VC 的许可/说明。后续校验并复用；缺失或 SHA256 不符时原子修复。缓存目录及文件经过路径检查并在运行库加载期间固定，模型升级使用不同版本目录，不覆盖账号文件。

四个 VC DLL 为 vcruntime140.dll、vcruntime140_1.dll、msvcp140.dll、msvcp140_1.dll，来自已安装 Visual Studio 的真正 x64 Redist，版本14.51.36247.0；不是随意复制系统目录文件。程序先通过绝对路径加载配套 VC DLL，再加载 ONNX Runtime，限制依赖搜索路径。具体载入路径已由隔离测试验证。

验证码图片在本机解码和推理，不上传给 OCR 服务。模型或依赖初始化失败时 available()/status() 提供诊断，登录流程在最多三次自动尝试后转人工验证码。显式传入外部资源目录只保留为开发测试接口，不是单程序默认路径；旧 nova_login_v2.exe 仍可用作旧布局回退。

## 模型规则与生命周期

该模型为旧版 ddddocr 自定义序列格式。按1.4.11兼容规则，RGB图片先按比例 Lanczos 缩放至高度32，再转灰度。输入 float32 [1,1,32,width]，归一化为(gray/255-0.456)/0.224；输出 int64 字符索引，按 CTC 去除相邻重复和索引0，不再做argmax。

CaptchaOcr 独占 ONNX 会话、模块和资源固定句柄，推理由互斥锁串行化。持有者先等待后台任务结束，再销毁引擎。ONNX对象先释放，再卸载运行库及配套依赖，最后解除缓存固定。初始化失败保留错误状态，不让异常逃出窗口构造；推理错误不包含账号凭据。图片上限4MiB、4096×4096，输出上限4096索引。

每次自动登录使用新验证码，最多三次；密码错误、网络失败或其他登录拒绝单独传播。人工验证支持换图和取消。模型测试不代表服务器接受率，本次未用真实账号验证自动登录。

## 构建与回归

使用 C++17、MinGW-w64 GCC15.2 x64。ONNX C API v1.22/API22头文件已保留；通过 C ABI 动态调用1.32.0运行库，不链接 ONNX 导入库。

    ./prepare_ocr.ps1
    ./prepare_bundle.ps1
    ./build.ps1 -IntegrationTests

prepare_ocr.ps1 检查锁定 SHA256 后准备模型与运行库。只在构建时读取指定包目录，不运行 Python。prepare_bundle.ps1 校验这些输入及四个已签名 Redist DLL，生成 build/embedded_manifest.hpp、embedded_payload.rc/json，再由 windres 编入 EXE。许可一并打包。GNU windres 对中文资源路径的限制通过 ASCII 暂存目录解决；构建目录和暂存资源都应排除于源码仓库。

已通过资源辅助测试39项、缺失资源2项；覆盖多进程提取、校验复用、同尺寸篡改恢复、文件再生、运行时读写固定、junction拒绝。单个隔离测试 EXE 的八张真实验证码样本结果为 tp7y、ktm3、ehe3、4p3x、nvk2、dgcn、kewh、f6mu，且实际 ONNX/VC DLL 均来自自动缓存。测试也验证模型与字符表未释放为磁盘文件。完整生产构建和最终 GUI 启动结果见 VALIDATION.md 的后续补充；不将测试 EXE 成功等同于生产 EXE 完整验证。

## 模型许可

模型和字符表由本次本地输入提供，目录内没有许可证文件，现有资料无法确认其再分发许可。源码可以排除模型、运行库和生成资源单独发布；重新构建者需自行提供匹配输入。ONNX Runtime、JSON、OpenSSL 与项目许可按 THIRD_PARTY.md 和释放的说明文件查阅。
