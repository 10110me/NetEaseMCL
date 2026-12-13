# 本地验证码识别

主程序使用 C++17 原生推理，不调用 Python。发布时保留 EXE 旁的整个 `ocr` 目录：

- `4399ocr.onnx` / `4399ocr.json`：使用本次提供的本地模型和字符表。
- `onnxruntime.dll` / `onnxruntime_providers_shared.dll`：ONNX Runtime 1.32.0，Windows x64 CPU。
- `LICENSE` / `ThirdPartyNotices.txt`：对应运行库的原始许可。

模型在本机运行，不上传验证码图片。运行库通过绝对资源路径动态加载，依赖系统安装的 Microsoft Visual C++ 2015–2022 x64 运行库。模型或运行库缺失、初始化或推理失败时，应用可以读取 `available()` / `status()` 并转人工验证码。DLL 的加载不会影响 EXE 自身启动。

`CaptchaOcr` 独占推理会话及动态库，内部串行化推理。持有者必须先等待使用它的后台任务结束再销毁。初始化错误保存在 `status()`，图片解码和推理错误抛出不含账号信息的中文异常。输入图片上限 4 MiB、4096×4096，模型输出上限 4096 个索引。

## 模型兼容规则

该模型使用旧版 ddddocr 自定义模型格式，不能直接套用新版 ddddocr 的预处理。已从发布的 ddddocr 1.4.11 源码核对：RGB 图片先按比例 Lanczos 缩放至高度 32，再转换灰度。输入为 float32 `[1,1,32,width]`，归一化为 `(gray / 255 - 0.456) / 0.224`。输出已经是 int64 字符索引，按 CTC 规则去相邻重复和索引 0，不再做 argmax。

应用应每次获取新验证码后识别并提交，自动尝试最多三次，仍未通过再显示人工输入界面。密码错误或其他登录错误应单独处理。模型测试不代表服务器接受率，未使用真实账号验证自动登录。

## 构建与验证

使用现有 MinGW-w64 GCC 15.2 x64、C++17。将 `src/captcha_ocr.cpp` 加入编译，不需要 ONNX Runtime 导入库。已有 GDI+、OLE32、User32 链接参数满足需求。官方 C API v1.22 头文件作为兼容 API 22 使用，和 1.32.0 运行库通过 C ABI 交互。

`prepare_ocr.ps1` 从提供的模型目录和已安装的原始 ONNX Runtime 包准备资源，复制前检查锁定 SHA256。仅发布打包时读取 Python 安装目录，运行时不需要该目录。

`tests/captcha_ocr_tests.cpp` 使用八张真实、无凭据取得的验证码图片作回归样本，验证完整解码、预处理、原生推理和 CTC 结果。还验证无效/空图片、缺少资源、移动所有权。构建后从项目根目录运行 `build/captcha_ocr_tests.exe`。这些测试不提交账号或登录请求。

当前已验证 Windows x64 Release/O2，八个预期结果全部通过：tp7y、ktm3、ehe3、4p3x、nvk2、dgcn、kewh、f6mu。ASan/UBSan 未验证，其他平台未验证。
