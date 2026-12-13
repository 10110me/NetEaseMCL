#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <objidl.h>
#include <gdiplus.h>
// ONNX's non-MSVC SAL compatibility declarations overlap MinGW's SDK macros.
#pragma push_macro("_Check_return_")
#pragma push_macro("_In_reads_")
#pragma push_macro("_Inout_updates_")
#pragma push_macro("_Out_writes_")
#pragma push_macro("_Inout_updates_all_")
#pragma push_macro("_Out_writes_bytes_all_")
#pragma push_macro("_Out_writes_all_")
#pragma push_macro("_Success_")
#pragma push_macro("_Outptr_result_buffer_maybenull_")
#undef _Check_return_
#undef _In_reads_
#undef _Inout_updates_
#undef _Out_writes_
#undef _Inout_updates_all_
#undef _Out_writes_bytes_all_
#undef _Out_writes_all_
#undef _Success_
#undef _Outptr_result_buffer_maybenull_
#ifndef _MSC_VER
#define _stdcall __stdcall
#endif
#include <onnxruntime/onnxruntime_c_api.h>
#pragma pop_macro("_Outptr_result_buffer_maybenull_")
#pragma pop_macro("_Success_")
#pragma pop_macro("_Out_writes_all_")
#pragma pop_macro("_Out_writes_bytes_all_")
#pragma pop_macro("_Inout_updates_all_")
#pragma pop_macro("_Out_writes_")
#pragma pop_macro("_Inout_updates_")
#pragma pop_macro("_In_reads_")
#pragma pop_macro("_Check_return_")
#include <json.hpp>
#include <algorithm>
#include <array>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
#include <mutex>
#include <stdexcept>
#include <utility>
#include "bundled_assets.hpp"
#include "captcha_ocr.hpp"

namespace nova {
namespace {
struct ModuleDeleter { void operator()(HINSTANCE__* p) const noexcept { if (p) FreeLibrary(p); } };
using Module = std::unique_ptr<HINSTANCE__, ModuleDeleter>;
struct StreamDeleter { void operator()(IStream* p) const noexcept { if (p) p->Release(); } };
using Stream = std::unique_ptr<IStream, StreamDeleter>;
struct Image { unsigned width = 0, height = 0; std::vector<unsigned char> rgb; };

Image decode_image(const std::vector<unsigned char>& encoded) {
    if (encoded.empty() || encoded.size() > 4 * 1024 * 1024)
        throw std::runtime_error("验证码图片为空或过大");
    HGLOBAL memory = GlobalAlloc(GMEM_MOVEABLE, encoded.size());
    if (!memory) throw std::runtime_error("无法分配验证码图片内存");
    void* destination = GlobalLock(memory);
    if (!destination) { GlobalFree(memory); throw std::runtime_error("无法读取验证码图片内存"); }
    std::copy(encoded.begin(), encoded.end(), static_cast<unsigned char*>(destination));
    GlobalUnlock(memory);
    IStream* raw_stream = nullptr;
    if (FAILED(CreateStreamOnHGlobal(memory, TRUE, &raw_stream))) {
        GlobalFree(memory); throw std::runtime_error("无法创建验证码图片流");
    }
    Stream stream(raw_stream);
    auto bitmap = std::make_unique<Gdiplus::Bitmap>(stream.get(), FALSE);
    if (bitmap->GetLastStatus() != Gdiplus::Ok) throw std::runtime_error("验证码图片格式无效");
    Image image; image.width = bitmap->GetWidth(); image.height = bitmap->GetHeight();
    if (!image.width || !image.height || image.width > 4096 || image.height > 4096 ||
        static_cast<std::uint64_t>(image.width) * image.height > 4 * 1024 * 1024)
        throw std::runtime_error("验证码图片尺寸无效");
    image.rgb.resize(static_cast<std::size_t>(image.width) * image.height * 3);
    Gdiplus::Rect rectangle(0, 0, static_cast<INT>(image.width), static_cast<INT>(image.height));
    Gdiplus::BitmapData data{};
    if (bitmap->LockBits(&rectangle, Gdiplus::ImageLockModeRead, PixelFormat32bppARGB, &data) != Gdiplus::Ok)
        throw std::runtime_error("无法解码验证码像素");
    for (unsigned y = 0; y < image.height; ++y) {
        const auto* row = static_cast<const unsigned char*>(data.Scan0) + static_cast<std::ptrdiff_t>(y) * data.Stride;
        for (unsigned x = 0; x < image.width; ++x) {
            const std::size_t offset = (static_cast<std::size_t>(y) * image.width + x) * 3;
            image.rgb[offset] = row[x * 4 + 2];
            image.rgb[offset + 1] = row[x * 4 + 1];
            image.rgb[offset + 2] = row[x * 4];
        }
    }
    if (bitmap->UnlockBits(&data) != Gdiplus::Ok) throw std::runtime_error("验证码像素解锁失败");
    return image;
}

double lanczos(double x) {
    if (x == 0.0) return 1.0;
    if (x <= -3.0 || x >= 3.0) return 0.0;
    constexpr double pi = 3.14159265358979323846;
    const double value = pi * x;
    return (std::sin(value) / value) * (std::sin(value / 3.0) / (value / 3.0));
}
struct Filter { unsigned first = 0; std::vector<double> weights; };
std::vector<Filter> filters(unsigned original, unsigned target) {
    std::vector<Filter> result(target);
    const double scale = static_cast<double>(original) / target;
    const double filter_scale = std::max(1.0, scale);
    const double support = 3.0 * filter_scale;
    for (unsigned i = 0; i < target; ++i) {
        const double center = (static_cast<double>(i) + 0.5) * scale;
        const int first = std::max(0, static_cast<int>(center - support + 0.5));
        const int end = std::min(static_cast<int>(original), static_cast<int>(center + support + 0.5));
        auto& filter = result[i]; filter.first = static_cast<unsigned>(first);
        double total = 0;
        for (int pixel = first; pixel < end; ++pixel) {
            const double weight = lanczos((static_cast<double>(pixel) - center + 0.5) / filter_scale);
            filter.weights.push_back(weight); total += weight;
        }
        for (double& weight : filter.weights) weight /= total;
    }
    return result;
}
unsigned char byte(double x) { return static_cast<unsigned char>(std::clamp(std::floor(x + 0.5), 0.0, 255.0)); }

// Resize RGB first, then convert to L, as the original ddddocr custom-model
// preprocessing does. Rounded intermediate pixels mirror Pillow's two passes.
std::vector<float> preprocess(const Image& image, unsigned width, unsigned height) {
    const auto horizontal = filters(image.width, width);
    const auto vertical = filters(image.height, height);
    std::vector<unsigned char> intermediate(static_cast<std::size_t>(width) * image.height * 3);
    for (unsigned y = 0; y < image.height; ++y) {
        for (unsigned x = 0; x < width; ++x) {
            const auto& filter = horizontal[x];
            for (unsigned channel = 0; channel < 3; ++channel) {
                double value = 0;
                for (std::size_t n = 0; n < filter.weights.size(); ++n)
                    value += filter.weights[n] * image.rgb[(static_cast<std::size_t>(y) * image.width + filter.first + n) * 3 + channel];
                intermediate[(static_cast<std::size_t>(y) * width + x) * 3 + channel] = byte(value);
            }
        }
    }
    std::vector<float> result(static_cast<std::size_t>(width) * height);
    for (unsigned y = 0; y < height; ++y) {
        const auto& filter = vertical[y];
        for (unsigned x = 0; x < width; ++x) {
            std::array<unsigned char, 3> rgb{};
            for (unsigned channel = 0; channel < 3; ++channel) {
                double value = 0;
                for (std::size_t n = 0; n < filter.weights.size(); ++n)
                    value += filter.weights[n] * intermediate[((filter.first + n) * width + x) * 3 + channel];
                rgb[channel] = byte(value);
            }
            const unsigned gray = (19595u * rgb[0] + 38470u * rgb[1] + 7471u * rgb[2] + 32768u) >> 16;
            result[static_cast<std::size_t>(y) * width + x] = (static_cast<float>(gray) / 255.0f - 0.456f) / 0.224f;
        }
    }
    return result;
}
template <typename T> struct OrtDeleter {
    void (ORT_API_CALL* release)(T*) = nullptr;
    void operator()(T* p) const noexcept { if (p && release) release(p); }
};
template <typename T> using OrtOwner = std::unique_ptr<T, OrtDeleter<T>>;
} // namespace

struct CaptchaOcr::Impl {
    // Destruction is in reverse declaration order: ONNX objects, runtime,
    // prerequisites, then the verified/cache-file ownership. Model resources
    // themselves remain mapped for the complete EXE lifetime.
    std::unique_ptr<BundledOcrAssets> bundled_assets;
    std::vector<Module> prerequisites;
    Module module;
    const OrtApi* api = nullptr;
    OrtOwner<OrtEnv> environment{nullptr, {nullptr}};
    OrtOwner<OrtSession> session{nullptr, {nullptr}};
    OrtOwner<OrtMemoryInfo> memory_info{nullptr, {nullptr}};
    ULONG_PTR gdiplus = 0;
    std::vector<std::string> charset;
    std::string input_name, output_name, message;
    std::mutex mutex;
    bool ready = false;

    explicit Impl(std::filesystem::path path) {
        try { initialize(std::move(path)); }
        catch (const std::exception& e) { message = e.what(); }
        catch (...) { message = "OCR 初始化失败"; }
    }
    ~Impl() {
        memory_info.reset(); session.reset(); environment.reset();
        if (gdiplus) Gdiplus::GdiplusShutdown(gdiplus);
    }
    void check(OrtStatus* status, const char* context) const {
        if (!status) return;
        const int code = static_cast<int>(api->GetErrorCode(status));
        api->ReleaseStatus(status);
        throw std::runtime_error(std::string(context) + "（ONNX 错误 " + std::to_string(code) + "）");
    }
    void initialize(std::filesystem::path path) {
        nlohmann::json config;
        if (path.empty()) {
            bundled_assets = std::make_unique<BundledOcrAssets>();
            path = bundled_assets->runtime_directory();
            const EmbeddedBytes configuration = bundled_assets->configuration();
            if (!configuration.data || !configuration.size)
                throw std::runtime_error("内置 OCR 配置为空，转人工验证码");
            config = nlohmann::json::parse(configuration.data, configuration.data + configuration.size);
        } else {
            path = std::filesystem::absolute(path);
            std::ifstream configuration(path / L"4399ocr.json", std::ios::binary);
            if (!configuration) throw std::runtime_error("未找到外部 OCR 配置，转人工验证码");
            config = nlohmann::json::parse(configuration);
            if (!std::filesystem::is_regular_file(path / L"4399ocr.onnx"))
                throw std::runtime_error("未找到外部 OCR 模型，转人工验证码");
        }
        if (config.at("image") != nlohmann::json::array({-1, 32}) || config.at("channel") != 1 || config.at("word") != false)
            throw std::runtime_error("OCR 配置不兼容，需要灰度 32 高度的序列模型");
        charset = config.at("charset").get<std::vector<std::string>>();
        if (charset.empty() || charset.size() > 4096) throw std::runtime_error("OCR 字符表无效");
        if (bundled_assets) {
            // These DLLs are verified and pinned by BundledOcrAssets. Loading
            // each absolute path also avoids requiring a machine-wide VC redist.
            for (const auto* filename : {L"vcruntime140.dll", L"vcruntime140_1.dll",
                                         L"msvcp140.dll", L"msvcp140_1.dll"}) {
                Module prerequisite(LoadLibraryExW((path / filename).c_str(), nullptr,
                    LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32));
                if (!prerequisite) throw std::runtime_error("无法加载内置 OCR 依赖库，转人工验证码");
                prerequisites.push_back(std::move(prerequisite));
            }
        }
        module.reset(LoadLibraryExW((path / L"onnxruntime.dll").c_str(), nullptr,
            LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR | LOAD_LIBRARY_SEARCH_SYSTEM32));
        if (!module) throw std::runtime_error("无法加载 OCR 运行库，转人工验证码");
        using GetApiBase = const OrtApiBase* (ORT_API_CALL*)();
        const FARPROC symbol = GetProcAddress(module.get(), "OrtGetApiBase");
        GetApiBase get_api = nullptr;
        static_assert(sizeof(get_api) == sizeof(symbol), "Windows function pointer size mismatch");
        std::memcpy(&get_api, &symbol, sizeof(get_api));
        if (!get_api) throw std::runtime_error("OCR 运行库缺少 OrtGetApiBase");
        const OrtApiBase* base = get_api();
        api = base ? base->GetApi(ORT_API_VERSION) : nullptr;
        if (!api) throw std::runtime_error("OCR 运行库版本不兼容");
        environment = OrtOwner<OrtEnv>(nullptr, {api->ReleaseEnv});
        session = OrtOwner<OrtSession>(nullptr, {api->ReleaseSession});
        memory_info = OrtOwner<OrtMemoryInfo>(nullptr, {api->ReleaseMemoryInfo});
        OrtEnv* env = nullptr;
        check(api->CreateEnv(ORT_LOGGING_LEVEL_FATAL, "nova-ocr", &env), "无法初始化 OCR");
        environment.reset(env);
        OrtSessionOptions* raw_options = nullptr;
        check(api->CreateSessionOptions(&raw_options), "无法创建 OCR 设置");
        OrtOwner<OrtSessionOptions> options(raw_options, {api->ReleaseSessionOptions});
        check(api->SetIntraOpNumThreads(options.get(), 1), "无法设置 OCR 线程");
        check(api->SetInterOpNumThreads(options.get(), 1), "无法设置 OCR 线程");
        check(api->SetSessionGraphOptimizationLevel(options.get(), ORT_ENABLE_ALL), "无法设置 OCR 优化");
        OrtSession* raw_session = nullptr;
        if (bundled_assets) {
            const EmbeddedBytes model = bundled_assets->model();
            if (!model.data || !model.size) throw std::runtime_error("内置 OCR 模型为空");
            check(api->CreateSessionFromArray(environment.get(), model.data, model.size, options.get(), &raw_session), "无法载入内置 OCR 模型");
        } else {
            check(api->CreateSession(environment.get(), (path / L"4399ocr.onnx").c_str(), options.get(), &raw_session), "无法载入外部 OCR 模型");
        }
        session.reset(raw_session);
        std::size_t count = 0;
        check(api->SessionGetInputCount(session.get(), &count), "无法读取 OCR 输入");
        if (count != 1) throw std::runtime_error("OCR 输入数量不兼容");
        check(api->SessionGetOutputCount(session.get(), &count), "无法读取 OCR 输出");
        if (count != 1) throw std::runtime_error("OCR 输出数量不兼容");
        OrtAllocator* allocator = nullptr;
        check(api->GetAllocatorWithDefaultOptions(&allocator), "无法读取 OCR 分配器");
        char* name = nullptr;
        check(api->SessionGetInputName(session.get(), 0, allocator, &name), "无法读取 OCR 输入名称");
        try { input_name = name; } catch (...) { allocator->Free(allocator, name); throw; }
        allocator->Free(allocator, name); name = nullptr;
        check(api->SessionGetOutputName(session.get(), 0, allocator, &name), "无法读取 OCR 输出名称");
        try { output_name = name; } catch (...) { allocator->Free(allocator, name); throw; }
        allocator->Free(allocator, name);
        OrtMemoryInfo* raw_memory = nullptr;
        check(api->CreateCpuMemoryInfo(OrtArenaAllocator, OrtMemTypeDefault, &raw_memory), "无法创建 OCR 内存");
        memory_info.reset(raw_memory);
        Gdiplus::GdiplusStartupInput gdiplus_input;
        if (Gdiplus::GdiplusStartup(&gdiplus, &gdiplus_input, nullptr) != Gdiplus::Ok)
            throw std::runtime_error("无法初始化验证码图片解码器");
        ready = true;
        message = std::string(bundled_assets ? "内置 OCR 已就绪 · ONNX Runtime " : "外部 OCR 已就绪 · ONNX Runtime ") + base->GetVersionString();
    }
    std::string recognize(const std::vector<unsigned char>& encoded) {
        std::lock_guard<std::mutex> guard(mutex);
        if (!ready) throw std::runtime_error(message);
        const Image image = decode_image(encoded);
        const unsigned width = static_cast<unsigned>((static_cast<std::uint64_t>(image.width) * 32) / image.height);
        if (width < 8 || width > 4096) throw std::runtime_error("验证码图片比例无效");
        auto data = preprocess(image, width, 32);
        const std::int64_t dimensions[] = {1, 1, 32, static_cast<std::int64_t>(width)};
        OrtValue* raw_input = nullptr;
        check(api->CreateTensorWithDataAsOrtValue(memory_info.get(), data.data(), data.size() * sizeof(float),
            dimensions, 4, ONNX_TENSOR_ELEMENT_DATA_TYPE_FLOAT, &raw_input), "无法创建 OCR 输入");
        OrtOwner<OrtValue> input(raw_input, {api->ReleaseValue});
        const OrtValue* values[] = {input.get()};
        const char* inputs[] = {input_name.c_str()};
        const char* outputs[] = {output_name.c_str()};
        OrtValue* raw_output = nullptr;
        check(api->Run(session.get(), nullptr, inputs, values, 1, outputs, 1, &raw_output), "OCR 推理失败");
        OrtOwner<OrtValue> output(raw_output, {api->ReleaseValue});
        OrtTensorTypeAndShapeInfo* raw_shape = nullptr;
        check(api->GetTensorTypeAndShape(output.get(), &raw_shape), "无法读取 OCR 输出形状");
        OrtOwner<OrtTensorTypeAndShapeInfo> shape(raw_shape, {api->ReleaseTensorTypeAndShapeInfo});
        ONNXTensorElementDataType type;
        check(api->GetTensorElementType(shape.get(), &type), "无法读取 OCR 输出类型");
        if (type != ONNX_TENSOR_ELEMENT_DATA_TYPE_INT64) throw std::runtime_error("OCR 输出类型不兼容");
        std::size_t count = 0;
        check(api->GetTensorShapeElementCount(shape.get(), &count), "无法读取 OCR 输出长度");
        if (!count || count > 4096) throw std::runtime_error("OCR 输出长度无效");
        void* raw_data = nullptr;
        check(api->GetTensorMutableData(output.get(), &raw_data), "无法读取 OCR 输出数据");
        const auto* indices = static_cast<const std::int64_t*>(raw_data);
        std::int64_t previous = -1;
        std::string text;
        for (std::size_t i = 0; i < count; ++i) {
            const auto index = indices[i];
            if (index < 0 || static_cast<std::uint64_t>(index) >= charset.size())
                throw std::runtime_error("OCR 输出字符索引无效");
            if (index != 0 && index != previous) text += charset[static_cast<std::size_t>(index)];
            previous = index;
        }
        if (text.empty() || text.size() > 32) throw std::runtime_error("OCR 未识别出有效验证码");
        return text;
    }
};

CaptchaOcr::CaptchaOcr(std::filesystem::path path) : impl_(std::make_unique<Impl>(std::move(path))) {}
CaptchaOcr::~CaptchaOcr() = default;
CaptchaOcr::CaptchaOcr(CaptchaOcr&&) noexcept = default;
CaptchaOcr& CaptchaOcr::operator=(CaptchaOcr&&) noexcept = default;
bool CaptchaOcr::available() const noexcept { return impl_ && impl_->ready; }
std::string CaptchaOcr::status() const { return impl_ ? impl_->message : "OCR 对象已转移"; }
std::string CaptchaOcr::recognize(const std::vector<unsigned char>& image) {
    if (!impl_) throw std::runtime_error("OCR 对象已转移");
    return impl_->recognize(image);
}
} // namespace nova
