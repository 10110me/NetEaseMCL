#include "bundled_assets.hpp"
#include "embedded_manifest.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
#include <array>
#include <cstdint>
#include <cwctype>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace nova {
namespace {

[[noreturn]] void windows_error(const char* operation, DWORD error = GetLastError()) {
    throw std::runtime_error(std::string(operation) + "（Windows 错误 " +
                             std::to_string(error) + "）");
}

struct HandleCloser {
    void operator()(void* value) const noexcept {
        if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
    }
};
using Handle = std::unique_ptr<void, HandleCloser>;

struct BCryptAlgorithm {
    BCRYPT_ALG_HANDLE value{};
    ~BCryptAlgorithm() { if (value) BCryptCloseAlgorithmProvider(value, 0); }
};
struct BCryptHash {
    BCRYPT_HASH_HANDLE value{};
    ~BCryptHash() { if (value) BCryptDestroyHash(value); }
};

class Sha256 {
public:
    Sha256() {
        if (BCryptOpenAlgorithmProvider(&algorithm_.value, BCRYPT_SHA256_ALGORITHM,
                                         nullptr, 0) < 0)
            throw std::runtime_error("无法初始化资源校验");
        DWORD object_size{}, returned{};
        if (BCryptGetProperty(algorithm_.value, BCRYPT_OBJECT_LENGTH,
                reinterpret_cast<PUCHAR>(&object_size), sizeof(object_size),
                &returned, 0) < 0 || returned != sizeof(object_size))
            throw std::runtime_error("无法初始化资源校验缓冲区");
        object_.resize(object_size);
        if (BCryptCreateHash(algorithm_.value, &hash_.value, object_.data(),
                object_size, nullptr, 0, 0) < 0)
            throw std::runtime_error("无法创建资源校验");
    }
    void add(const unsigned char* data, std::size_t size) {
        while (size > 0) {
            const auto amount = static_cast<ULONG>(std::min<std::size_t>(size, 1024U * 1024U));
            if (BCryptHashData(hash_.value, const_cast<PUCHAR>(data), amount, 0) < 0)
                throw std::runtime_error("资源校验失败");
            data += amount;
            size -= amount;
        }
    }
    std::string finish() {
        std::array<unsigned char, 32> digest{};
        if (BCryptFinishHash(hash_.value, digest.data(),
                             static_cast<ULONG>(digest.size()), 0) < 0)
            throw std::runtime_error("资源校验计算失败");
        constexpr char digits[] = "0123456789abcdef";
        std::string result;
        result.reserve(64);
        for (const auto byte : digest) {
            result.push_back(digits[byte >> 4U]);
            result.push_back(digits[byte & 0x0FU]);
        }
        return result;
    }
private:
    BCryptAlgorithm algorithm_;
    std::vector<unsigned char> object_;
    BCryptHash hash_;
};

std::string sha256(EmbeddedBytes bytes) {
    Sha256 hash;
    hash.add(bytes.data, bytes.size);
    return hash.finish();
}

bool is_hex(const char* value, std::size_t minimum, std::size_t maximum) {
    if (!value) return false;
    const std::string text(value);
    return text.size() >= minimum && text.size() <= maximum &&
        std::all_of(text.begin(), text.end(), [](unsigned char c) {
            return (c >= 'a' && c <= 'f') || (c >= '0' && c <= '9');
        });
}

std::wstring safe_filename(const char* value) {
    if (!value) throw std::runtime_error("内置资源文件名无效");
    const std::string text(value);
    if (text.empty() || text.size() > 120 || text.front() == '.' || text.back() == '.' ||
        !std::all_of(text.begin(), text.end(), [](unsigned char c) {
            return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                   (c >= '0' && c <= '9') || c == '.' || c == '-' || c == '_';
        })) throw std::runtime_error("内置资源文件名无效");
    return std::wstring(text.begin(), text.end());
}

EmbeddedBytes resource(const embedded::Resource& item) {
    (void)safe_filename(item.filename);
    if (item.id == 0 || item.id > 65535 || !is_hex(item.sha256, 64, 64) ||
        item.size == 0 || item.size > 512U * 1024U * 1024U)
        throw std::runtime_error("内置资源清单无效");
    const HRSRC found = FindResourceW(nullptr, MAKEINTRESOURCEW(item.id), RT_RCDATA);
    if (!found) windows_error("程序缺少内置 OCR 资源");
    const DWORD size = SizeofResource(nullptr, found);
    if (size != item.size) throw std::runtime_error("内置 OCR 资源大小校验失败");
    const HGLOBAL loaded = LoadResource(nullptr, found);
    if (!loaded) windows_error("无法读取内置 OCR 资源");
    const auto* bytes = static_cast<const unsigned char*>(LockResource(loaded));
    if (!bytes) throw std::runtime_error("无法访问内置 OCR 资源");
    EmbeddedBytes result{bytes, size};
    if (sha256(result) != item.sha256) throw std::runtime_error("内置 OCR 资源 SHA256 校验失败");
    return result;
}

std::filesystem::path executable_directory() {
    std::vector<wchar_t> buffer(512);
    while (buffer.size() <= 32768) {
        const DWORD length = GetModuleFileNameW(nullptr, buffer.data(),
                                                static_cast<DWORD>(buffer.size()));
        if (length == 0) windows_error("无法确定程序资源目录");
        if (length < buffer.size()) return std::filesystem::path(std::wstring(buffer.data(), length)).parent_path();
        buffer.resize(buffer.size() * 2);
    }
    throw std::runtime_error("程序资源路径过长");
}

std::filesystem::path full_path(const std::filesystem::path& input) {
    if (input.empty()) throw std::runtime_error("资源缓存路径为空");
    const auto text = input.native();
    if (text.find(L'\0') != std::wstring::npos) throw std::runtime_error("资源缓存路径无效");
    // Win32 may silently trim trailing dots/spaces before returning a full path;
    // reject ambiguous input before normalization can erase that evidence.
    for (const auto& component : input.relative_path()) {
        const auto name = component.native();
        if (name != L"." && name != L".." && !name.empty() &&
            (name.back() == L'.' || name.back() == L' '))
            throw std::runtime_error("资源缓存目录名称无效");
    }
    const DWORD length = GetFullPathNameW(text.c_str(), 0, nullptr, nullptr);
    if (length == 0 || length > 32767) windows_error("无法解析资源缓存路径");
    std::vector<wchar_t> output(static_cast<std::size_t>(length) + 1);
    const DWORD actual = GetFullPathNameW(text.c_str(), static_cast<DWORD>(output.size()), output.data(), nullptr);
    if (actual == 0 || actual >= output.size()) windows_error("无法解析资源缓存完整路径");
    auto path = std::filesystem::path(std::wstring(output.data(), actual)).lexically_normal();
    // Runtime DLL caches use local drive paths only; reject device/UNC namespaces.
    const auto normalized = path.native();
    if (normalized.size() < 3 || normalized[1] != L':' || normalized[2] != L'\\' ||
        normalized.find(L':', 2) != std::wstring::npos)
        throw std::runtime_error("资源缓存必须位于本地磁盘的普通目录");
    return path;
}

std::wstring comparable_path(std::wstring path) {
    if (path.compare(0, 4, L"\\\\?\\") == 0) path.erase(0, 4);
    while (path.size() > 3 && path.back() == L'\\') path.pop_back();
    std::transform(path.begin(), path.end(), path.begin(), [](wchar_t c) { return std::towlower(c); });
    return path;
}

void verify_handle_path(HANDLE handle, const std::filesystem::path& expected, bool directory) {
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle, &info)) windows_error("无法检查资源缓存对象");
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 ||
        ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0) != directory)
        throw std::runtime_error("资源缓存包含链接或对象类型不正确");
    const DWORD length = GetFinalPathNameByHandleW(handle, nullptr, 0, FILE_NAME_NORMALIZED);
    if (length == 0 || length > 32768) windows_error("无法确认资源缓存最终路径");
    std::vector<wchar_t> buffer(static_cast<std::size_t>(length) + 1);
    const DWORD actual = GetFinalPathNameByHandleW(handle, buffer.data(),
        static_cast<DWORD>(buffer.size()), FILE_NAME_NORMALIZED);
    if (actual == 0 || actual >= buffer.size()) windows_error("无法确认资源缓存路径");
    if (comparable_path(std::wstring(buffer.data(), actual)) != comparable_path(expected.native()))
        throw std::runtime_error("资源缓存最终路径与预期不一致");
}

std::vector<Handle> prepare_directories(const std::filesystem::path& directory) {
    std::vector<Handle> pins;
    auto current = directory.root_path();
    std::vector<std::filesystem::path> paths{current};
    for (const auto& component : directory.relative_path()) {
        if (component.empty() || component == L"." || component == L"..")
            throw std::runtime_error("资源缓存目录组件无效");
        const auto name = component.native();
        if (name.back() == L'.' || name.back() == L' ' || name.find_first_of(L"<>:\"|?*") != std::wstring::npos)
            throw std::runtime_error("资源缓存目录名称无效");
        current /= component;
        paths.push_back(current);
    }
    for (const auto& path : paths) {
        if (!CreateDirectoryW(path.c_str(), nullptr)) {
            const DWORD error = GetLastError();
            if (error != ERROR_ALREADY_EXISTS && error != ERROR_ACCESS_DENIED)
                windows_error("无法创建 OCR 资源缓存目录", error);
        }
        Handle pin(CreateFileW(path.c_str(), FILE_READ_ATTRIBUTES, FILE_SHARE_READ,
            nullptr, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (pin.get() == INVALID_HANDLE_VALUE) windows_error("无法固定 OCR 资源缓存目录");
        verify_handle_path(pin.get(), path, true);
        pins.push_back(std::move(pin));
    }
    return pins;
}

class CacheMutex {
public:
    explicit CacheMutex(const std::filesystem::path& directory) {
        const auto canonical = comparable_path(directory.native());
        const auto* bytes = reinterpret_cast<const unsigned char*>(canonical.data());
        const auto digest = sha256({bytes, canonical.size() * sizeof(wchar_t)});
        const std::wstring name = L"Local\\NovaLoginOcrCache-" + std::wstring(digest.begin(), digest.end());
        handle_.reset(CreateMutexW(nullptr, FALSE, name.c_str()));
        if (!handle_) windows_error("无法同步 OCR 资源准备");
        const DWORD result = WaitForSingleObject(handle_.get(), 30000);
        if (result != WAIT_OBJECT_0 && result != WAIT_ABANDONED)
            throw std::runtime_error("OCR 资源正在由其他进程准备，请稍后重试");
        acquired_ = true;
    }
    ~CacheMutex() { if (acquired_) ReleaseMutex(handle_.get()); }
    CacheMutex(const CacheMutex&) = delete;
    CacheMutex& operator=(const CacheMutex&) = delete;
private:
    Handle handle_;
    bool acquired_{};
};

Handle pin_file(const std::filesystem::path& path) {
    Handle handle(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                              FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (handle.get() == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND) return {};
        windows_error("无法固定 OCR 运行库文件", error);
    }
    verify_handle_path(handle.get(), path, false);
    return handle;
}

bool verified_file(HANDLE file, const embedded::Resource& item) {
    LARGE_INTEGER length{};
    if (!GetFileSizeEx(file, &length)) windows_error("无法读取 OCR 运行库大小");
    if (length.QuadPart < 0 || static_cast<std::uint64_t>(length.QuadPart) != item.size) return false;
    Sha256 hash;
    std::array<unsigned char, 65536> buffer{};
    for (;;) {
        DWORD read{};
        if (!ReadFile(file, buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr))
            windows_error("无法校验 OCR 运行库文件");
        if (read == 0) break;
        hash.add(buffer.data(), read);
    }
    return hash.finish() == item.sha256;
}

struct TemporaryFile {
    std::filesystem::path path;
    bool owned{};
    bool committed{};
    ~TemporaryFile() { if (owned && !committed) DeleteFileW(path.c_str()); }
};

std::wstring temporary_suffix() {
    std::array<unsigned char, 16> bytes{};
    if (BCryptGenRandom(nullptr, bytes.data(), static_cast<ULONG>(bytes.size()),
                         BCRYPT_USE_SYSTEM_PREFERRED_RNG) < 0)
        throw std::runtime_error("无法生成资源临时文件名称");
    constexpr wchar_t digits[] = L"0123456789abcdef";
    std::wstring result;
    for (const auto byte : bytes) { result.push_back(digits[byte >> 4U]); result.push_back(digits[byte & 0x0FU]); }
    return result;
}

void extract_file(const std::filesystem::path& destination, EmbeddedBytes bytes) {
    TemporaryFile temporary;
    temporary.path = destination;
    temporary.path += L".tmp-" + temporary_suffix();
    Handle file(CreateFileW(temporary.path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW,
                             FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) windows_error("无法创建 OCR 运行库临时文件");
    temporary.owned = true;
    verify_handle_path(file.get(), temporary.path, false);
    std::size_t offset = 0;
    while (offset < bytes.size) {
        DWORD wrote{};
        const auto amount = static_cast<DWORD>(std::min<std::size_t>(65536, bytes.size - offset));
        if (!WriteFile(file.get(), bytes.data + offset, amount, &wrote, nullptr))
            windows_error("写入 OCR 运行库失败");
        if (wrote == 0) throw std::runtime_error("写入 OCR 运行库未取得进展");
        offset += wrote;
    }
    if (!FlushFileBuffers(file.get())) windows_error("刷新 OCR 运行库文件失败");
    const auto raw = file.release();
    if (!CloseHandle(raw)) windows_error("关闭 OCR 运行库文件失败");
    if (!MoveFileExW(temporary.path.c_str(), destination.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        windows_error("替换 OCR 运行库缓存失败");
    temporary.committed = true;
}

} // namespace

struct BundledOcrAssets::Impl {
    EmbeddedBytes model;
    EmbeddedBytes configuration;
    std::filesystem::path directory;
    std::vector<Handle> directory_pins;
    std::vector<Handle> file_pins;

    explicit Impl(std::filesystem::path root) {
        model = resource(embedded::model);
        configuration = resource(embedded::configuration);
        if (!is_hex(embedded::bundle_id, 16, 64)) throw std::runtime_error("内置资源版本无效");
        if (root.empty()) root = executable_directory() / L"data" / L"runtime";
        directory = full_path(root / embedded::bundle_id);
        CacheMutex mutex(directory);
        directory_pins = prepare_directories(directory);
        for (const auto& item : embedded::runtime_files) {
            const auto bytes = resource(item);
            const auto path = directory / safe_filename(item.filename);
            auto pin = pin_file(path);
            if (!pin || !verified_file(pin.get(), item)) {
                pin.reset();
                extract_file(path, bytes);
                pin = pin_file(path);
                if (!pin || !verified_file(pin.get(), item))
                    throw std::runtime_error("新建 OCR 运行库缓存校验失败");
            }
            file_pins.push_back(std::move(pin));
        }
    }
};

BundledOcrAssets::BundledOcrAssets(std::filesystem::path root)
    : impl_(std::make_unique<Impl>(std::move(root))) {}
BundledOcrAssets::~BundledOcrAssets() = default;
BundledOcrAssets::BundledOcrAssets(BundledOcrAssets&&) noexcept = default;
BundledOcrAssets& BundledOcrAssets::operator=(BundledOcrAssets&&) noexcept = default;
EmbeddedBytes BundledOcrAssets::model() const {
    if (!impl_) throw std::runtime_error("OCR 资源对象已移动");
    return impl_->model;
}
EmbeddedBytes BundledOcrAssets::configuration() const {
    if (!impl_) throw std::runtime_error("OCR 资源对象已移动");
    return impl_->configuration;
}
const std::filesystem::path& BundledOcrAssets::runtime_directory() const {
    if (!impl_) throw std::runtime_error("OCR 资源对象已移动");
    return impl_->directory;
}

} // namespace nova
