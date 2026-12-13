#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include "system_integration.hpp"

#include <windows.h>
#include <shellapi.h>
#include <wincrypt.h>
#include <windns.h>

#include "../third_party/json.hpp"

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <cwctype>
#include <filesystem>
#include <fstream>
#include <limits>
#include <sstream>
#include <stdexcept>
#include <utility>
#include <vector>

namespace nova {
namespace {
using Json = nlohmann::json;
namespace fs = std::filesystem;
constexpr char domain[] = "x19obtcore.nie.netease.com";
constexpr char beginMarker[] = "# BEGIN NOVA LOGIN";
constexpr char endMarker[] = "# END NOVA LOGIN";
constexpr std::size_t maxHostsSize = 8 * 1024 * 1024;

std::runtime_error failure(const std::string& message, DWORD error = GetLastError()) {
    return std::runtime_error(message + " (Windows error " + std::to_string(error) + ")");
}

class Handle {
public:
    explicit Handle(HANDLE handle = INVALID_HANDLE_VALUE) : handle_(handle) {}
    ~Handle() { if (handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr) CloseHandle(handle_); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    HANDLE get() const { return handle_; }
private:
    HANDLE handle_;
};

struct CertStoreCloser { void operator()(void* value) const { if (value) CertCloseStore(value, 0); } };
using CertStore = std::unique_ptr<void, CertStoreCloser>;
struct CertContextCloser { void operator()(const CERT_CONTEXT* value) const { if (value) CertFreeCertificateContext(value); } };
using CertContext = std::unique_ptr<const CERT_CONTEXT, CertContextCloser>;
struct RegCloser { void operator()(HKEY value) const { if (value) RegCloseKey(value); } };
using RegKey = std::unique_ptr<std::remove_pointer_t<HKEY>, RegCloser>;

fs::path data_path() { return fs::path(executable_directory()) / L"data"; }
fs::path state_path() { return data_path() / L"redirect-state.json"; }

fs::path hosts_path() {
    std::vector<wchar_t> buffer(MAX_PATH);
    for (;;) {
        const UINT length = GetWindowsDirectoryW(buffer.data(), static_cast<UINT>(buffer.size()));
        if (!length) throw failure("无法定位 Windows 目录");
        if (length < buffer.size()) return fs::path(std::wstring(buffer.data(), length)) / L"System32/drivers/etc/hosts";
        buffer.resize(static_cast<std::size_t>(length) + 1);
    }
}

std::string read_file(const fs::path& path, std::size_t limit = maxHostsSize) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream) throw std::runtime_error("无法读取文件：" + path.u8string());
    stream.seekg(0, std::ios::end);
    const auto size = stream.tellg();
    if (size < 0 || static_cast<std::uint64_t>(size) > limit) throw std::runtime_error("文件大小超出限制：" + path.u8string());
    stream.seekg(0);
    std::string result(static_cast<std::size_t>(size), '\0');
    if (!result.empty() && !stream.read(result.data(), static_cast<std::streamsize>(result.size())))
        throw std::runtime_error("读取文件不完整：" + path.u8string());
    return result;
}

void write_regular_file(const fs::path& path, const std::string& bytes) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    if (!stream) throw std::runtime_error("无法写入文件：" + path.u8string());
    stream.write(bytes.data(), static_cast<std::streamsize>(bytes.size()));
    stream.flush();
    if (!stream) throw std::runtime_error("文件写入失败：" + path.u8string());
}

void save_state(const Json& value) {
    fs::create_directories(data_path());
    const auto temporary = data_path() / L"redirect-state.json.new";
    write_regular_file(temporary, value.dump(2) + "\n");
    if (!MoveFileExW(temporary.c_str(), state_path().c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        throw failure("无法保存网络恢复记录");
}

// File operations are supplied by the still-open, write-exclusive handle. Keeping
// the complete-write and rollback logic separate also permits failure tests that
// never open the system hosts file.
template <typename Operations>
void write_contents(const std::string& bytes, Operations& operations) {
    if (!operations.rewind()) throw failure("无法定位 hosts 写入位置");
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        const auto remaining = static_cast<DWORD>(bytes.size() - offset);
        DWORD count = 0;
        if (!operations.write(bytes.data() + offset, remaining, count))
            throw failure("写入 hosts 失败");
        if (!count || count > remaining) throw failure("写入 hosts 不完整", ERROR_WRITE_FAULT);
        offset += count;
    }
    if (!operations.truncate()) throw failure("截断 hosts 失败");
    if (!operations.flush()) throw failure("保存 hosts 失败");
}

template <typename Operations>
void replace_verified_contents(const std::string& original, const std::string& replacement, Operations& operations) {
    try { write_contents(replacement, operations); }
    catch (const std::exception& error) {
        const std::string reason = error.what();
        // The same handle still excludes other writers. Restore only the exact
        // original bytes that were verified before the first write.
        try { write_contents(original, operations); }
        catch (const std::exception& rollback) {
            throw std::runtime_error(reason + "；hosts 原字节回滚失败，未清理恢复记录：" + rollback.what());
        }
        throw std::runtime_error(reason + "；已回滚 hosts 原字节，请重试本次操作");
    }
}

struct HostsFileOperations {
    HANDLE file;
    bool rewind() {
        LARGE_INTEGER zero{};
        return SetFilePointerEx(file, zero, nullptr, FILE_BEGIN) != FALSE;
    }
    bool write(const char* bytes, DWORD length, DWORD& count) { return WriteFile(file, bytes, length, &count, nullptr) != FALSE; }
    bool truncate() { return SetEndOfFile(file) != FALSE; }
    bool flush() { return FlushFileBuffers(file) != FALSE; }
};

// Replace the contents in place, retaining the system file's ACL and attributes.
// Refuse to overwrite an independently changed hosts file.
void replace_hosts(const std::string& expected, const std::string& replacement) {
    if (replacement.size() > maxHostsSize) throw std::runtime_error("更新后的 hosts 文件超出大小限制，未作修改");
    const auto path = hosts_path();
    Handle file(CreateFileW(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ,
                            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE)
        throw failure("无法写入 hosts，请以管理员身份运行；也请检查 hosts 是否被其他程序锁定");
    LARGE_INTEGER length{};
    if (!GetFileSizeEx(file.get(), &length) || length.QuadPart < 0 || static_cast<std::uint64_t>(length.QuadPart) > maxHostsSize)
        throw failure("hosts 文件大小无效");
    std::string current(static_cast<std::size_t>(length.QuadPart), '\0');
    DWORD count = 0;
    if (!current.empty() && (!ReadFile(file.get(), current.data(), static_cast<DWORD>(current.size()), &count, nullptr) || count != current.size()))
        throw failure("读取 hosts 不完整");
    if (current != expected) throw std::runtime_error("hosts 已被其他程序修改，请重试本次操作");
    HostsFileOperations operations{file.get()};
    replace_verified_contents(current, replacement, operations);
}

struct HostsText {
    enum class Encoding { bytes, utf16le, utf16be } encoding = Encoding::bytes;
    std::string bom;
    std::string text;

    static HostsText decode(const std::string& bytes) {
        HostsText result;
        if (bytes.size() >= 2 && ((static_cast<unsigned char>(bytes[0]) == 0xff && static_cast<unsigned char>(bytes[1]) == 0xfe) ||
                                  (static_cast<unsigned char>(bytes[0]) == 0xfe && static_cast<unsigned char>(bytes[1]) == 0xff))) {
            result.encoding = static_cast<unsigned char>(bytes[0]) == 0xff ? Encoding::utf16le : Encoding::utf16be;
            result.bom = bytes.substr(0, 2);
            if ((bytes.size() - 2) % 2) throw std::runtime_error("hosts 的 UTF-16 编码损坏，未作修改");
            // Retain every UTF-16 code unit in a reversible UTF-8 representation.
            std::wstring wide;
            for (std::size_t i = 2; i < bytes.size(); i += 2) {
                const auto a = static_cast<unsigned char>(bytes[i]);
                const auto b = static_cast<unsigned char>(bytes[i + 1]);
                wide.push_back(static_cast<wchar_t>(result.encoding == Encoding::utf16le ? a | (b << 8) : (a << 8) | b));
            }
            if (!wide.empty()) {
                const int required = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()), nullptr, 0, nullptr, nullptr);
                if (!required) throw std::runtime_error("hosts 的 UTF-16 编码无效，未作修改");
                result.text.resize(static_cast<std::size_t>(required));
                if (!WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, wide.data(), static_cast<int>(wide.size()), result.text.data(), required, nullptr, nullptr))
                    throw failure("hosts 编码转换失败");
            }
        } else {
            const bool utf8bom = bytes.size() >= 3 && static_cast<unsigned char>(bytes[0]) == 0xef &&
                static_cast<unsigned char>(bytes[1]) == 0xbb && static_cast<unsigned char>(bytes[2]) == 0xbf;
            result.bom = utf8bom ? bytes.substr(0, 3) : "";
            result.text = bytes.substr(result.bom.size());
        }
        return result;
    }

    std::string encode() const {
        if (encoding == Encoding::bytes) return bom + text;
        if (text.empty()) return bom;
        const int required = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), nullptr, 0);
        if (!required) throw std::runtime_error("hosts 的 UTF-8 中间数据无效，未作修改");
        std::wstring wide(static_cast<std::size_t>(required), L'\0');
        if (!MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text.data(), static_cast<int>(text.size()), wide.data(), required))
            throw failure("hosts 编码转换失败");
        std::string result = bom;
        result.reserve(bom.size() + wide.size() * 2);
        for (const wchar_t c : wide) {
            const char lo = static_cast<char>(c & 0xff), hi = static_cast<char>((c >> 8) & 0xff);
            result.push_back(encoding == Encoding::utf16le ? lo : hi);
            result.push_back(encoding == Encoding::utf16le ? hi : lo);
        }
        return result;
    }
};

std::string lowercase(std::string value) {
    for (char& c : value) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return value;
}

bool is_target_mapping(const std::string& text) {
    std::istringstream lines(text);
    std::string line;
    while (std::getline(lines, line)) {
        line.erase(line.find('#') == std::string::npos ? line.size() : line.find('#'));
        std::istringstream fields(line);
        std::string address, name;
        if (!(fields >> address)) continue;
        while (fields >> name) {
            name = lowercase(name);
            if (!name.empty() && name.back() == '.') name.pop_back();
            if (name == domain) return true;
        }
    }
    return false;
}

bool has_marker(const std::string& text) {
    return text.find(beginMarker) != std::string::npos || text.find(endMarker) != std::string::npos;
}

std::string remove_own_block(const std::string& text, bool removeSeparator) {
    const auto begin = text.find(beginMarker);
    const auto end = text.find(endMarker);
    if (begin == std::string::npos && end == std::string::npos) return text;
    if (begin == std::string::npos || end == std::string::npos || end < begin ||
        text.find(beginMarker, begin + 1) != std::string::npos || text.find(endMarker, end + 1) != std::string::npos)
        throw std::runtime_error("hosts 中 Nova 标记不完整或重复，请检查标记之间的内容后重试恢复");
    if ((begin && text[begin - 1] != '\n') || (end && text[end - 1] != '\n'))
        throw std::runtime_error("hosts 中 Nova 标记不位于独立行，未自动修改");
    auto owned = text.substr(begin, end - begin);
    owned.erase(std::remove(owned.begin(), owned.end(), '\r'), owned.end());
    if (owned != std::string(beginMarker) + "\n127.0.0.1 " + domain + "\n")
        throw std::runtime_error("hosts 中 Nova 标记之间的内容已被修改，未自动删除这些内容");
    std::size_t first = begin;
    std::size_t last = end + std::char_traits<char>::length(endMarker);
    if (last < text.size() && text[last] == '\r') ++last;
    if (last < text.size() && text[last] == '\n') ++last;
    else if (last < text.size()) throw std::runtime_error("hosts 中 Nova 结束标记后存在未知内容，未自动修改");
    if (removeSeparator && first) {
        if (text[first - 1] == '\n') --first;
        if (first && text[first - 1] == '\r') --first;
    }
    return text.substr(0, first) + text.substr(last);
}

void flush_dns() {
    HMODULE module = LoadLibraryW(L"dnsapi.dll");
    if (!module) throw failure("hosts 已更新，但无法加载 DNS 刷新组件");
    using Flush = BOOL(WINAPI*)();
    const auto address = GetProcAddress(module, "DnsFlushResolverCache");
    Flush flush = nullptr;
    static_assert(sizeof(flush) == sizeof(address), "Windows function pointer size mismatch");
    std::memcpy(&flush, &address, sizeof(flush));
    const BOOL ok = flush ? flush() : FALSE;
    const DWORD error = ok ? ERROR_SUCCESS : GetLastError();
    FreeLibrary(module);
    if (!ok) throw failure("hosts 已更新，但刷新 DNS 缓存失败", error);
}

CertStore open_root() {
    auto store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0,
                              CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_OPEN_EXISTING_FLAG, L"ROOT");
    if (!store) throw failure("无法打开当前用户的根证书存储");
    return CertStore(store);
}

std::vector<BYTE> decode_pem(const std::string& pem) {
    if (pem.empty() || pem.size() > 128 * 1024) throw std::runtime_error("代理证书为空或超出大小限制");
    DWORD length = 0;
    if (!CryptStringToBinaryA(pem.data(), static_cast<DWORD>(pem.size()), CRYPT_STRING_BASE64HEADER, nullptr, &length, nullptr, nullptr))
        throw failure("代理证书 PEM 格式无效");
    std::vector<BYTE> result(length);
    if (!CryptStringToBinaryA(pem.data(), static_cast<DWORD>(pem.size()), CRYPT_STRING_BASE64HEADER, result.data(), &length, nullptr, nullptr))
        throw failure("代理证书解码失败");
    result.resize(length);
    return result;
}

std::string certificate_hash(PCCERT_CONTEXT certificate) {
    DWORD length = 0;
    if (!CertGetCertificateContextProperty(certificate, CERT_SHA1_HASH_PROP_ID, nullptr, &length))
        throw failure("无法计算代理证书指纹");
    std::vector<BYTE> bytes(length);
    if (!CertGetCertificateContextProperty(certificate, CERT_SHA1_HASH_PROP_ID, bytes.data(), &length))
        throw failure("无法读取代理证书指纹");
    constexpr char hex[] = "0123456789ABCDEF";
    std::string result;
    for (DWORD i = 0; i < length; ++i) { result += hex[bytes[i] >> 4]; result += hex[bytes[i] & 15]; }
    return result;
}

std::vector<BYTE> hash_bytes(const std::string& hex) {
    if (hex.size() != 40) throw std::runtime_error("网络恢复记录中的证书指纹无效");
    auto value = [](char c) -> unsigned {
        if (c >= '0' && c <= '9') return static_cast<unsigned>(c - '0');
        if (c >= 'A' && c <= 'F') return static_cast<unsigned>(c - 'A' + 10);
        if (c >= 'a' && c <= 'f') return static_cast<unsigned>(c - 'a' + 10);
        throw std::runtime_error("网络恢复记录中的证书指纹无效");
    };
    std::vector<BYTE> result(20);
    for (std::size_t i = 0; i < result.size(); ++i) result[i] = static_cast<BYTE>((value(hex[2*i]) << 4) | value(hex[2*i+1]));
    return result;
}

CertContext find_certificate(HCERTSTORE store, const std::string& hash) {
    auto bytes = hash_bytes(hash);
    CRYPT_HASH_BLOB blob{static_cast<DWORD>(bytes.size()), bytes.data()};
    return CertContext(CertFindCertificateInStore(store, X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &blob, nullptr));
}

void remove_certificate(const std::string& hash) {
    auto store = open_root();
    auto context = find_certificate(store.get(), hash);
    if (!context) return;
    // CertDeleteCertificateFromStore consumes the supplied context even on error.
    auto raw = context.release();
    if (!CertDeleteCertificateFromStore(raw)) throw failure("无法移除本次添加的代理证书，请重试恢复网络");
}

Json load_state() {
    Json state;
    try { state = Json::parse(read_file(state_path(), 64 * 1024)); }
    catch (const std::exception&) { throw std::runtime_error("网络恢复记录损坏，未自动删除任何证书"); }
    if (!state.is_object() || state.value("version", 0) != 1 || !state.contains("certificate_sha1") ||
        !state["certificate_sha1"].is_string() || !state.contains("certificate_owned") || !state["certificate_owned"].is_boolean())
        throw std::runtime_error("网络恢复记录格式无效，未自动删除任何证书");
    hash_bytes(state["certificate_sha1"].get<std::string>());
    return state;
}

template <typename FlushDns, typename RemoveCertificate, typename RemoveState>
void finish_cleanup(bool hostsChanged, bool hasState, FlushDns&& flushDns,
                    RemoveCertificate&& removeCertificate, RemoveState&& removeState) {
    // A previous attempt may have removed the block but failed to flush DNS.
    // A surviving journal requires another flush before trust/journal removal.
    if (hostsChanged || hasState) flushDns();
    removeCertificate();
    removeState();
}

void verify_pending_hosts(const Json* state, const std::string& current, const std::string& original) {
    if (!state || !state->value("hosts_write_pending", false)) return;
    // A crash or failed write/rollback may leave no recognizable marker at all.
    // During this narrow phase only exact pre-write or fully-written bytes are
    // safe to clean automatically. Preserve the journal on every other shape.
    auto expected = HostsText::decode(original);
    const std::string newline = expected.text.find("\r\n") != std::string::npos ? "\r\n" : "\n";
    if (!expected.text.empty() && expected.text.back() != '\n') expected.text += newline;
    expected.text += std::string(beginMarker) + newline + "127.0.0.1 " + domain + newline + endMarker + newline;
    if (current != original && current != expected.encode())
        throw std::runtime_error("上次 hosts 写入未完成且原字节回滚未确认，已保留恢复记录和 hosts.before 备份；请核对 hosts 后重试恢复");
}

void cleanup(const Json* state) {
    const auto before = read_file(hosts_path());
    if (state && state->value("hosts_cleanup_pending", false)) {
        const auto previous = read_file(data_path() / L"hosts.cleanup-before");
        const auto intended = read_file(data_path() / L"hosts.cleanup-after");
        if (before != previous && before != intended)
            throw std::runtime_error("上次 hosts 恢复写入未完成且原字节回滚未确认，已保留恢复记录和 hosts.cleanup-before 备份；请核对 hosts 后重试恢复");
    }
    if (state && state->value("hosts_write_pending", false))
        verify_pending_hosts(state, before, read_file(data_path() / L"hosts.before"));
    auto hosts = HostsText::decode(before);
    bool removeSeparator = false;
    if (state && state->value("separator_added", false)) {
        // Remove an appended separator only while the preceding original text
        // still matches the byte-for-byte backup. Other edits remain untouched.
        try {
            const auto original = HostsText::decode(read_file(data_path() / L"hosts.before"));
            const auto marker = hosts.text.find(beginMarker);
            if (marker != std::string::npos) {
                auto prefix = hosts.text.substr(0, marker);
                if (!prefix.empty() && prefix.back() == '\n') prefix.pop_back();
                if (!prefix.empty() && prefix.back() == '\r') prefix.pop_back();
                removeSeparator = prefix == original.text;
            }
        } catch (const std::exception&) { /* Keep the separator if backup is unavailable. */ }
    }
    const auto restored = remove_own_block(hosts.text, removeSeparator);
    const bool hostsChanged = restored != hosts.text;
    if (hostsChanged) {
        hosts.text = restored;
        const auto replacement = hosts.encode();
        Json recoveryState;
        if (state) {
            // Journal both exact endpoints before an in-place recovery write.
            // A second failure must not turn marker absence into false success.
            write_regular_file(data_path() / L"hosts.cleanup-before", before);
            write_regular_file(data_path() / L"hosts.cleanup-after", replacement);
            recoveryState = *state;
            recoveryState["hosts_cleanup_pending"] = true;
            save_state(recoveryState);
        }
        replace_hosts(before, replacement);
        if (state) {
            recoveryState["hosts_cleanup_pending"] = false;
            save_state(recoveryState);
        }
    }
    finish_cleanup(hostsChanged, state != nullptr, [] { flush_dns(); }, [&] {
        if (state && state->value("certificate_owned", false)) remove_certificate(state->at("certificate_sha1").get<std::string>());
    }, [&] {
        if (state) {
            std::error_code error;
            fs::remove(state_path(), error);
            if (error) throw std::runtime_error("网络配置已恢复，但无法删除恢复记录：" + error.message());
        }
    });
}

std::wstring registry_string(HKEY key, const wchar_t* name) {
    DWORD type = 0, size = 0;
    if (RegQueryValueExW(key, name, nullptr, &type, nullptr, &size) != ERROR_SUCCESS ||
        (type != REG_SZ && type != REG_EXPAND_SZ) || size > 1024 * 1024) return {};
    std::vector<wchar_t> buffer(size / sizeof(wchar_t) + 1, L'\0');
    if (RegQueryValueExW(key, name, nullptr, &type, reinterpret_cast<BYTE*>(buffer.data()), &size) != ERROR_SUCCESS) return {};
    std::wstring result(buffer.data());
    if (type == REG_EXPAND_SZ) {
        const DWORD required = ExpandEnvironmentStringsW(result.c_str(), nullptr, 0);
        if (required && required < 1024 * 1024) {
            std::vector<wchar_t> expanded(required);
            if (ExpandEnvironmentStringsW(result.c_str(), expanded.data(), required)) result = expanded.data();
        }
    }
    return result;
}

bool is_launcher(const fs::path& path) {
    std::error_code error;
    if (!fs::is_regular_file(path, error)) return false;
    std::wstring filename = path.filename().wstring();
    std::transform(filename.begin(), filename.end(), filename.begin(), [](wchar_t c) { return static_cast<wchar_t>(towlower(c)); });
    return filename == L"wpflauncher.exe";
}

std::wstring launcher_from_uninstall(HKEY hive, REGSAM view) {
    HKEY raw = nullptr;
    if (RegOpenKeyExW(hive, L"Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall", 0, KEY_READ | view, &raw) != ERROR_SUCCESS) return {};
    RegKey parent(raw);
    for (DWORD i = 0;; ++i) {
        std::vector<wchar_t> name(512);
        DWORD length = static_cast<DWORD>(name.size());
        LONG status = RegEnumKeyExW(parent.get(), i, name.data(), &length, nullptr, nullptr, nullptr, nullptr);
        if (status == ERROR_NO_MORE_ITEMS) break;
        if (status != ERROR_SUCCESS) continue;
        HKEY childRaw = nullptr;
        if (RegOpenKeyExW(parent.get(), name.data(), 0, KEY_READ | view, &childRaw) != ERROR_SUCCESS) continue;
        RegKey child(childRaw);
        const auto location = registry_string(child.get(), L"InstallLocation");
        if (!location.empty()) {
            const auto candidate = fs::path(location) / L"WPFLauncher.exe";
            if (is_launcher(candidate)) return candidate.wstring();
        }
        auto icon = registry_string(child.get(), L"DisplayIcon");
        if (icon.empty()) continue;
        if (icon.front() == L'"') {
            const auto close = icon.find(L'"', 1);
            if (close != std::wstring::npos) icon = icon.substr(1, close - 1);
        } else {
            const auto comma = icon.rfind(L',');
            if (comma != std::wstring::npos) icon.resize(comma);
        }
        if (is_launcher(fs::path(icon))) return icon;
    }
    return {};
}
} // namespace

std::wstring executable_directory() {
    std::vector<wchar_t> buffer(1024);
    for (;;) {
        const DWORD length = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
        if (!length) throw failure("无法定位程序目录");
        if (length < buffer.size() - 1) return fs::path(std::wstring(buffer.data(), length)).parent_path().wstring();
        if (buffer.size() >= 32768) throw std::runtime_error("程序路径过长");
        buffer.resize(buffer.size() * 2);
    }
}

bool is_admin() {
    SID_IDENTIFIER_AUTHORITY authority = SECURITY_NT_AUTHORITY;
    PSID administrators = nullptr;
    if (!AllocateAndInitializeSid(&authority, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                 0, 0, 0, 0, 0, 0, &administrators)) return false;
    BOOL member = FALSE;
    const BOOL success = CheckTokenMembership(nullptr, administrators, &member);
    FreeSid(administrators);
    return success && member;
}

std::wstring discover_launcher() {
    for (HKEY hive : {HKEY_CURRENT_USER, HKEY_LOCAL_MACHINE}) {
        for (REGSAM view : {static_cast<REGSAM>(KEY_WOW64_32KEY), static_cast<REGSAM>(KEY_WOW64_64KEY)}) {
            auto result = launcher_from_uninstall(hive, view);
            if (!result.empty()) return result;
        }
    }
    const fs::path fallback(L"D:/wangyi MC/MC/WPFLauncher.exe");
    if (is_launcher(fallback)) return fallback.wstring();
    return {};
}

void launch_launcher(const std::wstring& path) {
    if (!is_launcher(fs::path(path))) throw std::runtime_error("请选择有效的 WPFLauncher.exe");
    const auto directory = fs::path(path).parent_path().wstring();
    SHELLEXECUTEINFOW info{};
    info.cbSize = sizeof(info);
    info.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC | SEE_MASK_FLAG_NO_UI;
    info.lpVerb = L"open";
    info.lpFile = path.c_str();
    info.lpDirectory = directory.c_str();
    info.nShow = SW_SHOWNORMAL;
    if (!ShellExecuteExW(&info)) throw failure("启动网易启动器失败");
    Handle process(info.hProcess);
}

struct LoginRedirect::Impl { bool active = false; };

LoginRedirect::LoginRedirect() : impl_(std::make_unique<Impl>()) {}
LoginRedirect::~LoginRedirect() { if (impl_->active) { try { deactivate(); } catch (...) {} } }
bool LoginRedirect::active() const { return impl_->active; }

bool LoginRedirect::has_stale_state() {
    if (fs::exists(state_path())) return true;
    return has_marker(HostsText::decode(read_file(hosts_path())).text);
}

void LoginRedirect::recover() {
    if (fs::exists(state_path())) { const auto state = load_state(); cleanup(&state); }
    else cleanup(nullptr);
}

void LoginRedirect::activate(const std::string& certificatePem) {
    if (impl_->active) throw std::runtime_error("登录代理已开启");
    if (!is_admin()) throw std::runtime_error("修改登录域名需要管理员权限，请以管理员身份运行本程序");
    if (has_stale_state()) throw std::runtime_error("检测到上次运行的恢复记录，请先点击恢复网络");
    const auto before = read_file(hosts_path());
    auto hosts = HostsText::decode(before);
    if (is_target_mapping(hosts.text)) throw std::runtime_error("hosts 已有 x19obtcore.nie.netease.com 映射，请先关闭其他上号器或代理并恢复其网络配置");

    const auto encoded = decode_pem(certificatePem);
    CertContext certificate(CertCreateCertificateContext(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                                        encoded.data(), static_cast<DWORD>(encoded.size())));
    if (!certificate) throw failure("无法解析代理证书");
    const auto hash = certificate_hash(certificate.get());
    auto store = open_root();
    const bool certificateOwned = !find_certificate(store.get(), hash);
    const bool separatorAdded = !hosts.text.empty() && hosts.text.back() != '\n';
    const std::string newline = hosts.text.find("\r\n") != std::string::npos ? "\r\n" : "\n";
    if (separatorAdded) hosts.text += newline;
    hosts.text += std::string(beginMarker) + newline + "127.0.0.1 " + domain + newline + endMarker + newline;

    fs::create_directories(data_path());
    write_regular_file(data_path() / L"hosts.before", before);
    Json state{{"version", 1}, {"certificate_sha1", hash}, {"certificate_owned", certificateOwned},
               {"separator_added", separatorAdded}, {"hosts_intent", true}, {"hosts_write_pending", true}};
    save_state(state);
    // From this point a failed rollback is still an owned active operation.
    // Keep this true until cleanup succeeds so callers retain the live proxy.
    impl_->active = true;
    try {
        if (certificateOwned && !CertAddEncodedCertificateToStore(store.get(), X509_ASN_ENCODING | PKCS_7_ASN_ENCODING,
                                                                 encoded.data(), static_cast<DWORD>(encoded.size()), CERT_STORE_ADD_NEW, nullptr))
            throw failure("无法信任本次代理证书");
        replace_hosts(before, hosts.encode());
        state["hosts_write_pending"] = false;
        save_state(state);
        flush_dns();
        impl_->active = true;
    } catch (const std::exception& error) {
        const std::string original = error.what();
        try { cleanup(&state); impl_->active = false; }
        catch (const std::exception& rollback) { throw std::runtime_error(original + "；自动恢复未完成：" + rollback.what()); }
        throw std::runtime_error(original);
    }
}

void LoginRedirect::deactivate() {
    if (fs::exists(state_path())) { const auto state = load_state(); cleanup(&state); }
    else if (impl_->active) cleanup(nullptr);
    impl_->active = false;
}

} // namespace nova
