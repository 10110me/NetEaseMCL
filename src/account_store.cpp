#include "account_store.hpp"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include "../third_party/json.hpp"
#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <memory>
#include <set>
#include <stdexcept>
#include <utility>

namespace nova {
namespace {

using Json = nlohmann::json;
constexpr std::size_t kMaxFileBytes = 16U * 1024U * 1024U;
constexpr std::size_t kMaxAccounts = 1000;
constexpr std::array<unsigned char, 16> kMagic{{
    'N', 'O', 'V', 'A', '-', 'A', 'C', 'C', 'O', 'U', 'N', 'T', 'S', 1, 0, 0}};
constexpr std::array<unsigned char, 20> kEntropy{{
    'n', 'o', 'v', 'a', '.', 'l', 'o', 'g', 'i', 'n', '.', 'a', 'c', 'c', 'o', 'u', 'n', 't', 's', '1'}};

[[noreturn]] void windows_error(const char* action, DWORD error = GetLastError()) {
    throw std::runtime_error(std::string(action) + "（Windows 错误 " +
                             std::to_string(error) + "）");
}

struct HandleCloser {
    void operator()(void* value) const noexcept {
        if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
    }
};
using Handle = std::unique_ptr<void, HandleCloser>;

struct ProtectedBuffer {
    DATA_BLOB value{};
    ~ProtectedBuffer() {
        if (value.pbData) {
            SecureZeroMemory(value.pbData, value.cbData);
            LocalFree(value.pbData);
        }
    }
    ProtectedBuffer() = default;
    ProtectedBuffer(const ProtectedBuffer&) = delete;
    ProtectedBuffer& operator=(const ProtectedBuffer&) = delete;
};

struct ClearString {
    std::string value;
    ~ClearString() {
        if (!value.empty()) SecureZeroMemory(value.data(), value.size());
    }
};

struct TemporaryFile {
    std::filesystem::path path;
    bool owned{};
    bool committed{};
    ~TemporaryFile() {
        if (owned && !committed && !path.empty()) DeleteFileW(path.c_str());
    }
};

void validate_string(const std::string& value, std::size_t maximum,
                     const char* field, bool required = false) {
    if (value.size() > maximum || (required && value.empty()) ||
        value.find('\0') != std::string::npos) {
        throw std::runtime_error(std::string("账号数据字段无效：") + field);
    }
    if (!value.empty() && MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS,
            value.data(), static_cast<int>(value.size()), nullptr, 0) == 0) {
        throw std::runtime_error(std::string("账号数据包含无效 UTF-8：") + field);
    }
}

void validate(const AccountData& data) {
    if (data.accounts.size() > kMaxAccounts) throw std::runtime_error("账号数量超过 1000 个");
    validate_string(data.launcher_path, 32768U * 4U, "launcher_path");
    validate_string(data.selected_account_id, 128, "selected_account_id");
    std::set<std::string> ids;
    for (const auto& account : data.accounts) {
        validate_string(account.id, 128, "id", true);
        if (!std::all_of(account.id.begin(), account.id.end(), [](unsigned char c) {
                return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                       (c >= '0' && c <= '9') || c == '-' || c == '_';
            }) || !ids.insert(account.id).second) {
            throw std::runtime_error("账号 ID 格式无效或重复");
        }
        validate_string(account.name, 1024, "name", true);
        validate_string(account.username, 4096, "username");
        validate_string(account.password, 16384, "password");
        validate_string(account.sauth, 1024U * 1024U, "sauth");
        validate_string(account.updated_at, 128, "updated_at");
        switch (account.kind) {
        case AccountKind::Sauth:
            if (account.sauth.empty()) throw std::runtime_error("Sauth 账号缺少 Sauth");
            break;
        case AccountKind::Password4399:
            if (account.username.empty() || account.password.empty())
                throw std::runtime_error("4399 账号缺少账号或密码");
            break;
        default:
            throw std::runtime_error("不支持的账号类型");
        }
    }
    if (!data.selected_account_id.empty() && ids.count(data.selected_account_id) == 0)
        throw std::runtime_error("已选账号不存在");
}

Json serialize(const AccountData& data) {
    Json accounts = Json::array();
    for (const auto& account : data.accounts) {
        accounts.push_back({{"id", account.id}, {"name", account.name},
            {"kind", account.kind == AccountKind::Sauth ? "sauth" : "4399"},
            {"username", account.username}, {"password", account.password},
            {"sauth", account.sauth}, {"updated_at", account.updated_at}});
    }
    return {{"version", 1}, {"accounts", std::move(accounts)},
            {"launcher_path", data.launcher_path},
            {"selected_account_id", data.selected_account_id}};
}

std::string string_field(const Json& object, const char* name) {
    const auto found = object.find(name);
    if (found == object.end() || !found->is_string())
        throw std::runtime_error(std::string("账号文件字段缺失或类型无效：") + name);
    return found->get<std::string>();
}

AccountData deserialize(const Json& document) {
    if (!document.is_object() || !document.contains("version") ||
        !document["version"].is_number_integer() || document["version"] != 1)
        throw std::runtime_error("不支持的账号文件版本");
    if (!document.contains("accounts") || !document["accounts"].is_array() ||
        document["accounts"].size() > kMaxAccounts)
        throw std::runtime_error("账号文件列表无效");
    AccountData data;
    data.launcher_path = string_field(document, "launcher_path");
    data.selected_account_id = string_field(document, "selected_account_id");
    for (const auto& item : document["accounts"]) {
        if (!item.is_object()) throw std::runtime_error("账号文件条目无效");
        Account account;
        account.id = string_field(item, "id");
        account.name = string_field(item, "name");
        const auto kind = string_field(item, "kind");
        if (kind == "sauth") account.kind = AccountKind::Sauth;
        else if (kind == "4399") account.kind = AccountKind::Password4399;
        else throw std::runtime_error("不支持的账号类型");
        account.username = string_field(item, "username");
        account.password = string_field(item, "password");
        account.sauth = string_field(item, "sauth");
        account.updated_at = string_field(item, "updated_at");
        data.accounts.push_back(std::move(account));
    }
    validate(data);
    return data;
}

std::vector<unsigned char> read_file(const std::filesystem::path& path, bool& missing) {
    missing = false;
    Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) {
            missing = true;
            return {};
        }
        windows_error("无法读取账号文件", error);
    }
    LARGE_INTEGER length{};
    if (!GetFileSizeEx(file.get(), &length)) windows_error("无法获取账号文件大小");
    if (length.QuadPart < static_cast<LONGLONG>(kMagic.size() + 1) ||
        length.QuadPart > static_cast<LONGLONG>(kMaxFileBytes))
        throw std::runtime_error("账号文件大小无效");
    std::vector<unsigned char> bytes(static_cast<std::size_t>(length.QuadPart));
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        DWORD got{};
        const auto amount = static_cast<DWORD>(std::min<std::size_t>(65536, bytes.size() - offset));
        if (!ReadFile(file.get(), bytes.data() + offset, amount, &got, nullptr))
            windows_error("读取账号文件失败");
        if (got == 0) throw std::runtime_error("账号文件在读取时被截断");
        offset += got;
    }
    return bytes;
}

void write_atomic(const std::filesystem::path& destination,
                  const std::vector<unsigned char>& bytes) {
    const auto directory = destination.parent_path();
    if (!directory.empty()) {
        std::error_code error;
        std::filesystem::create_directories(directory, error);
        if (error) throw std::runtime_error("无法创建账号存储目录（错误 " +
                                            std::to_string(error.value()) + "）");
    }
    TemporaryFile temporary;
    temporary.path = destination;
    const auto suffix = new_account_id();
    temporary.path += L".tmp-" + std::wstring(suffix.begin(), suffix.end());
    Handle file(CreateFileW(temporary.path.c_str(), GENERIC_WRITE, 0, nullptr,
                            CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr));
    if (file.get() == INVALID_HANDLE_VALUE) windows_error("无法创建账号临时文件");
    temporary.owned = true;
    std::size_t offset = 0;
    while (offset < bytes.size()) {
        DWORD wrote{};
        const auto amount = static_cast<DWORD>(std::min<std::size_t>(65536, bytes.size() - offset));
        if (!WriteFile(file.get(), bytes.data() + offset, amount, &wrote, nullptr))
            windows_error("写入账号文件失败");
        if (wrote == 0) throw std::runtime_error("写入账号文件未取得进展");
        offset += wrote;
    }
    if (!FlushFileBuffers(file.get())) windows_error("刷新账号文件失败");
    const auto raw = file.release();
    if (!CloseHandle(raw)) windows_error("关闭账号临时文件失败");
    if (!MoveFileExW(temporary.path.c_str(), destination.c_str(),
                     MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
        windows_error("替换账号文件失败");
    temporary.committed = true;
}

DATA_BLOB entropy_blob() {
    return {static_cast<DWORD>(kEntropy.size()), const_cast<BYTE*>(kEntropy.data())};
}

} // namespace

AccountStore::AccountStore(std::filesystem::path file) : file_(std::move(file)) {
    if (file_.empty() || file_.filename().empty()) throw std::runtime_error("账号文件路径为空");
}

AccountData AccountStore::load() const {
    bool missing = false;
    auto bytes = read_file(file_, missing);
    if (missing) return {};
    if (!std::equal(kMagic.begin(), kMagic.end(), bytes.begin()))
        throw std::runtime_error("账号文件格式无效，请保留原文件后恢复备份");
    DATA_BLOB encrypted{static_cast<DWORD>(bytes.size() - kMagic.size()),
                        bytes.data() + kMagic.size()};
    auto entropy = entropy_blob();
    ProtectedBuffer plain;
    if (!CryptUnprotectData(&encrypted, nullptr, &entropy, nullptr, nullptr,
                            CRYPTPROTECT_UI_FORBIDDEN, &plain.value))
        windows_error("账号文件无法解密（需要原 Windows 用户，或文件已损坏）");
    if (plain.value.cbData == 0 || plain.value.cbData > kMaxFileBytes)
        throw std::runtime_error("账号文件解密后的大小无效");
    try {
        auto document = Json::parse(plain.value.pbData, plain.value.pbData + plain.value.cbData);
        return deserialize(document);
    } catch (const Json::exception&) {
        throw std::runtime_error("账号文件内容无法解析，请保留原文件后恢复备份");
    }
}

void AccountStore::save(const AccountData& data) const {
    validate(data);
    ClearString plain{serialize(data).dump()};
    if (plain.value.size() > kMaxFileBytes - 65536)
        throw std::runtime_error("账号数据超过存储大小限制");
    DATA_BLOB input{static_cast<DWORD>(plain.value.size()),
                    reinterpret_cast<BYTE*>(plain.value.data())};
    auto entropy = entropy_blob();
    ProtectedBuffer encrypted;
    if (!CryptProtectData(&input, L"nova login accounts v1", &entropy, nullptr, nullptr,
                          CRYPTPROTECT_UI_FORBIDDEN, &encrypted.value))
        windows_error("账号数据加密失败");
    if (encrypted.value.cbData > kMaxFileBytes - kMagic.size())
        throw std::runtime_error("加密账号数据超过存储大小限制");
    std::vector<unsigned char> bytes(kMagic.begin(), kMagic.end());
    bytes.insert(bytes.end(), encrypted.value.pbData,
                  encrypted.value.pbData + encrypted.value.cbData);
    write_atomic(file_, bytes);
}

const std::filesystem::path& AccountStore::path() const noexcept { return file_; }

std::string new_account_id() {
    std::array<unsigned char, 16> bytes{};
    const NTSTATUS status = BCryptGenRandom(nullptr, bytes.data(),
        static_cast<ULONG>(bytes.size()), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    if (status < 0) throw std::runtime_error("生成账号 ID 失败");
    bytes[6] = static_cast<unsigned char>((bytes[6] & 0x0FU) | 0x40U);
    bytes[8] = static_cast<unsigned char>((bytes[8] & 0x3FU) | 0x80U);
    constexpr char digits[] = "0123456789abcdef";
    std::string output;
    output.reserve(36);
    for (std::size_t i = 0; i < bytes.size(); ++i) {
        if (i == 4 || i == 6 || i == 8 || i == 10) output.push_back('-');
        output.push_back(digits[bytes[i] >> 4U]);
        output.push_back(digits[bytes[i] & 0x0FU]);
    }
    return output;
}

std::string account_timestamp() {
    SYSTEMTIME time{};
    GetSystemTime(&time);
    std::array<char, 32> output{};
    const int count = std::snprintf(output.data(), output.size(), "%04u-%02u-%02uT%02u:%02u:%02uZ",
        static_cast<unsigned int>(time.wYear), static_cast<unsigned int>(time.wMonth),
        static_cast<unsigned int>(time.wDay), static_cast<unsigned int>(time.wHour),
        static_cast<unsigned int>(time.wMinute), static_cast<unsigned int>(time.wSecond));
    if (count < 0 || static_cast<std::size_t>(count) >= output.size())
        throw std::runtime_error("格式化账号时间失败");
    return std::string(output.data(), static_cast<std::size_t>(count));
}

} // namespace nova
