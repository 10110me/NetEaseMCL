#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include "account_store.hpp"
#include <algorithm>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
int checks{};
void check(bool condition, const char* message) {
    ++checks;
    if (!condition) throw std::runtime_error(message);
}
template<typename Action> void rejects(Action action, const char* message) {
    bool failed = false;
    try { action(); } catch (const std::runtime_error&) { failed = true; }
    check(failed, message);
}
std::vector<unsigned char> bytes(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream) throw std::runtime_error("test read failed");
    return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}
void write_bytes(const std::filesystem::path& path, const std::vector<unsigned char>& data) {
    std::ofstream stream(path, std::ios::binary | std::ios::trunc);
    stream.write(reinterpret_cast<const char*>(data.data()), static_cast<std::streamsize>(data.size()));
    if (!stream) throw std::runtime_error("test write failed");
}
bool contains(const std::vector<unsigned char>& data, const std::string& needle) {
    return std::search(data.begin(), data.end(), needle.begin(), needle.end()) != data.end();
}
struct TestDirectory {
    std::filesystem::path path;
    ~TestDirectory() {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }
};
} // namespace

int main() {
    try {
        const auto id = nova::new_account_id();
        const auto second_id = nova::new_account_id();
        check(id.size() == 36 && id != second_id && id[14] == '4', "stable unique UUID format");
        const auto timestamp = nova::account_timestamp();
        check(timestamp.size() == 20 && timestamp[10] == 'T' && timestamp.back() == 'Z', "UTC timestamp");
        TestDirectory directory{std::filesystem::current_path() / "build" / ("account-store-tests-" + id)};
        const auto file = directory.path / L"中文账号目录" / L"accounts.dat";
        nova::AccountStore store(file);
        check(store.path() == file, "path ownership");
        check(store.load().accounts.empty(), "missing store starts empty");
        nova::AccountData data;
        data.launcher_path = u8"D:\\游戏 启动器\\WPFLauncher.exe";
        nova::Account sauth;
        sauth.id = id;
        sauth.kind = nova::AccountKind::Sauth;
        sauth.name = u8"Sauth 小号 α";
        sauth.sauth = R"({"sdkuid":"test-stable-user","sessionid":"secret-sauth-no-production-value"})";
        sauth.updated_at = timestamp;
        nova::Account password;
        password.id = second_id;
        password.kind = nova::AccountKind::Password4399;
        password.name = u8"4399 常用账号";
        password.username = u8"测试账号@example.invalid";
        password.password = u8"unit-test-password-秘密-!@#";
        password.sauth = sauth.sauth;
        password.updated_at = timestamp;
        data.accounts = {sauth, password};
        data.selected_account_id = second_id;
        store.save(data);
        auto stored_bytes = bytes(file);
        check(!contains(stored_bytes, password.password), "password is not plaintext");
        check(!contains(stored_bytes, password.username), "username is not plaintext");
        check(!contains(stored_bytes, sauth.sauth), "Sauth is not plaintext");
        check(!contains(stored_bytes, data.launcher_path), "full JSON is encrypted");
        nova::AccountStore reopened(file);
        auto restored = reopened.load();
        check(restored.accounts.size() == 2 && restored.selected_account_id == second_id, "reopen account count selection");
        check(restored.launcher_path == data.launcher_path, "Unicode launcher path roundtrip");
        check(restored.accounts[0].id == id && restored.accounts[0].name == sauth.name, "Sauth identity name roundtrip");
        check(restored.accounts[0].sauth == sauth.sauth && restored.accounts[0].kind == nova::AccountKind::Sauth, "Sauth type secret roundtrip");
        check(restored.accounts[1].username == password.username && restored.accounts[1].password == password.password, "password Unicode roundtrip");
        check(restored.accounts[1].updated_at == timestamp && restored.accounts[1].kind == nova::AccountKind::Password4399, "password type timestamp roundtrip");
        restored.accounts[1].name = u8"改名后";
        restored.accounts[1].sauth = R"({"sdkuid":"refreshed","sessionid":"changed-secret"})";
        store.save(restored);
        check(store.load().accounts[1].name == u8"改名后" && store.load().accounts[1].sauth == restored.accounts[1].sauth, "edit cache and name persist");
        auto valid_bytes = bytes(file);
        auto invalid = restored;
        invalid.accounts[1].id = id;
        rejects([&] { store.save(invalid); }, "duplicate ID rejected");
        check(bytes(file) == valid_bytes, "invalid save preserves prior file");
        invalid = restored;
        invalid.accounts[0].sauth.clear();
        rejects([&] { store.save(invalid); }, "missing Sauth rejected");
        invalid = restored;
        invalid.accounts[1].password.clear();
        rejects([&] { store.save(invalid); }, "missing password rejected");
        invalid = restored;
        invalid.accounts[1].kind = static_cast<nova::AccountKind>(99);
        rejects([&] { store.save(invalid); }, "unknown kind rejected");
        invalid = restored;
        invalid.accounts[0].name = std::string("bad\0name", 8);
        rejects([&] { store.save(invalid); }, "embedded NUL rejected");
        invalid = restored;
        invalid.accounts[0].name = std::string(1, static_cast<char>(0xFF));
        rejects([&] { store.save(invalid); }, "invalid UTF8 rejected");
        invalid = restored;
        invalid.accounts[0].sauth.assign(1024U * 1024U + 1U, 'x');
        rejects([&] { store.save(invalid); }, "oversized secret rejected");
        invalid = restored;
        invalid.selected_account_id = "no-such-account";
        rejects([&] { store.save(invalid); }, "dangling selection rejected");
        check(bytes(file) == valid_bytes, "all validation failures preserve prior file");
        const HANDLE locked = CreateFileW(file.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        check(locked != INVALID_HANDLE_VALUE, "hold destination lock");
        bool locked_write_failed = false;
        try { store.save(restored); } catch (const std::runtime_error&) { locked_write_failed = true; }
        CloseHandle(locked);
        check(locked_write_failed && bytes(file) == valid_bytes, "replacement failure preserves prior file");
        std::size_t file_count = 0;
        for (const auto& item : std::filesystem::directory_iterator(file.parent_path())) {
            (void)item;
            ++file_count;
        }
        check(file_count == 1, "failed replacement removes temporary file");
        auto corrupted = valid_bytes;
        corrupted.back() ^= 0x80U;
        write_bytes(file, corrupted);
        rejects([&] { (void)store.load(); }, "DPAPI authentication rejects corruption");
        check(bytes(file) == corrupted, "corrupt load never overwrites file");
        corrupted = valid_bytes;
        corrupted[0] ^= 0x80U;
        write_bytes(file, corrupted);
        rejects([&] { (void)store.load(); }, "bad magic rejected");
        write_bytes(file, {});
        rejects([&] { (void)store.load(); }, "empty corrupt file is not empty account list");
        restored.accounts.erase(restored.accounts.begin());
        store.save(restored);
        check(store.load().accounts.size() == 1 && store.load().accounts[0].id == second_id, "delete persisted");
        restored.accounts.clear();
        restored.selected_account_id.clear();
        store.save(restored);
        check(store.load().accounts.empty(), "delete final account persists");
        std::cout << "account_store_tests: " << checks << " assertions passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "account_store_tests failed: " << error.what() << '\n';
        return 1;
    }
}
