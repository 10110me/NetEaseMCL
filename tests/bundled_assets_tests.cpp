#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include "bundled_assets.hpp"
#include "embedded_manifest.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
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
    try { action(); } catch (const std::exception&) { failed = true; }
    check(failed, message);
}
std::vector<unsigned char> bytes(const std::filesystem::path& path) {
    std::ifstream stream(path, std::ios::binary);
    if (!stream) throw std::runtime_error("test file read failed");
    return {std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
}
bool equals(nova::EmbeddedBytes expected, const std::vector<unsigned char>& actual) {
    return expected.size == actual.size() && std::equal(actual.begin(), actual.end(), expected.data);
}
nova::EmbeddedBytes resource(const nova::embedded::Resource& item) {
    const auto found = FindResourceW(nullptr, MAKEINTRESOURCEW(item.id), RT_RCDATA);
    if (!found) throw std::runtime_error("test resource missing");
    const auto loaded = LoadResource(nullptr, found);
    return {static_cast<const unsigned char*>(LockResource(loaded)), SizeofResource(nullptr, found)};
}
struct TestDirectory {
    std::filesystem::path path;
    ~TestDirectory() {
        std::error_code ignored;
        std::filesystem::remove_all(path, ignored);
    }
};
std::filesystem::path ascii_name(const char* value) { return std::filesystem::path(value); }
struct Child {
    HANDLE process{};
    ~Child() { if (process) CloseHandle(process); }
    Child() = default;
    Child(const Child&) = delete;
    Child& operator=(const Child&) = delete;
};
void launch_worker(Child& child) {
    std::vector<wchar_t> executable(32768);
    const DWORD length = GetModuleFileNameW(nullptr, executable.data(), static_cast<DWORD>(executable.size()));
    if (length == 0 || length >= executable.size()) throw std::runtime_error("test executable path failed");
    const std::wstring path(executable.data(), length);
    std::wstring command = L"\"" + path + L"\" --worker";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION info{};
    if (!CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW,
                        nullptr, nullptr, &startup, &info))
        throw std::runtime_error("test worker create failed");
    child.process = info.hProcess;
    CloseHandle(info.hThread);
}
bool worker_passed(const Child& child) {
    if (WaitForSingleObject(child.process, 30000) != WAIT_OBJECT_0) return false;
    DWORD code{};
    return GetExitCodeProcess(child.process, &code) && code == 0;
}
bool create_junction(const std::filesystem::path& link, const std::filesystem::path& target) {
    std::filesystem::create_directory(link);
    const HANDLE handle = CreateFileW(link.c_str(), GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
        FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, nullptr);
    if (handle == INVALID_HANDLE_VALUE) return false;
    const std::wstring substitute = L"\\??\\" + target.native();
    const auto print = target.native();
    const auto substitute_bytes = static_cast<std::uint16_t>(substitute.size() * sizeof(wchar_t));
    const auto print_bytes = static_cast<std::uint16_t>(print.size() * sizeof(wchar_t));
    std::vector<unsigned char> buffer(16U + substitute_bytes + 2U + print_bytes + 2U);
    const std::uint32_t tag = 0xA0000003U;
    const std::array<std::uint16_t, 6> fields{{static_cast<std::uint16_t>(buffer.size() - 8U),
        0, 0, substitute_bytes, static_cast<std::uint16_t>(substitute_bytes + 2U), print_bytes}};
    std::memcpy(buffer.data(), &tag, sizeof(tag));
    std::memcpy(buffer.data() + sizeof(tag), fields.data(), fields.size() * sizeof(fields[0]));
    std::memcpy(buffer.data() + 16, substitute.data(), substitute_bytes);
    std::memcpy(buffer.data() + 18U + substitute_bytes, print.data(), print_bytes);
    DWORD returned{};
    const bool result = DeviceIoControl(handle, 0x000900A4U, buffer.data(),
        static_cast<DWORD>(buffer.size()), nullptr, 0, &returned, nullptr) != 0;
    CloseHandle(handle);
    return result;
}
} // namespace

int main(int argc, char** argv) {
    try {
        if (argc == 2 && std::string(argv[1]) == "--worker") {
            std::vector<wchar_t> root(32768);
            const DWORD length = GetEnvironmentVariableW(L"NOVA_BUNDLED_TEST_ROOT", root.data(),
                                                          static_cast<DWORD>(root.size()));
            if (length == 0 || length >= root.size()) return 2;
            nova::BundledOcrAssets assets(std::filesystem::path(std::wstring(root.data(), length)));
            return assets.model().size == nova::embedded::model.size ? 0 : 3;
        }
        const auto tick = std::chrono::steady_clock::now().time_since_epoch().count();
        TestDirectory test{std::filesystem::current_path() / "build" /
            ("bundled-assets-tests-" + std::to_string(GetCurrentProcessId()) + "-" + std::to_string(tick))};
        if (argc == 2 && std::string(argv[1]) == "--expect-missing") {
            rejects([&] { nova::BundledOcrAssets missing(test.path); }, "missing EXE resources rejected");
            check(!std::filesystem::exists(test.path), "missing resource failure creates no cache");
            std::cout << "bundled_assets_tests missing resource: " << checks << " assertions passed\n";
            return 0;
        }
        const auto root = test.path / L"中文缓存";
        const auto expected_directory = root / nova::embedded::bundle_id;
        const auto first = expected_directory / ascii_name(nova::embedded::runtime_files[0].filename);
        FILETIME original_time{};
        {
            nova::BundledOcrAssets assets(root);
            check(assets.model().size == nova::embedded::model.size &&
                assets.model().data == resource(nova::embedded::model).data, "model view stays in EXE resource");
            check(assets.configuration().size == nova::embedded::configuration.size &&
                assets.configuration().data == resource(nova::embedded::configuration).data, "config view stays in EXE resource");
            check(assets.runtime_directory() == expected_directory, "bundle version directory");
            check(!std::filesystem::exists(expected_directory / "4399ocr.onnx") &&
                !std::filesystem::exists(expected_directory / "4399ocr.json"), "model and config are not extracted");
            std::size_t count{};
            for (const auto& item : nova::embedded::runtime_files) {
                const auto path = expected_directory / ascii_name(item.filename);
                check(equals(resource(item), bytes(path)), "extracted bytes exactly equal EXE resource");
                ++count;
            }
            std::size_t actual_count{};
            for (const auto& entry : std::filesystem::directory_iterator(expected_directory)) {
                (void)entry;
                ++actual_count;
            }
            check(count == actual_count, "only runtime manifest files extracted");
            const HANDLE writable = CreateFileW(first.c_str(), GENERIC_WRITE, FILE_SHARE_READ, nullptr,
                                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            check(writable == INVALID_HANDLE_VALUE, "runtime pin rejects writes");
            if (writable != INVALID_HANDLE_VALUE) CloseHandle(writable);
            check(!DeleteFileW(first.c_str()), "runtime pin rejects deletion");
            const HANDLE readable = CreateFileW(first.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            check(readable != INVALID_HANDLE_VALUE, "runtime pin permits loader reads");
            if (readable != INVALID_HANDLE_VALUE) {
                GetFileTime(readable, nullptr, nullptr, &original_time);
                CloseHandle(readable);
            }
            nova::BundledOcrAssets concurrent(root);
            check(concurrent.runtime_directory() == assets.runtime_directory(), "second instance reuses pinned cache");
            nova::BundledOcrAssets moved(std::move(concurrent));
            check(moved.model().size == assets.model().size, "move constructor retains resources");
            rejects([&] { (void)concurrent.model(); }, "moved-from access rejected");
            nova::BundledOcrAssets assigned(root);
            assigned = std::move(moved);
            check(assigned.configuration().size == assets.configuration().size, "move assignment retains resources");
        }
        {
            nova::BundledOcrAssets reused(root);
            const HANDLE readable = CreateFileW(first.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr,
                                                 OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
            FILETIME reused_time{};
            check(readable != INVALID_HANDLE_VALUE, "reused cache readable");
            if (readable != INVALID_HANDLE_VALUE) {
                GetFileTime(readable, nullptr, nullptr, &reused_time);
                CloseHandle(readable);
            }
            check(CompareFileTime(&original_time, &reused_time) == 0, "valid cache reused without rewriting");
        }
        auto tampered = bytes(first);
        tampered[0] ^= 0x80U;
        {
            std::ofstream stream(first, std::ios::binary | std::ios::trunc);
            stream.write(reinterpret_cast<const char*>(tampered.data()), static_cast<std::streamsize>(tampered.size()));
            if (!stream) throw std::runtime_error("test tamper write failed");
        }
        check(std::filesystem::file_size(first) == nova::embedded::runtime_files[0].size, "tamper preserves size");
        {
            nova::BundledOcrAssets repaired(root);
            check(equals(resource(nova::embedded::runtime_files[0]), bytes(first)), "same-size tamper repaired by SHA256");
        }
        check(DeleteFileW(first.c_str()) != 0, "runtime locks release at destruction");
        {
            nova::BundledOcrAssets repaired(root);
            check(equals(resource(nova::embedded::runtime_files[0]), bytes(first)), "missing cache file recreated");
        }
        const auto concurrent_root = test.path / "concurrent-processes";
        if (!SetEnvironmentVariableW(L"NOVA_BUNDLED_TEST_ROOT", concurrent_root.c_str()))
            throw std::runtime_error("test worker environment failed");
        Child worker_a;
        Child worker_b;
        launch_worker(worker_a);
        launch_worker(worker_b);
        SetEnvironmentVariableW(L"NOVA_BUNDLED_TEST_ROOT", nullptr);
        check(worker_passed(worker_a), "concurrent process A extraction succeeds");
        check(worker_passed(worker_b), "concurrent process B extraction succeeds");
        const auto invalid_root = test.path / "file-instead-of-directory";
        { std::ofstream marker(invalid_root); marker << "unchanged"; }
        rejects([&] { nova::BundledOcrAssets invalid(invalid_root); }, "file cache root rejected");
        check(bytes(invalid_root).size() == 9, "invalid root file unchanged");
        rejects([&] { nova::BundledOcrAssets invalid(test.path / L"trailing."); }, "ambiguous directory name rejected");
        rejects([&] { nova::BundledOcrAssets invalid(L"\\\\server\\share"); }, "UNC cache root rejected");
        // Reparse coverage is conditional because creating symbolic links may
        // require developer mode or elevation on some Windows installations.
        const auto linked = test.path / "linked-root";
        const auto target = test.path / "link-target";
        std::filesystem::create_directory(target);
        if (CreateSymbolicLinkW(linked.c_str(), target.c_str(),
                SYMBOLIC_LINK_FLAG_DIRECTORY | SYMBOLIC_LINK_FLAG_ALLOW_UNPRIVILEGED_CREATE)) {
            rejects([&] { nova::BundledOcrAssets invalid(linked); }, "reparse cache root rejected");
            check(std::filesystem::is_empty(target), "reparse target receives no files");
        } else {
            std::cout << "reparse creation unavailable; reparse test skipped (Windows " << GetLastError() << ")\n";
        }
        const auto junction = test.path / "junction-root";
        check(create_junction(junction, target), "test junction creation");
        rejects([&] { nova::BundledOcrAssets invalid(junction); }, "junction cache root rejected");
        check(std::filesystem::is_empty(target), "junction target receives no files");
        std::filesystem::remove(junction);
        std::cout << "bundled_assets_tests: " << checks << " assertions passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "bundled_assets_tests failed: " << error.what() << '\n';
        return 1;
    }
}
