#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "bundled_assets.hpp"
#include "captcha_ocr.hpp"
#include <algorithm>
#include <cctype>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
void require(bool condition, const std::string& message) {
    if (!condition) throw std::runtime_error(message);
}
std::string lower(std::string value) {
    std::transform(value.begin(), value.end(), value.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return value;
}
void verify_bundled_modules() {
    nova::BundledOcrAssets assets;
    for (const wchar_t* filename : {L"vcruntime140.dll", L"vcruntime140_1.dll",
                                   L"msvcp140.dll", L"msvcp140_1.dll", L"onnxruntime.dll"}) {
        const HMODULE module = GetModuleHandleW(filename);
        require(module != nullptr, "Expected bundled runtime module is not loaded");
        std::vector<wchar_t> buffer(32768);
        const DWORD length = GetModuleFileNameW(module, buffer.data(), static_cast<DWORD>(buffer.size()));
        require(length != 0 && length < buffer.size(), "Cannot inspect loaded runtime path");
        const std::filesystem::path actual(std::wstring(buffer.data(), length));
        const auto expected = assets.runtime_directory() / filename;
        require(std::filesystem::equivalent(actual, expected),
                "Runtime loaded outside bundle cache: " + actual.u8string());
        std::cout << "Bundled module: " << actual.u8string() << '\n';
    }
}
}
int main(int argc, char** argv) {
    try {
        const char* expected[] = {"tp7y","ktm3","ehe3","4p3x","nvk2","dgcn","kewh","f6mu"};
        const auto verify = [&expected](nova::CaptchaOcr& engine) {
            require(engine.available(), engine.status());
            std::cout << engine.status() << '\n';
            for (unsigned i = 0; i < 8; ++i) {
                const std::string file = "tests/ocr/fresh-" + std::to_string(i) + ".png";
                std::ifstream input(file, std::ios::binary);
                require(static_cast<bool>(input), "Missing fixture " + file);
                const std::vector<unsigned char> image{std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
                const std::string actual = engine.recognize(image);
                std::cout << i << ": " << actual << '\n';
                require(lower(actual) == expected[i], "Unexpected recognition for " + file);
            }
        };
        bool bundled = false;
#ifdef NOVA_BUNDLED_TEST
        bundled = true;
#else
        bundled = FindResourceW(nullptr, MAKEINTRESOURCEW(201), MAKEINTRESOURCEW(10)) != nullptr &&
                  FindResourceW(nullptr, MAKEINTRESOURCEW(202), MAKEINTRESOURCEW(10)) != nullptr;
#endif
        const auto assets = argc > 1 ? std::filesystem::path(argv[1]) :
            (bundled ? std::filesystem::path{} : std::filesystem::path("dist/ocr"));
        if (bundled && !assets.empty()) {
            nova::CaptchaOcr embedded;
            verify(embedded);
            verify_bundled_modules();
        }
        nova::CaptchaOcr ocr(assets);
        verify(ocr);
        if (bundled && assets.empty()) verify_bundled_modules();
        bool threw = false;
        try { (void)ocr.recognize({1,2,3}); } catch (const std::runtime_error&) { threw = true; }
        require(threw, "Invalid image accepted");
        threw = false;
        try { (void)ocr.recognize({}); } catch (const std::runtime_error&) { threw = true; }
        require(threw, "Empty image accepted");
        nova::CaptchaOcr missing("build/missing-ocr-assets");
        require(!missing.available(), "Missing assets reported available");
        require(!missing.status().empty(), "Missing assets had no diagnostic");
        auto moved = std::move(ocr);
        require(moved.available() && !ocr.available(), "Move ownership failed");
        std::cout << "captcha OCR: 8 real fixtures and error paths passed ("
                  << (bundled ? "bundled resources" : "external developer assets") << ")\n";
        return 0;
    } catch (const std::exception& e) {
        std::cerr << e.what() << '\n'; return 1;
    }
}
